"""Vulnerabilities service implementation."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from check_msdefender.core.logging_config import get_verbose_logger
from check_msdefender.core.models import (
    DefenderClientProtocol,
    ServiceResult,
    Vulnerability,
    VulnerabilityDict,
    VulnerabilityScore,
)
from check_msdefender.services.exposure_file import Exposure
from check_msdefender.services.intel_service import IntelCache
from check_msdefender.services.machine_resolver import (
    resolve_machine,
    resolve_machine_id,
)
from check_msdefender.services.rce_assessment import Level, RceFinding, assess


@dataclass
class RceOptions:
    """What ``vulnerabilities --rce`` needs on top of the plain check, all read before any API
    call.
    """

    intel: IntelCache
    exposure: Exposure | None = None
    max_age_days: int = 7
    now: datetime | None = None


class VulnerabilitiesService:
    """Service for checking vulnerabilities."""

    def __init__(
        self,
        defender_client: DefenderClientProtocol,
        verbose_level: int = 0,
        rce: RceOptions | None = None,
    ) -> None:
        """Initialize with Defender client, and the RCE intel when the check qualifies RCEs."""
        self.client = defender_client
        self.rce = rce
        self.logger = get_verbose_logger(__name__, verbose_level)
        self._severity_order: dict[str, int] = {
            "critical": 0,
            "high": 1,
            "medium": 2,
            "low": 3,
        }

    def get_result(
        self, machine_id: str | None = None, dns_name: str | None = None
    ) -> ServiceResult:
        """Get vulnerability result with value and details for a machine."""
        self.logger.method_entry("get_result", machine_id=machine_id, dns_name=dns_name)

        machine_id, dns_name = self._resolve(machine_id, dns_name)

        # Get vulnerabilities for the machine
        self.logger.info(f"Fetching vulnerabilities for machine: {machine_id}")
        raw_vulnerabilities = self.client.get_machine_vulnerabilities(machine_id).get(
            "value", []
        )
        self.logger.info(f"Found {len(raw_vulnerabilities)} raw vulnerabilities")

        # Process and deduplicate vulnerabilities
        vulnerabilities = self._process_vulnerabilities(raw_vulnerabilities)
        self.logger.info(
            f"Found {len(vulnerabilities)} unique vulnerabilities after deduplication"
        )

        # Calculate vulnerability score
        score = VulnerabilityScore()

        # Create detailed output
        details: list[str] = []

        # Sort vulnerabilities by severity for consistent output
        sorted_vulnerabilities = self._sort_by_severity(vulnerabilities)

        for vuln in sorted_vulnerabilities:
            severity = vuln.severity.lower()
            self.logger.debug(
                f"Processing vulnerability {vuln.id} with severity: {severity}"
            )

            if severity == "critical":
                score.critical += 1
            elif severity == "high":
                score.high += 1
            elif severity == "medium":
                score.medium += 1
            elif severity == "low":
                score.low += 1

            description = self.clean_and_truncate(vuln.description)
            # Add to details list
            details.append(f"{vuln.id}: {description} {vuln.severity.upper()}")

        self.logger.info(
            f"Vulnerability score breakdown - Critical: {score.critical}, "
            f"High: {score.high}, Medium: {score.medium}, Low: {score.low}"
        )
        self.logger.info(f"Total vulnerability score: {score.total_score}")

        summary = (
            f"Vulnerabilities: {len(raw_vulnerabilities)}, score: {score.total_score}"
        )
        result: ServiceResult
        if self.rce is not None:
            result = self._rce_result(
                self.rce, vulnerabilities, dns_name, summary, details
            )
            result["value"] = score.total_score
        else:
            details.insert(0, summary)
            result = {"value": score.total_score, "details": details}

        self.logger.method_exit("get_result", result)
        return result

    def _resolve(
        self, machine_id: str | None, dns_name: str | None
    ) -> tuple[str, str | None]:
        """Resolve the machine id; with --rce and -m only, also the name Defender knows."""
        if self.rce is not None and not dns_name:
            # The exposure file names hosts: it needs a name even when the check got an id.
            return resolve_machine(self.client, machine_id, dns_name)
        return resolve_machine_id(self.client, machine_id, dns_name), dns_name

    def _rce_result(
        self,
        rce: RceOptions,
        vulnerabilities: list[Vulnerability],
        host: str | None,
        summary: str,
        details: list[str],
    ) -> ServiceResult:
        """Qualify the RCEs and build the output, the RCE metrics and the stale-cache floor."""
        exposure = rce.exposure or Exposure()
        findings = assess(vulnerabilities, rce.intel, exposure.for_host(host))
        critical = _count(findings, Level.CRITICAL)
        warning = _count(findings, Level.WARNING)
        now = rce.now or datetime.now(timezone.utc)
        stale = [
            f"RCE intel stale: {name} {days} days old"
            for name, days in rce.intel.ages_days(now).items()
            if days > rce.max_age_days
        ]
        self.logger.info(
            f"RCE: {len(findings)} listed, {critical} critical, {warning} warning"
        )
        first = f"RCE: {critical} critical, {warning} warning, {len(findings)} listed - {summary}"
        return {
            "details": [
                first,
                *stale,
                *(finding.line() for finding in findings),
                *details,
            ],
            "bounded_metrics": [
                ("rce_critical", critical, None, 0),
                ("rce_warning", warning, 0, None),
            ],
            "metrics": [
                ("rce_total", len(findings)),
                ("intel_age_hours", rce.intel.msrc_age_hours(now)),
            ],
            # A stale cache can hide a new RCE: the service is at least WARNING until it is refreshed.
            "metric_states": {"intel_age_hours": 1} if stale else {},
        }

    def clean_and_truncate(
        self, text: str | None, prefix: str = "Summary: ", word_count: int = 10
    ) -> str:
        """Clean and truncate text to a given word count."""
        # Handle None text
        if text is None:
            return ""
        # Remove prefix and get first N words
        cleaned = text.replace(prefix, "", 1)  # Remove only first occurrence
        words = cleaned.split()[:word_count]
        return " ".join(words)

    def get_detailed_vulnerabilities(
        self, machine_id: str | None = None, dns_name: str | None = None
    ) -> list[Vulnerability]:
        """Get detailed vulnerability information for a machine."""
        self.logger.method_entry(
            "get_detailed_vulnerabilities", machine_id=machine_id, dns_name=dns_name
        )

        machine_id = resolve_machine_id(self.client, machine_id, dns_name)

        # Get vulnerabilities for the machine
        self.logger.info(f"Fetching vulnerabilities for machine: {machine_id}")
        raw_vulnerabilities = self.client.get_machine_vulnerabilities(machine_id).get(
            "value", []
        )

        # Process and deduplicate vulnerabilities
        vulnerabilities = self._process_vulnerabilities(raw_vulnerabilities)

        # Sort by severity
        sorted_vulnerabilities = self._sort_by_severity(vulnerabilities)

        self.logger.method_exit(
            "get_detailed_vulnerabilities", len(sorted_vulnerabilities)
        )
        return sorted_vulnerabilities

    def _process_vulnerabilities(
        self, raw_vulnerabilities: list[VulnerabilityDict]
    ) -> list[Vulnerability]:
        """Process and deduplicate vulnerabilities."""
        seen_cves: set[str] = set()
        unique_vulnerabilities: list[Vulnerability] = []

        for vuln_data in raw_vulnerabilities:
            vuln_id = vuln_data.get("id", "")

            # Skip if we've already seen this CVE
            if vuln_id in seen_cves:
                continue

            seen_cves.add(vuln_id)

            # Create Vulnerability object
            vulnerability = Vulnerability(
                id=vuln_id,
                severity=vuln_data.get("severity", "unknown"),
                title=vuln_data.get("name", "Unknown vulnerability"),
                description=vuln_data.get("description"),
                cvss=vuln_data.get("cvssV3"),
                epss=vuln_data.get("epss"),
                vector=vuln_data.get("cvssVector"),
            )

            unique_vulnerabilities.append(vulnerability)

        return unique_vulnerabilities

    def _sort_by_severity(
        self, vulnerabilities: list[Vulnerability]
    ) -> list[Vulnerability]:
        """Sort vulnerabilities by severity (Critical > High > Medium > Low)."""
        return sorted(
            vulnerabilities,
            key=lambda v: self._severity_order.get(v.severity.lower(), 999),
        )


def _count(findings: list[RceFinding], level: Level) -> int:
    """Count the RCEs at one level."""
    return sum(1 for finding in findings if finding.level == level)

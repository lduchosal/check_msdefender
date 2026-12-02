"""Products service implementation."""

from __future__ import annotations

from check_msdefender.core.logging_config import get_verbose_logger
from check_msdefender.core.models import (
    CveInfo,
    DefenderClientProtocol,
    ProductsResult,
    ProductVulnerabilityDict,
    SoftwareEntry,
)
from check_msdefender.core.path_probe import PathState, PathVerdict
from check_msdefender.services.machine_resolver import resolve_machine
from check_msdefender.services.products_exclusions import (
    ExcludedEntry,
    ExcludedLine,
    ProductsExclusions,
    excluded_lines,
)
from check_msdefender.services.products_verifier import (
    ProductsVerifier,
    VerificationOutcome,
)

# CVSS-style weight applied to each CVE according to its severity.
_SEVERITY_SCORES: dict[str, int] = {
    "critical": 100,
    "high": 10,
    "medium": 5,
    "low": 1,
}

# Both lists are truncated in the output, never in the score: the summary line and the
# perfdata always count every product.
_TOP_PRODUCTS = 10
_TOP_STALE = 10
_TOP_PATHS = 4

# Order in which a product's paths are listed once the host has answered: the paths that
# keep the product in the score come first, so the one the operator reads is the one
# that decided.
_PATH_ORDER: dict[PathState, int] = {
    PathState.PRESENT: 0,
    PathState.DENIED: 1,
    PathState.ERROR: 1,
    PathState.ABSENT: 2,
}


class DetailObject:
    """Detail object for a software entry with vulnerabilities."""

    def __init__(self, key: str, software: str, data: str, score: int) -> None:
        """Initialize the detail object for a software entry."""
        self.key = key
        self.software = software
        self.data = data
        self.score = score
        self.paths: list[str] = []


class ProductsService:
    """Service for checking installed products on machines."""

    def __init__(
        self,
        defender_client: DefenderClientProtocol,
        verbose_level: int = 0,
        verifier: ProductsVerifier | None = None,
        exclusions: ProductsExclusions | None = None,
    ) -> None:
        """Initialize with Defender client and, optionally, a path verifier and exclusions."""
        self.defender = defender_client
        self.verifier = verifier
        self.exclusions = exclusions
        # -v lists, under each excluded product, the rule that covered each of its paths.
        self.show_excluded_paths = verbose_level >= 1
        self.logger = get_verbose_logger(__name__, verbose_level)

    def get_result(
        self, machine_id: str | None = None, dns_name: str | None = None
    ) -> ProductsResult:
        """Get products result with value and details for a machine."""
        self.logger.method_entry("get_result", machine_id=machine_id, dns_name=dns_name)

        target_machine_id, target_dns_name = resolve_machine(
            self.defender, machine_id, dns_name
        )

        # Get products for the machine
        self.logger.info("Fetching products from Microsoft Defender")
        all_products = self.defender.get_products().get("value", [])
        products = [
            product
            for product in all_products
            if product.get("deviceId") == target_machine_id
        ]

        self.logger.info(
            f"Found {len(products)} vulnerabilities for machine {target_dns_name}"
        )

        software_vulnerabilities = self._group_by_software(products)
        outcome = None
        if self.verifier is not None:
            outcome = self.verifier.verify(target_dns_name, software_vulnerabilities)

        result = self._build_result(products, software_vulnerabilities, outcome)
        self.logger.info(
            f"Products analysis complete: {result.get('vulnerable_count')} vulnerable "
            f"products, score: {result.get('value')}"
        )
        self.logger.method_exit("get_result", result)
        return result

    def _build_result(
        self,
        products: list[ProductVulnerabilityDict],
        software_vulnerabilities: dict[str, SoftwareEntry],
        outcome: VerificationOutcome | None,
    ) -> ProductsResult:
        """Assemble the result from the grouped software and the host's verdicts."""
        stale_keys: set[str] = set(outcome.stale) if outcome else set()
        verdicts = outcome.verdicts if outcome else None
        detail_objects = sorted(
            (
                self._build_detail_object(key, software, verdicts)
                for key, software in software_vulnerabilities.items()
            ),
            key=lambda detail_object: detail_object.score,
            reverse=True,
        )
        stale = [item for item in detail_objects if item.key in stale_keys]
        # Exclusion comes after verification: a product already gone as stale is not
        # counted a second time as excluded.
        excluded_entries = self._exclude(software_vulnerabilities, stale_keys)
        excluded = [
            ExcludedLine(item.software, item.score, excluded_entries[item.key])
            for item in detail_objects
            if item.key in excluded_entries
        ]
        counted = [
            item
            for item in detail_objects
            if item.key not in stale_keys and item.key not in excluded_entries
        ]
        raw_score = sum(item.score for item in detail_objects)
        total_score = sum(item.score for item in counted)
        severity_counts = self._count_by_severity(products)

        result: ProductsResult = {
            "value": total_score,
            "details": self._build_details(
                counted, stale, excluded, outcome, raw_score
            ),
            "vulnerable_count": len(counted),
            "critical_count": severity_counts["critical"],
            "high_count": severity_counts["high"],
            "medium_count": severity_counts["medium"],
            "low_count": severity_counts["low"],
            "total_cves": len(products),
            "total_software": len(software_vulnerabilities),
        }
        if outcome is not None or self.exclusions is not None:
            self._add_filter_result(result, outcome, stale, excluded, raw_score)
        return result

    def _exclude(
        self, software: dict[str, SoftwareEntry], stale_keys: set[str]
    ) -> dict[str, ExcludedEntry]:
        """Return the entries the operator's rules take out, stale ones left aside."""
        if self.exclusions is None:
            return {}
        excluded: dict[str, ExcludedEntry] = {}
        for key, entry in software.items():
            if key in stale_keys:
                continue
            match = self.exclusions.match(entry)
            if match is not None:
                excluded[key] = match
                self.logger.info(f"Excluded entry {key} by {self.exclusions.source}")
        return excluded

    def _add_filter_result(
        self,
        result: ProductsResult,
        outcome: VerificationOutcome | None,
        stale: list[DetailObject],
        excluded: list[ExcludedLine],
        raw_score: int,
    ) -> None:
        """Record what verification and exclusion changed, as result keys and perfdata."""
        result["raw_value"] = raw_score
        # The raw score keeps being graphed even once the net score drops: a curve that
        # only showed the filtered value would hide both the real surface and a filter
        # that started swallowing too much.
        metrics: list[tuple[str, int]] = [("raw", raw_score)]
        if outcome is not None:
            stale_score = sum(item.score for item in stale)
            result["stale_value"] = stale_score
            result["stale_count"] = len(outcome.stale)
            result["unverified_count"] = outcome.unverified
            if outcome.error:
                result["verify_error"] = outcome.error
            metrics += [("stale", stale_score), ("unverified", outcome.unverified)]
        if self.exclusions is not None:
            excluded_score = sum(item.score for item in excluded)
            result["excluded_value"] = excluded_score
            result["excluded_count"] = len(excluded)
            metrics += [("excluded", excluded_score), ("excluded_count", len(excluded))]
        result["metrics"] = metrics

    @staticmethod
    def _group_by_software(
        products: list[ProductVulnerabilityDict],
    ) -> dict[str, SoftwareEntry]:
        """Group vulnerability records by software (name/version/vendor)."""
        software_vulnerabilities: dict[str, SoftwareEntry] = {}
        for vulnerability in products:
            software_name = vulnerability.get("softwareName", "Unknown")
            software_version = vulnerability.get("softwareVersion", "Unknown")
            software_vendor = vulnerability.get("softwareVendor", "Unknown")
            cve_id = vulnerability.get("cveId", "Unknown")
            cvss_score = vulnerability.get("cvssScore", 0.0)
            disk_paths = vulnerability.get("diskPaths", [])
            registry_paths = vulnerability.get("registryPaths", [])
            severity = vulnerability.get("vulnerabilitySeverityLevel", "Unknown")

            software_key = f"{software_name}-{software_version}-{software_vendor}"

            if software_key not in software_vulnerabilities:
                software_vulnerabilities[software_key] = SoftwareEntry(
                    name=software_name,
                    version=software_version,
                    vendor=software_vendor,
                    cves=[],
                    paths=set(),
                    registryPaths=set(),
                    max_cvss=0.0,
                    severities=[],
                )

            entry = software_vulnerabilities[software_key]
            cve_info = CveInfo(cve_id=cve_id, severity=severity)
            entry["cves"].append(cve_info)
            entry["paths"].update(disk_paths)
            entry["registryPaths"].update(registry_paths)
            entry["max_cvss"] = max(entry["max_cvss"], cvss_score)
            entry["severities"].append(severity)
        return software_vulnerabilities

    @staticmethod
    def _count_by_severity(
        products: list[ProductVulnerabilityDict],
    ) -> dict[str, int]:
        """Count vulnerabilities by severity (critical/high/medium/low)."""
        counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for vulnerability in products:
            severity_level = vulnerability.get("vulnerabilitySeverityLevel", "Unknown")
            severity_lower = (severity_level or "Unknown").lower()
            if severity_lower in counts:
                counts[severity_lower] += 1
        return counts

    def _build_details(
        self,
        counted: list[DetailObject],
        stale: list[DetailObject],
        excluded: list[ExcludedLine],
        outcome: VerificationOutcome | None,
        raw_score: int,
    ) -> list[str]:
        """Build the human-readable detail lines."""
        if not counted and not stale and not excluded:
            return []

        details: list[str] = [
            self._summary_line(counted, stale, excluded, outcome, raw_score),
            "",
        ]
        for detail_object in counted[:_TOP_PRODUCTS]:
            details.append(f"{detail_object.software} - {detail_object.data}")
            details.extend(detail_object.paths)
            details.append("")
        stale_lines = self._stale_lines(stale, outcome)
        details.extend(stale_lines)
        if stale_lines and excluded:
            details.append("")
        details.extend(excluded_lines(excluded, self.show_excluded_paths))
        return details

    @staticmethod
    def _summary_line(
        counted: list[DetailObject],
        stale: list[DetailObject],
        excluded: list[ExcludedLine],
        outcome: VerificationOutcome | None,
        raw_score: int,
    ) -> str:
        """Build the first line, the only one Nagios shows in its service list."""
        total_score = sum(item.score for item in counted)
        summary = f"{len(counted)} vulnerable products, score: {total_score}"
        taken_out: list[str] = []
        if stale:
            taken_out.append(
                f"{len(stale)} stale excluded: {sum(item.score for item in stale)}"
            )
        if excluded:
            taken_out.append(
                f"{len(excluded)} excluded by rule: "
                f"{sum(item.score for item in excluded)}"
            )
        if taken_out:
            summary += f" (raw {raw_score}, {', '.join(taken_out)})"
        if outcome is None:
            return summary
        if outcome.error:
            # Fail closed: an unreachable host must never look like a clean one, so the
            # raw score is what gets compared to the thresholds.
            return f"{summary} (path verification FAILED: {outcome.error})"
        if outcome.unverified:
            summary += f", {outcome.unverified} unverified"
        # Always said, even when nothing was excluded: otherwise a verified check reads
        # exactly like one that never asked the host.
        return (
            f"{summary}, path verification: {len(outcome.verdicts)} paths, "
            f"{outcome.absent} absent, {outcome.unreadable} unreadable"
        )

    @staticmethod
    def _stale_lines(
        stale: list[DetailObject], outcome: VerificationOutcome | None
    ) -> list[str]:
        """List the entries the host no longer confirms, with the reason for each."""
        if outcome is None or not stale:
            return []
        masked = sum(item.score for item in stale)
        lines = [f"Stale entries excluded ({len(stale)} products, score: {masked}):"]
        for detail_object in stale[:_TOP_STALE]:
            entry = outcome.stale[detail_object.key]
            lines.append(
                f" - {detail_object.software} - Score: {detail_object.score}"
                f" - {entry.reason}: {entry.evidence}"
            )
        if len(stale) > _TOP_STALE:
            lines.append(f" - .. (+{len(stale) - _TOP_STALE} more)")
        return lines

    @classmethod
    def _build_detail_object(
        cls,
        key: str,
        software: SoftwareEntry,
        verdicts: dict[str, PathVerdict] | None = None,
    ) -> DetailObject:
        """Build a single software detail entry with its score and paths."""
        cve_count = len(software["cves"])
        unique_cves = list({cve["cve_id"] for cve in software["cves"]})
        cve_list = ", ".join(unique_cves[:5])  # Show first 5 CVEs

        # Count severities
        severity_counts: dict[str, int] = {
            "Critical": 0,
            "High": 0,
            "Medium": 0,
            "Low": 0,
            "Unknown": 0,
        }
        for sev in software["severities"]:
            sev_key = sev or "Unknown"
            severity_counts[sev_key] += 1
        severities = ", ".join(
            f"{name}: {value}" for name, value in severity_counts.items() if value > 0
        )

        score = sum(
            _SEVERITY_SCORES.get((cve["severity"] or "Unknown").lower(), 0)
            for cve in software["cves"]
        )

        if len(unique_cves) > 5:
            cve_list += f".. (+{len(unique_cves) - 5} more)"

        detail_object = DetailObject(
            key=key,
            software=f"{software['name']} {software['version']} ({software['vendor']})",
            data=f"Score: {score}, CVEs: {cve_count} ({severities}), ({cve_list})",
            score=score,
        )

        detail_object.paths.extend(cls._path_lines(software["paths"], verdicts))
        detail_object.paths.extend(cls._path_lines(software["registryPaths"], verdicts))
        return detail_object

    @staticmethod
    def _path_lines(
        paths: set[str], verdicts: dict[str, PathVerdict] | None
    ) -> list[str]:
        """List the first paths of a product, each with what the host said about it."""
        if verdicts is None:
            ordered = sorted(paths)
            lines = [f" - {path}" for path in ordered[:_TOP_PATHS]]
        else:
            answered = sorted(
                (path, verdicts.get(path, PathVerdict(PathState.ERROR)))
                for path in paths
            )
            answered.sort(key=lambda item: _PATH_ORDER[item[1].state])
            lines = [
                f" - [{_verdict_label(verdict)}] {path}"
                for path, verdict in answered[:_TOP_PATHS]
            ]
        if len(paths) > _TOP_PATHS:
            lines.append(f" - .. (+{len(paths) - _TOP_PATHS} more)")
        return lines


def _verdict_label(verdict: PathVerdict) -> str:
    """Return the host's answer for one path, with the version it read when it read one."""
    if verdict.state is PathState.PRESENT and verdict.version:
        return f"PRESENT {verdict.version}"
    return verdict.state.value

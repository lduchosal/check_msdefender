"""
Qualify the remote code executions of a host: which ones an attacker can reach from the Internet.

``vulnerabilities --rce`` keeps the CVEs Defender reports for a host that MSRC classes as Remote
Code Execution, and gives each a level from four facts:

- the access type, read in the MSRC CVSS vector (``pre-auth``, ``auth`` or ``client``);
- whether a port of the component is published (``core/rce_ports.py`` x ``--exposure-file``);
- whether it is actively exploited (CISA KEV, or MSRC's own ``exploited`` flag);
- whether the operator declared a workaround (``mitigate`` line).

The decision table is read top to bottom, the first matching row wins:

====  ==========================================================  ========
 #    situation                                                    level
====  ==========================================================  ========
 1    pre-auth, port published, no workaround                      CRITICAL
 2    actively exploited, no workaround (published or not)         CRITICAL
 3    pre-auth, port published, workaround declared                WARNING
 4    auth, port published, no workaround                          WARNING
 5    actively exploited, workaround declared                      WARNING
 6    anything else (unpublished, unmapped component, client...)   OK
====  ==========================================================  ========
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import IntEnum

from check_msdefender.core.models import Vulnerability
from check_msdefender.core.rce_ports import component_ports
from check_msdefender.services.exposure_file import HostExposure
from check_msdefender.services.intel_service import IntelCache, MsrcEntry

PRE_AUTH = "pre-auth"
AUTH = "auth"
CLIENT = "client"
_ACCESS_RANK = {PRE_AUTH: 0, AUTH: 1, CLIENT: 2}
_CVE_NUMBER = re.compile(r"^CVE-(\d+)-(\d+)$", re.IGNORECASE)


class Level(IntEnum):
    """The level of one RCE, ordered so that max() is the worst."""

    OK = 0
    WARNING = 1
    CRITICAL = 2


def access_type(vector: str) -> str:
    """
    Read the access type in a CVSS vector.

    ``AV:N/PR:N/UI:N`` is ``pre-auth``; ``AV:N/PR:L|H/UI:N`` is ``auth``; anything else (a user has
    to open something, local access) is ``client``. A missing vector is taken as ``pre-auth``: the
    check must rather report an RCE it cannot qualify than hide it.
    """
    fields = dict(part.split(":", 1) for part in vector.split("/") if ":" in part)
    if not {"AV", "PR", "UI"} <= fields.keys():
        return PRE_AUTH
    if fields["AV"] != "N" or fields["UI"] != "N":
        return CLIENT
    return PRE_AUTH if fields["PR"] == "N" else AUTH


@dataclass(frozen=True)
class RceFinding:
    """One RCE of the host, qualified."""

    cve: str
    tag: str
    cvss: float | None
    epss: float | None
    access: str
    user_interaction: bool
    ports: tuple[str, ...] | None
    published: tuple[str, ...]
    any_published: bool
    kev_date: str | None
    msrc_exploited: bool
    mitigations: tuple[str, ...]

    @property
    def is_published(self) -> bool:
        """Return True when an attacker on the Internet reaches the component."""
        if self.ports is None:
            return False
        return bool(self.published) if self.ports else self.any_published

    @property
    def exploited(self) -> bool:
        """Return True when the CVE is known to be exploited in the wild."""
        return self.kev_date is not None or self.msrc_exploited

    @property
    def level(self) -> Level:
        """Apply the decision table."""
        mitigated = bool(self.mitigations)
        reachable = self.is_published and self.access == PRE_AUTH
        if (reachable or self.exploited) and not mitigated:
            return Level.CRITICAL
        if reachable or self.exploited:
            return Level.WARNING
        if self.is_published and self.access == AUTH and not mitigated:
            return Level.WARNING
        return Level.OK

    def sort_key(
        self,
    ) -> tuple[int, bool, bool, int, float, float, tuple[int, int, str]]:
        """Order: level, exploited, published, access, CVSS and EPSS descending, CVE ascending."""
        return (
            -self.level,
            not self.exploited,
            not self.is_published,
            _ACCESS_RANK[self.access],
            -(self.cvss if self.cvss is not None else -1.0),
            -(self.epss if self.epss is not None else -1.0),
            _cve_key(self.cve),
        )

    def explanation(self) -> str:
        """Say why the RCE is reachable or not."""
        if self.access == CLIENT:
            return (
                "user interaction required"
                if self.user_interaction
                else "local access required"
            )
        if self.ports is None:
            return "no port mapping"
        if not self.ports:
            return (
                "all ports published"
                if self.any_published
                else "no fixed port, not published"
            )
        if self.published:
            return f"{', '.join(self.published)} published"
        return f"{', '.join(self.ports)} not published"

    def line(self) -> str:
        """Render the RCE as one line of the check output."""
        cvss = f"{self.cvss:.1f}" if self.cvss is not None else "n/a"
        parts = [
            f"{self.level.name} {self.cve} {cvss} {self.access} [{self.tag}] {self.explanation()}"
        ]
        if self.kev_date is not None:
            parts.append(f"KEV {self.kev_date}")
        elif self.msrc_exploited:
            parts.append("exploited (MSRC)")
        if self.mitigations:
            parts.append(f"mitigated: {', '.join(self.mitigations)}")
        parts.append(f"EPSS {self.epss:.3f}" if self.epss is not None else "EPSS n/a")
        # ' - ' and not ' | ': Nagios reads everything after a '|' as performance data.
        return " - ".join(parts)


def assess(
    vulnerabilities: list[Vulnerability], intel: IntelCache, exposure: HostExposure
) -> list[RceFinding]:
    """Qualify the vulnerabilities MSRC classes as RCE, sorted worst first."""
    findings = [
        _finding(vuln, entry, intel, exposure)
        for vuln in vulnerabilities
        if (entry := intel.msrc.get(vuln.id.upper())) is not None
    ]
    return sorted(findings, key=RceFinding.sort_key)


def _finding(
    vuln: Vulnerability, entry: MsrcEntry, intel: IntelCache, exposure: HostExposure
) -> RceFinding:
    """Qualify one RCE."""
    cve = vuln.id.upper()
    vector = entry.vector or vuln.vector or ""
    ports = component_ports(entry.tag)
    return RceFinding(
        cve=cve,
        tag=entry.tag,
        cvss=entry.base_score if entry.base_score is not None else vuln.cvss,
        epss=vuln.epss,
        access=access_type(vector),
        user_interaction="UI:R" in vector.split("/"),
        ports=ports,
        published=exposure.published(ports or ()),
        any_published=exposure.any_port,
        kev_date=intel.kev.get(cve),
        msrc_exploited=entry.exploited,
        mitigations=tuple(exposure.mitigations.get(cve, ())),
    )


def _cve_key(cve: str) -> tuple[int, int, str]:
    """Sort CVE numbers numerically (CVE-2026-84782 before CVE-2026-142748)."""
    match = _CVE_NUMBER.match(cve)
    if match is None:
        return (10**9, 0, cve)
    return (int(match.group(1)), int(match.group(2)), cve)

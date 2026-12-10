"""Data models for check_msdefender."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Any, Protocol, TypedDict

# ---------------------------------------------------------------------------
# TypedDict definitions for Microsoft Defender API JSON responses
# ---------------------------------------------------------------------------


class MachineDict(TypedDict, total=False):
    """Single machine object returned by the Defender API."""

    id: str
    computerDnsName: str
    osPlatform: str
    osVersion: str
    healthStatus: str
    riskScore: str
    onboardingStatus: str
    lastSeen: str


class MachineListResponse(TypedDict):
    """Response from endpoints that return a list of machines."""

    value: list[MachineDict]


class AlertDict(TypedDict, total=False):
    """Single alert object returned by the Defender API."""

    id: str
    machineId: str
    computerDnsName: str
    incidentId: int
    status: str
    title: str
    alertCreationTime: str
    severity: str


class AlertListResponse(TypedDict):
    """Response from the alerts endpoint."""

    value: list[AlertDict]


class VulnerabilityDict(TypedDict, total=False):
    """Single vulnerability object returned by the Defender API."""

    id: str
    name: str
    severity: str
    description: str
    cvssV3: float
    cvssVector: str
    epss: float


class VulnerabilityListResponse(TypedDict):
    """Response from the vulnerabilities endpoint."""

    value: list[VulnerabilityDict]


class ProductVulnerabilityDict(TypedDict, total=False):
    """Single product/software vulnerability object."""

    deviceId: str
    softwareName: str
    softwareVersion: str
    softwareVendor: str
    cveId: str
    cvssScore: float
    diskPaths: list[str]
    registryPaths: list[str]
    vulnerabilitySeverityLevel: str


class ProductListResponse(TypedDict):
    """Response from the products/software vulnerabilities endpoint."""

    value: list[ProductVulnerabilityDict]


# ---------------------------------------------------------------------------
# Service result TypedDicts
# ---------------------------------------------------------------------------


class ServiceResult(TypedDict, total=False):
    """
    Common service result shape.

    ``value`` feeds the command's thresholds and ``details`` the multi-line output. The optional
    keys add metrics next to it: ``metrics`` are graphed only, ``bounded_metrics`` carry their own
    ``(name, value, warning, critical)`` thresholds, and ``metric_states`` forces the state of a
    named metric (a Nagios state code) without giving it a threshold.
    """

    value: int
    details: list[str]
    metrics: list[tuple[str, float]]
    bounded_metrics: list[tuple[str, float, float | None, float | None]]
    metric_states: dict[str, int]


class CveInfo(TypedDict):
    """CVE information dictionary."""

    cve_id: str
    severity: str


class SoftwareEntry(TypedDict):
    """Aggregated software vulnerability entry."""

    name: str
    version: str
    vendor: str
    cves: list[CveInfo]
    paths: set[str]
    registryPaths: set[str]
    max_cvss: float
    severities: list[str]


class ProductsResult(TypedDict, total=False):
    """Extended result returned by ProductsService."""

    value: int
    details: list[str]
    vulnerable_count: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    total_cves: int
    total_software: int
    # Path verification (products --verify-paths). raw_value is the score before any
    # stale entry was taken out: it stays graphed so the curve does not lie by omission.
    raw_value: int
    stale_value: int
    stale_count: int
    unverified_count: int
    verify_error: str
    # Exclusion rules (products --exclude-file): what the operator's rules took out.
    # value = raw_value - stale_value - excluded_value.
    excluded_value: int
    excluded_count: int
    metrics: list[tuple[str, int]]


# ---------------------------------------------------------------------------
# Protocol for the Defender client (used by services instead of Any)
# ---------------------------------------------------------------------------


class DefenderClientProtocol(Protocol):
    """Protocol describing the Defender API client methods used by services."""

    def get_machine_by_dns_name(self, dns_name: str) -> MachineListResponse:
        """Get machine information by DNS name."""
        ...

    def get_machine_by_id(self, machine_id: str) -> MachineDict:
        """Get machine information by machine ID."""
        ...

    def get_machine_vulnerabilities(self, machine_id: str) -> VulnerabilityListResponse:
        """Get vulnerabilities for a machine."""
        ...

    def list_machines(self) -> MachineListResponse:
        """Get list of all machines."""
        ...

    def get_alerts(self) -> AlertListResponse:
        """Get alerts from Microsoft Defender."""
        ...

    def get_machine_alerts(self, machine_id: str) -> AlertListResponse:
        """Get alerts related to a specific machine."""
        ...

    def get_products(self) -> ProductListResponse:
        """Get installed products for a machine."""
        ...

    def get_incident_alerts(self, incident_id: int) -> AlertListResponse:
        """Get every alert of an incident, evidence included."""
        ...

    def get_alert(self, alert_id: str) -> AlertDict:
        """Get one alert by id, evidence included."""
        ...

    def get_alert_related(self, alert_id: str, entity: str) -> Any:
        """Get the entities of one kind related to an alert."""
        ...


# ---------------------------------------------------------------------------
# Existing dataclass models
# ---------------------------------------------------------------------------


class OnboardingStatus(Enum):
    """Onboarding status enumeration."""

    ONBOARDED = 0
    INSUFFICIENT_INFO = 1
    UNKNOWN = 2


@dataclass
class Machine:
    """Machine data model."""

    id: str
    computer_dns_name: str
    last_seen: datetime | None = None
    onboarding_status: OnboardingStatus | None = None


@dataclass
class Vulnerability:
    """Vulnerability data model."""

    id: str
    severity: str
    title: str
    description: str | None = None
    cvss: float | None = None
    epss: float | None = None
    vector: str | None = None


@dataclass
class VulnerabilityScore:
    """Vulnerability score calculation."""

    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0

    @property
    def total_score(self) -> int:
        """Calculate total weighted score."""
        return self.critical * 100 + self.high * 10 + self.medium * 5 + self.low * 1

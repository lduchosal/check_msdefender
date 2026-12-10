"""
What a host exposes to the Internet, as the operator declares it for ``vulnerabilities --rce``.

One directive per line, ``#`` opens a comment::

    # directive  host (fnmatch)        argument            argument
    publish      web01.example.test    tcp/443
    publish      edge*.example.test    any
    mitigate     web01.example.test    CVE-2026-142748     waf-rule-99020

The host is an ``fnmatch`` pattern compared, ignoring case, to the name given with ``-d``. Any
other form is a configuration error: the check must end UNKNOWN rather than silently treat a host
as unexposed.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from pathlib import Path

from check_msdefender.core.exceptions import ConfigurationError

# Same comment rule as the products exclusion file: '#' at the start or after whitespace.
_COMMENT = re.compile(r"(?:^|\s)#.*$")
_PORT = re.compile(r"^(tcp|udp)/(\d{1,5})$")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_MAX_PORT = 65535
_ANY = "any"


@dataclass(frozen=True)
class Publication:
    """A ``publish`` line: the host pattern and the port it publishes (None for ``any``)."""

    host: str
    port: str | None
    line: int


@dataclass(frozen=True)
class Mitigation:
    """A ``mitigate`` line: a workaround in place for one CVE on the matching hosts."""

    host: str
    cve: str
    label: str
    line: int


@dataclass(frozen=True)
class HostExposure:
    """What one host publishes and which CVEs carry a declared workaround."""

    any_port: bool = False
    ports: frozenset[str] = frozenset()
    mitigations: dict[str, list[str]] = field(default_factory=dict[str, list[str]])

    def published(self, ports: tuple[str, ...]) -> tuple[str, ...]:
        """Return those of ``ports`` the host publishes, in the order given."""
        if self.any_port:
            return ports
        return tuple(port for port in ports if port in self.ports)


@dataclass
class Exposure:
    """Every directive of an exposure file."""

    publications: list[Publication] = field(default_factory=list[Publication])
    mitigations: list[Mitigation] = field(default_factory=list[Mitigation])
    source: str = ""

    def for_host(self, host: str | None) -> HostExposure:
        """Return the exposure of one host; a host with no name publishes nothing."""
        if not host:
            return HostExposure()
        name = host.lower()
        publications = [
            p for p in self.publications if fnmatch.fnmatchcase(name, p.host)
        ]
        labels: dict[str, list[str]] = {}
        for mitigation in self.mitigations:
            if fnmatch.fnmatchcase(name, mitigation.host):
                labels.setdefault(mitigation.cve, []).append(mitigation.label)
        return HostExposure(
            any_port=any(p.port is None for p in publications),
            ports=frozenset(p.port for p in publications if p.port is not None),
            mitigations=labels,
        )


def load_exposure(path: str) -> Exposure:
    """
    Read and parse an exposure file.

    Raises:
        ConfigurationError: the file cannot be read, or one of its lines is invalid.
    """
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigurationError(f"exposure file {path}: cannot read: {exc}") from exc
    return parse_exposure(text, path)


def parse_exposure(text: str, source: str = "<exposure file>") -> Exposure:
    """
    Parse an exposure file; blank and comment lines are skipped.

    Raises:
        ConfigurationError: a line is not a valid ``publish`` or ``mitigate`` directive.
    """
    exposure = Exposure(source=source)
    for number, raw in enumerate(text.splitlines(), start=1):
        line = _COMMENT.sub("", raw).strip()
        if not line:
            continue
        fields = line.split(None, 3)
        directive = fields[0].lower()
        if directive == "publish":
            exposure.publications.append(_publication(fields, number, source))
        elif directive == "mitigate":
            exposure.mitigations.append(_mitigation(fields, number, source))
        else:
            raise ConfigurationError(
                _where(source, number, f"unknown directive {fields[0]!r}")
            )
    return exposure


def _publication(fields: list[str], number: int, source: str) -> Publication:
    """Build a ``publish <host> <tcp|udp>/<port>|any`` directive."""
    if len(fields) != 3:
        raise ConfigurationError(
            _where(
                source,
                number,
                "expected 'publish <host> <tcp|udp>/<port>' or 'publish <host> any'",
            )
        )
    target = fields[2].lower()
    if target == _ANY:
        return Publication(fields[1].lower(), None, number)
    match = _PORT.match(target)
    if match is None or not 1 <= int(match.group(2)) <= _MAX_PORT:
        raise ConfigurationError(_where(source, number, f"invalid port {fields[2]!r}"))
    return Publication(
        fields[1].lower(), f"{match.group(1)}/{int(match.group(2))}", number
    )


def _mitigation(fields: list[str], number: int, source: str) -> Mitigation:
    """Build a ``mitigate <host> <CVE> <label>`` directive."""
    if len(fields) != 4:
        raise ConfigurationError(
            _where(source, number, "expected 'mitigate <host> <CVE> <label>'")
        )
    if _CVE.match(fields[2]) is None:
        raise ConfigurationError(_where(source, number, f"invalid CVE {fields[2]!r}"))
    return Mitigation(fields[1].lower(), fields[2].upper(), fields[3], number)


def _where(source: str, number: int, message: str) -> str:
    """Return the message for one invalid line, quoting its number."""
    return f"exposure file {source} line {number}: {message}"

"""
Which ports a Microsoft component listens on, keyed by the MSRC ``tag``.

``vulnerabilities --rce`` crosses these ports with what the operator publishes on the Internet
(``--exposure-file``) to tell a remote code execution an attacker can reach from one they cannot.
The MSRC tag is compared exactly, ignoring case. A component missing from the table is never
considered published; a component mapped to no port at all (``Windows TCP/IP``) is published only by
a ``publish <host> any`` line.
"""

from __future__ import annotations

_WEB = ("tcp/80", "tcp/443")
_VPN = ("tcp/443", "tcp/1723", "udp/500", "udp/4500", "udp/1701")
_RDP = ("tcp/3389", "udp/3389")
_SMB = ("tcp/445",)
_DNS = ("tcp/53", "udp/53")
_DIRECTORY = ("tcp/88", "udp/88", "tcp/389", "udp/389", "tcp/636")

COMPONENT_PORTS: dict[str, tuple[str, ...]] = {
    ".net framework": _WEB,
    ".net": _WEB,
    ".net and visual studio": _WEB,
    "asp.net": _WEB,
    "windows internet information services": _WEB,
    "windows http.sys": _WEB,
    "microsoft office sharepoint": _WEB,
    "microsoft exchange server": ("tcp/25", "tcp/80", "tcp/443"),
    "remote desktop gateway service": ("tcp/443", "udp/3391"),
    "windows remote desktop services": _RDP,
    "windows remote desktop": _RDP,
    "windows routing and remote access service (rras)": _VPN,
    "windows secure socket tunneling protocol (sstp)": _VPN,
    "windows ike extension": ("udp/500", "udp/4500"),
    "openssh for windows": ("tcp/22",),
    "sql server": ("tcp/1433",),
    "windows smb server": _SMB,
    "windows smb": _SMB,
    "microsoft quic": ("udp/443",),
    "role: dns server": _DNS,
    "windows dns": _DNS,
    "windows kerberos": _DIRECTORY,
    "active directory domain services": _DIRECTORY,
    "windows ldap - lightweight directory access protocol": _DIRECTORY,
    "windows tcp/ip": (),
}


def component_ports(tag: str) -> tuple[str, ...] | None:
    """Return the ports of an MSRC component, None when the component is not in the table."""
    return COMPONENT_PORTS.get(tag.strip().lower())

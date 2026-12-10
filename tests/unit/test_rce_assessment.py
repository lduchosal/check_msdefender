"""Unit tests of the RCE qualification: exposure file, port table, access type, decision table."""

from pathlib import Path

import pytest

from check_msdefender.core.exceptions import ConfigurationError
from check_msdefender.core.models import Vulnerability
from check_msdefender.core.rce_ports import component_ports
from check_msdefender.services.exposure_file import (
    Exposure,
    HostExposure,
    load_exposure,
    parse_exposure,
)
from check_msdefender.services.intel_service import IntelCache, MsrcEntry
from check_msdefender.services.rce_assessment import (
    AUTH,
    CLIENT,
    PRE_AUTH,
    Level,
    access_type,
    assess,
)

PRE_AUTH_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
AUTH_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
UI_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"
LOCAL_VECTOR = "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


class TestExposureFile:
    """The parser of --exposure-file."""

    def test_parses_directives_and_comments(self):
        """Publish, any and mitigate lines; comments and blank lines are skipped."""
        exposure = parse_exposure(
            "# header\n\n"
            "publish   WEB01.example.test   TCP/0443   # trailing comment\n"
            "publish   edge*.example.test   any\n"
            "mitigate  web01.example.test   cve-2026-142748   waf rule 99020\n"
        )

        web = exposure.for_host("web01.example.test")
        assert web.ports == frozenset({"tcp/443"})
        assert not web.any_port
        assert web.mitigations == {"CVE-2026-142748": ["waf rule 99020"]}
        assert exposure.for_host("EDGE3.example.test").any_port
        assert exposure.for_host("other.example.test") == HostExposure()
        assert exposure.for_host(None) == HostExposure()

    @pytest.mark.parametrize(
        ("line", "message"),
        [
            ("publish web01 tcp/abc", "line 1: invalid port 'tcp/abc'"),
            ("publish web01 tcp/0", "line 1: invalid port 'tcp/0'"),
            ("publish web01 tcp/65536", "line 1: invalid port 'tcp/65536'"),
            ("publish web01 sctp/80", "line 1: invalid port 'sctp/80'"),
            ("publish web01", "line 1: expected 'publish <host>"),
            ("publish web01 tcp/80 extra", "line 1: expected 'publish <host>"),
            (
                "mitigate web01 CVE-2026-1000",
                "line 1: expected 'mitigate <host> <CVE> <label>'",
            ),
            ("mitigate web01 KB5000 label", "line 1: invalid CVE 'KB5000'"),
            ("expose web01 tcp/80", "line 1: unknown directive 'expose'"),
        ],
    )
    def test_invalid_lines(self, line, message):
        """Every malformed line is a configuration error quoting its number."""
        with pytest.raises(ConfigurationError, match=f"exposure file f.conf {message}"):
            parse_exposure(line, "f.conf")

    def test_line_number_counts_comments(self, tmp_path):
        """The line number is the file's, comments and blank lines included."""
        path = tmp_path / "e.conf"
        path.write_text("# c\n\npublish web01 udp/x\n", encoding="utf-8")

        with pytest.raises(ConfigurationError, match="line 3: invalid port 'udp/x'"):
            load_exposure(str(path))

    def test_unreadable_file(self, tmp_path):
        """A missing file is a configuration error."""
        with pytest.raises(ConfigurationError, match="cannot read"):
            load_exposure(str(tmp_path / "missing.conf"))

    def test_shipped_example_parses(self):
        """exposure.conf.example stays valid: the operator copies it as a starting point."""
        example = Path(__file__).parents[2] / "exposure.conf.example"

        exposure = load_exposure(str(example))

        assert exposure.for_host("web01.example.test").mitigations == {
            "CVE-2026-142748": ["waf-rule-99020"]
        }
        assert exposure.for_host("edge1.example.test").any_port

    def test_published_keeps_component_order(self):
        """Published ports come back in the order of the component, not of the file."""
        host = Exposure().for_host("x")
        assert host.published(("tcp/80",)) == ()
        host = parse_exposure("publish x tcp/443\npublish x tcp/80\n").for_host("x")
        assert host.published(("tcp/80", "tcp/443", "tcp/25")) == ("tcp/80", "tcp/443")


class TestPortTable:
    """The component -> ports table."""

    def test_exact_case_insensitive(self):
        """Tags match exactly, ignoring case."""
        assert component_ports(".NET Framework") == ("tcp/80", "tcp/443")
        assert component_ports("microsoft exchange server") == (
            "tcp/25",
            "tcp/80",
            "tcp/443",
        )
        assert component_ports("Windows TCP/IP") == ()
        assert component_ports("Windows OLE") is None
        assert component_ports(".NET Framework 4") is None


class TestAccessType:
    """The access type read from the CVSS vector."""

    @pytest.mark.parametrize(
        ("vector", "expected"),
        [
            (PRE_AUTH_VECTOR, PRE_AUTH),
            (AUTH_VECTOR, AUTH),
            ("CVSS:3.1/AV:N/AC:L/PR:H/UI:N", AUTH),
            (UI_VECTOR, CLIENT),
            (LOCAL_VECTOR, CLIENT),
            ("CVSS:3.1/AV:A/AC:L/PR:N/UI:N", CLIENT),
            ("", PRE_AUTH),
            ("garbage", PRE_AUTH),
        ],
    )
    def test_access_type(self, vector, expected):
        """Pre-auth, auth or client; an unreadable vector is reported, not hidden."""
        assert access_type(vector) == expected


def _assess_one(
    tag: str = ".NET Framework",
    vector: str = PRE_AUTH_VECTOR,
    exposure: str = "",
    kev: bool = False,
    msrc_exploited: bool = False,
    epss: float | None = 0.5,
):
    """Qualify one CVE on host h under the given exposure lines."""
    cve = "CVE-2026-1000"
    intel = IntelCache(
        msrc={
            cve: MsrcEntry(
                tag=tag, vector=vector, base_score=9.8, exploited=msrc_exploited
            )
        },
        kev={cve: "2026-07-22"} if kev else {},
    )
    vuln = Vulnerability(id=cve, severity="Critical", title=cve, cvss=8.0, epss=epss)
    (finding,) = assess([vuln], intel, parse_exposure(exposure).for_host("h"))
    return finding


class TestDecisionTable:
    """The six rows of the decision table, and the explanation of each line."""

    def test_row1_pre_auth_published(self):
        """Pre-auth, published, no workaround -> CRITICAL."""
        assert _assess_one(exposure="publish h tcp/443").level == Level.CRITICAL

    def test_row2_exploited_unpublished(self):
        """Actively exploited, even unreachable and client-side -> CRITICAL."""
        finding = _assess_one(vector=UI_VECTOR, msrc_exploited=True)
        assert finding.level == Level.CRITICAL
        assert finding.line().endswith(
            "user interaction required - exploited (MSRC) - EPSS 0.500"
        )

    def test_row3_pre_auth_published_mitigated(self):
        """Pre-auth, published, workaround -> WARNING."""
        finding = _assess_one(
            exposure="publish h tcp/443\nmitigate h CVE-2026-1000 waf"
        )
        assert finding.level == Level.WARNING

    def test_row4_auth_published(self):
        """Auth, published, no workaround -> WARNING."""
        assert (
            _assess_one(vector=AUTH_VECTOR, exposure="publish h any").level
            == Level.WARNING
        )

    def test_row4_auth_published_mitigated_is_ok(self):
        """Auth, published, with a workaround falls through to OK."""
        finding = _assess_one(
            vector=AUTH_VECTOR, exposure="publish h any\nmitigate h CVE-2026-1000 x"
        )
        assert finding.level == Level.OK

    def test_row5_exploited_mitigated(self):
        """Exploited with a workaround -> WARNING."""
        finding = _assess_one(kev=True, exposure="mitigate h CVE-2026-1000 isolated")
        assert finding.level == Level.WARNING
        assert " - KEV 2026-07-22 - mitigated: isolated - " in finding.line()

    def test_row6_unpublished(self):
        """Nothing published -> OK, still listed."""
        assert _assess_one().level == Level.OK

    def test_unmapped_component_is_never_published(self):
        """A component outside the table stays OK even on a host published on any port."""
        finding = _assess_one(tag="Windows OLE", exposure="publish h any")
        assert finding.level == Level.OK
        assert finding.explanation() == "no port mapping"

    def test_tcpip_published_only_by_any(self):
        """Windows TCP/IP has no fixed port: only 'publish any' reaches it."""
        unpublished = _assess_one(tag="Windows TCP/IP", exposure="publish h tcp/443")
        published = _assess_one(tag="Windows TCP/IP", exposure="publish h any")
        assert unpublished.level == Level.OK
        assert unpublished.explanation() == "no fixed port, not published"
        assert published.level == Level.CRITICAL
        assert published.explanation() == "all ports published"

    def test_local_vector_explanation(self):
        """A local vector says so rather than claiming user interaction."""
        assert _assess_one(vector=LOCAL_VECTOR).explanation() == "local access required"

    def test_missing_epss_and_score(self):
        """Missing EPSS and CVSS read n/a."""
        intel = IntelCache(
            msrc={"CVE-2026-1000": MsrcEntry("X", PRE_AUTH_VECTOR, None, False)}
        )
        vuln = Vulnerability(id="cve-2026-1000", severity="High", title="t")
        (finding,) = assess([vuln], intel, HostExposure())
        assert (
            finding.line()
            == "OK CVE-2026-1000 n/a pre-auth [X] no port mapping - EPSS n/a"
        )

    def test_defender_vector_when_msrc_has_none(self):
        """The Defender vector stands in for a missing MSRC one."""
        intel = IntelCache(msrc={"CVE-2026-1000": MsrcEntry("X", "", 9.0, False)})
        vuln = Vulnerability(
            id="CVE-2026-1000", severity="High", title="t", vector=UI_VECTOR
        )
        (finding,) = assess([vuln], intel, HostExposure())
        assert finding.access == CLIENT


class TestOrdering:
    """The order of the RCE lines."""

    def test_sort_order(self):
        """Level, exploited, published, access, CVSS, EPSS, then CVE number."""
        cves = {
            "CVE-2026-142748": MsrcEntry(".NET", PRE_AUTH_VECTOR, 9.8, False),
            "CVE-2026-84782": MsrcEntry(".NET", PRE_AUTH_VECTOR, 9.8, False),
            "CVE-2026-5": MsrcEntry("SQL Server", AUTH_VECTOR, 9.8, False),
            "CVE-2026-6": MsrcEntry("SQL Server", PRE_AUTH_VECTOR, 7.0, False),
            "CVE-2026-7": MsrcEntry("SQL Server", PRE_AUTH_VECTOR, 7.0, False),
            "CVE-2026-8": MsrcEntry("X", UI_VECTOR, 9.9, True),
        }
        epss = {"CVE-2026-6": 0.1, "CVE-2026-7": 0.9}
        vulns = [
            Vulnerability(id=cve, severity="High", title=cve, epss=epss.get(cve, 0.0))
            for cve in cves
        ]
        findings = assess(
            vulns,
            IntelCache(msrc=cves),
            parse_exposure("publish h tcp/443").for_host("h"),
        )

        assert (
            [f.cve for f in findings]
            == [
                "CVE-2026-8",  # CRITICAL, exploited before not exploited
                "CVE-2026-84782",  # CRITICAL published pre-auth, CVE numbers compared numerically
                "CVE-2026-142748",
                "CVE-2026-7",  # OK, pre-auth, same CVSS: higher EPSS first
                "CVE-2026-6",
                "CVE-2026-5",  # OK, auth after pre-auth despite its higher CVSS
            ]
        )

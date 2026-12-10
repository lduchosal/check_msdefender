"""
End-to-end tests of 'vulnerabilities --rce' through the CLI (ken #1303, spec tests 4 to 10).

Defender is mocked with the recorded answers of tests/fixtures/rce; the intel cache is written by
IntelUpdater from the MSRC and KEV fixtures. No test touches the network.

The spec separates the fields of an RCE line with ' | '. nagiosplugin strips every '|' from the
output (Nagios reads what follows a pipe as performance data), so the lines use ' - ' instead.
"""

import configparser
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

import pytest
from click.testing import CliRunner

from check_msdefender.cli import main
from check_msdefender.services.intel_service import IntelUpdater

FIXTURES = Path(__file__).parent.parent / "fixtures" / "rce"
CMD = "check_msdefender.cli.commands.vulnerabilities"

WEB01_RCE = [
    "OK CVE-2026-125570 9.8 pre-auth [OpenSSH for Windows] tcp/22 not published - EPSS 0.000",
    (
        "OK CVE-2026-132566 9.8 pre-auth [Windows Kerberos] tcp/88, udp/88, tcp/389, udp/389, tcp/636 "
        "not published - EPSS 0.000"
    ),
    (
        "OK CVE-2026-122899 8.8 client [Microsoft Windows Search Component] user interaction required "
        "- EPSS 0.000"
    ),
]
WEB01_DETAILS = [
    "CVE-2026-142748: Improper control of code generation in the .NET Framework can CRITICAL",
    "CVE-2026-132566: An out-of-bounds write vulnerability in Windows Kerberos could allow an CRITICAL",
    "CVE-2026-125570: A stack-based buffer overflow exists in OpenSSH for Windows. An CRITICAL",
    "CVE-2026-122899: An untrusted pointer dereference vulnerability exists in the Microsoft Windows HIGH",
    "CVE-2026-84782: OpenSSL contains a flaw in the Datagram Transport Layer Security HIGH",
]


def _fixture(name: str) -> dict:
    """Load a JSON fixture of the RCE test data."""
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _response(body: dict) -> Mock:
    """Build a requests-like response returning ``body``."""
    response = Mock(ok=True, status_code=200)
    response.json.return_value = body
    return response


@pytest.fixture
def intel_dir(tmp_path):
    """An intel cache written now from the MSRC and KEV fixtures."""
    return _write_cache(tmp_path / "intel", datetime.now(timezone.utc))


def _write_cache(directory: Path, fetched_at: datetime) -> Path:
    """Write the cache as 'intel update' would have at ``fetched_at``."""
    session = Mock()
    session.get.side_effect = [
        _response(_fixture("msrc_rce_page.json")),
        _response(_fixture("kev.json")),
    ]
    assert (
        IntelUpdater(str(directory), session=session, now=fetched_at).update()[0] == 0
    )
    return directory


def _client(defender_fixture: str) -> Mock:
    """A Defender client answering the recorded vulnerabilities of one host."""
    client = Mock()
    client.get_machine_by_dns_name.return_value = {"value": [{"id": "machine-1"}]}
    client.get_machine_by_id.return_value = {"computerDnsName": "web01.example.test"}
    client.get_machine_vulnerabilities.return_value = _fixture(defender_fixture)
    return client


def _run(
    args: list[str], client: Mock, config: configparser.ConfigParser | None = None
):
    """Run the CLI with Defender mocked; return the result and the client constructor mock."""
    with (
        patch(f"{CMD}.load_config", return_value=config or configparser.ConfigParser()),
        patch(f"{CMD}.get_authenticator"),
        patch(f"{CMD}.DefenderClient", return_value=client) as constructor,
    ):
        result = CliRunner().invoke(main, ["vulnerabilities", *args])
    return result, constructor


def _rce_args(
    host: str, intel_dir: Path, exposure: str | None = "exposure.conf"
) -> list[str]:
    """Arguments of a --rce check of ``host``."""
    args = ["-d", host, "--rce", "--intel-dir", str(intel_dir)]
    if exposure:
        args += ["--exposure-file", str(FIXTURES / exposure)]
    return args


def _lines(output: str) -> tuple[list[str], str]:
    """Split the output into its lines (perfdata removed) and the perfdata."""
    text, _, perfdata = output.rstrip("\n").rpartition(" | ")
    return text.split("\n"), perfdata


def _perf(perfdata: str) -> dict[str, str]:
    """Map each perfdata label to its value (thresholds dropped)."""
    return {
        item.split("=")[0]: item.split("=")[1].split(";")[0]
        for item in perfdata.split()
    }


class TestSpecScenarios:
    """The worked example of the spec and its variants."""

    def test_4_web01_published_iis_is_critical(self, intel_dir):
        """Test 4: NemesIIS on a host publishing 80/443 is the one CRITICAL, code 2."""
        result, _ = _run(
            _rce_args("web01.example.test", intel_dir), _client("defender_web01.json")
        )

        lines, perfdata = _lines(result.output)
        assert result.exit_code == 2
        assert lines == [
            "DEFENDER CRITICAL - RCE: 1 critical, 0 warning, 4 listed - Vulnerabilities: 5, score: 320",
            (
                "CRITICAL CVE-2026-142748 9.8 pre-auth [.NET Framework] tcp/80, tcp/443 published "
                "- EPSS 0.000"
            ),
            *WEB01_RCE,
            *WEB01_DETAILS,
        ]
        perf = _perf(perfdata)
        assert perf["vulnerabilities"] == "320"
        assert perf["rce_critical"] == "1"
        assert perf["rce_warning"] == "0"
        assert perf["rce_total"] == "4"
        assert "rce_critical=1;;0" in perfdata
        assert "rce_warning=0;0" in perfdata
        assert (
            "vulnerabilities=320 " in perfdata + " "
        )  # no score thresholds by default

    def test_5_mitigated_is_warning(self, intel_dir):
        """Test 5: a declared workaround turns the CRITICAL into a WARNING, code 1."""
        result, _ = _run(
            _rce_args("web01.example.test", intel_dir, "exposure_mitigated.conf"),
            _client("defender_web01.json"),
        )

        lines, _ = _lines(result.output)
        assert result.exit_code == 1
        assert lines[:5] == [
            "DEFENDER WARNING - RCE: 0 critical, 1 warning, 4 listed - Vulnerabilities: 5, score: 320",
            (
                "WARNING CVE-2026-142748 9.8 pre-auth [.NET Framework] tcp/80, tcp/443 published "
                "- mitigated: waf-rule-99020 - EPSS 0.000"
            ),
            *WEB01_RCE,
        ]

    def test_6_kev_is_critical_even_unpublished(self, intel_dir):
        """Test 6: sp01 publishes nothing, but its CVE is in KEV -> CRITICAL, code 2."""
        result, _ = _run(
            _rce_args("sp01.example.test", intel_dir), _client("defender_sp01.json")
        )

        lines, _ = _lines(result.output)
        assert result.exit_code == 2
        assert lines[:2] == [
            "DEFENDER CRITICAL - RCE: 1 critical, 0 warning, 1 listed - Vulnerabilities: 1, score: 100",
            (
                "CRITICAL CVE-2026-50522 9.8 pre-auth [Microsoft Office SharePoint] tcp/80, tcp/443 "
                "not published - KEV 2026-07-22 - EPSS 0.930"
            ),
        ]

    @pytest.mark.parametrize("case", ["default", "thresholds"])
    def test_7_without_rce_unchanged_since_1_4_37(self, case):
        """Test 7: without --rce, output and exit code match the 1.4.37 reference byte for byte."""
        reference = _fixture("reference_1.4.37_web01.json")[case]

        result, _ = _run(
            ["-d", "web01.example.test", *reference["args"]],
            _client("defender_web01.json"),
        )

        assert result.exit_code == reference["exit_code"]
        assert result.output == reference["output"]

    def test_8_missing_cache_is_unknown_without_defender_call(self, tmp_path):
        """Test 8: no cache -> UNKNOWN before Defender is even built."""
        client = _client("defender_web01.json")

        result, constructor = _run(
            _rce_args("web01.example.test", tmp_path / "none"), client
        )

        assert result.exit_code == 3
        assert result.output == (
            f"UNKNOWN: RCE intel cache missing in {tmp_path / 'none'}: "
            "run 'check_msdefender intel update'\n"
        )
        constructor.assert_not_called()
        client.get_machine_vulnerabilities.assert_not_called()

    def test_9_invalid_exposure_line_is_unknown(self, intel_dir, tmp_path):
        """Test 9: an invalid port is reported with its line number, before any Defender call."""
        exposure = tmp_path / "bad.conf"
        exposure.write_text("publish web01.example.test tcp/abc\n", encoding="utf-8")
        args = ["-d", "web01.example.test", "--rce", "--intel-dir", str(intel_dir)]

        result, constructor = _run(
            [*args, "--exposure-file", str(exposure)], _client("defender_web01.json")
        )

        assert result.exit_code == 3
        assert (
            result.output
            == f"UNKNOWN: exposure file {exposure} line 1: invalid port 'tcp/abc'\n"
        )
        constructor.assert_not_called()

    def test_10_stale_cache_adds_a_line(self, tmp_path):
        """Test 10: a 9-day-old cache with max_age_days=7 adds the stale line in second position."""
        intel_dir = _write_cache(
            tmp_path / "intel",
            datetime.now(timezone.utc) - timedelta(days=9, minutes=1),
        )
        config = configparser.ConfigParser()
        config.read_string("[intel]\nmax_age_days = 7\n")

        result, _ = _run(
            _rce_args("web01.example.test", intel_dir),
            _client("defender_web01.json"),
            config,
        )

        lines, perfdata = _lines(result.output)
        assert result.exit_code == 2
        assert lines[:3] == [
            "DEFENDER CRITICAL - RCE: 1 critical, 0 warning, 4 listed - Vulnerabilities: 5, score: 320",
            "RCE intel stale: msrc_rce.json 9 days old",
            "RCE intel stale: kev.json 9 days old",
        ]
        assert lines[3].startswith("CRITICAL CVE-2026-142748")
        assert _perf(perfdata)["intel_age_hours"] == "216"


class TestRceEdges:
    """Behaviours around the scenarios of the spec."""

    def test_stale_cache_alone_is_warning(self, tmp_path):
        """A stale cache raises an otherwise OK host to WARNING."""
        intel_dir = _write_cache(
            tmp_path / "intel",
            datetime.now(timezone.utc) - timedelta(days=8, minutes=1),
        )

        result, _ = _run(
            _rce_args("other.example.test", intel_dir, exposure=None),
            _client("defender_web01.json"),
        )

        assert result.exit_code == 1
        assert result.output.startswith(
            "DEFENDER WARNING - RCE: 0 critical, 0 warning, 4 listed - Vulnerabilities: 5, score: 320\n"
            "RCE intel stale: msrc_rce.json 8 days old\n"
        )

    def test_score_thresholds_still_apply_when_given(self, intel_dir):
        """-W/-C given with --rce apply to the score; the worst state wins."""
        result, _ = _run(
            [
                *_rce_args("other.example.test", intel_dir, exposure=None),
                "-W",
                "100",
                "-C",
                "1000",
            ],
            _client("defender_web01.json"),
        )

        assert result.exit_code == 1
        assert "vulnerabilities=320;100.0;1000.0" in result.output

    def test_no_exposure_file_publishes_nothing(self, intel_dir):
        """Without --exposure-file, NemesIIS on web01 is only listed."""
        result, _ = _run(
            _rce_args("web01.example.test", intel_dir, exposure=None),
            _client("defender_web01.json"),
        )

        assert result.exit_code == 0
        assert (
            "OK CVE-2026-142748 9.8 pre-auth [.NET Framework] tcp/80, tcp/443 not published"
            in (result.output)
        )

    def test_machine_id_resolves_the_host_name(self, intel_dir):
        """With -m only, the name Defender knows is matched against the exposure file."""
        client = _client("defender_web01.json")
        args = ["-m", "machine-1", "--rce", "--intel-dir", str(intel_dir)]

        result, _ = _run(
            [*args, "--exposure-file", str(FIXTURES / "exposure.conf")], client
        )

        assert result.exit_code == 2
        client.get_machine_by_id.assert_called_once_with("machine-1")
        client.get_machine_vulnerabilities.assert_called_once_with("machine-1")

    def test_rce_options_require_rce(self):
        """--exposure-file without --rce is refused rather than silently ignored."""
        result, constructor = _run(
            ["-d", "web01.example.test", "--exposure-file", "x.conf"],
            _client("defender_web01.json"),
        )

        assert result.exit_code == 3
        assert (
            result.output == "UNKNOWN: --exposure-file and --intel-dir require --rce\n"
        )
        constructor.assert_not_called()

    def test_intel_dir_from_config(self, intel_dir):
        """[intel] dir is used when --intel-dir is absent."""
        config = configparser.ConfigParser()
        config.read_string(f"[intel]\ndir = {intel_dir}\n")

        result, _ = _run(
            ["-d", "sp01.example.test", "--rce"], _client("defender_sp01.json"), config
        )

        assert result.exit_code == 2

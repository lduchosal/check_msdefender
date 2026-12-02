"""Unit tests for products --exclude-file: parsing, matching, and its effect on the score."""

import configparser
from unittest.mock import Mock, patch

import pytest
from click.testing import CliRunner

from check_msdefender.cli import main
from check_msdefender.core.exceptions import ConfigurationError
from check_msdefender.core.models import SoftwareEntry
from check_msdefender.services.products_exclusions import (
    ExclusionRule,
    ProductsExclusions,
    load_exclusions,
    parse_exclusions,
)
from check_msdefender.services.products_service import ProductsService
from check_msdefender.services.products_verifier import StaleEntry, VerificationOutcome

_RULES = """\
# Microsoft-managed copies of OpenSSL
openssl  *\\windows\\winsxs\\*
openssl  *\\microsoft office\\root\\office16\\*   # Click-to-Run

openssl  *\\appdata\\local\\temp\\*
"""

_WINSXS = "C:\\Windows\\WinSxS\\amd64_edge\\libcrypto-3-x64.dll"
_OFFICE = "C:\\Program Files\\Microsoft Office\\root\\Office16\\libcrypto-3.dll"
_CYGWIN = "C:\\cygwin64\\bin\\cygcrypto-3.dll"


def _record(name, version, severity, paths, registry=()):
    """Build one Defender export record for machine m1."""
    return {
        "deviceId": "m1",
        "softwareName": name,
        "softwareVersion": version,
        "softwareVendor": name,
        "cveId": f"CVE-{name}-{version}",
        "cvssScore": 5.0,
        "vulnerabilitySeverityLevel": severity,
        "diskPaths": list(paths),
        "registryPaths": list(registry),
    }


def _entry(name, paths, registry=()):
    """Build an aggregated software entry."""
    return SoftwareEntry(
        name=name,
        version="1.0",
        vendor=name,
        cves=[],
        paths=set(paths),
        registryPaths=set(registry),
        max_cvss=0.0,
        severities=[],
    )


def _service(records, verifier=None, verbose=0):
    """Build a ProductsService over the records with the standard rules."""
    client = Mock()
    client.get_machine_by_id.return_value = {"computerDnsName": "q.arcantel.ch"}
    client.get_products.return_value = {"value": records}
    exclusions = ProductsExclusions(parse_exclusions(_RULES), source="rules")
    return ProductsService(
        client, verbose_level=verbose, verifier=verifier, exclusions=exclusions
    )


_RECORDS = [
    _record("openssl", "3.0.13", "High", [_WINSXS, _OFFICE]),
    _record("openssl", "1.1.1", "Medium", [_WINSXS, _CYGWIN]),
    _record("python", "3.7.9", "Critical", ["d:\\gone\\python.exe"]),
]


class TestParseExclusions:
    """The file format: one '<product glob> <path glob>' rule per line."""

    def test_comments_and_blank_lines_are_skipped(self):
        """Only the three rule lines remain, with their line numbers."""
        rules = parse_exclusions(_RULES)

        assert [rule.line for rule in rules] == [2, 3, 5]

    def test_path_glob_keeps_its_spaces(self):
        """Everything after the product glob is the path: Windows paths carry spaces."""
        rule = parse_exclusions(_RULES)[1]

        assert rule.product == "openssl"
        assert rule.path == "*\\microsoft office\\root\\office16\\*"

    def test_hash_inside_a_path_is_not_a_comment(self):
        """A '#' glued to a word belongs to the path."""
        (rule,) = parse_exclusions("dotnet  *\\c#\\*")

        assert rule.path == "*\\c#\\*"

    def test_rule_without_path_is_invalid(self):
        """A lone product glob is rejected, with the line it was on."""
        with pytest.raises(ConfigurationError, match="line 2"):
            parse_exclusions("# header\nopenssl\n", "x.exclude")


class TestMatch:
    """Conservative rule: excluded only when every path is covered."""

    exclusions = ProductsExclusions(parse_exclusions(_RULES))

    def test_all_paths_covered_is_excluded(self):
        """Winsxs and Office copies are both under a rule."""
        match = self.exclusions.match(_entry("OpenSSL", [_WINSXS, _OFFICE]))

        assert match is not None
        assert [rule.line for rule in match.distinct_rules()] == [2, 3]

    def test_one_uncovered_path_keeps_the_product(self):
        """The Cygwin copy is one the operator can act on: the product counts in full."""
        assert self.exclusions.match(_entry("openssl", [_WINSXS, _CYGWIN])) is None

    def test_entry_without_path_is_never_excluded(self):
        """An MSI entry with no path cannot be proven to sit under a rule."""
        assert self.exclusions.match(_entry("openssl", [])) is None

    def test_registry_paths_count_too(self):
        """A registry path outside the rules keeps the product."""
        entry = _entry("openssl", [_WINSXS], registry=["HKLM\\Software\\OpenSSL"])

        assert self.exclusions.match(entry) is None

    def test_product_glob_must_match(self):
        """A winsxs path of another product is not covered by an openssl rule."""
        assert self.exclusions.match(_entry("python", [_WINSXS])) is None

    def test_backslash_is_literal(self):
        """'\\' is not an escape: a forward-slash path does not match a backslash rule."""
        rule = ExclusionRule("openssl", "*\\windows\\winsxs\\*", 1)

        assert not rule.matches("openssl", "c:/windows/winsxs/libssl.dll")
        assert rule.matches("OPENSSL", "C:\\WINDOWS\\WINSXS\\libssl.dll")


class TestLoadExclusions:
    """An unreadable file is an error, never 'nothing excluded'."""

    def test_missing_file_raises(self, tmp_path):
        """The message names the file."""
        missing = tmp_path / "nope.exclude"

        with pytest.raises(ConfigurationError, match="nope.exclude"):
            load_exclusions(str(missing))

    def test_reads_the_rules(self, tmp_path):
        """A valid file yields its rules and remembers where they came from."""
        path = tmp_path / "rules.exclude"
        path.write_text(_RULES, encoding="utf-8")

        exclusions = load_exclusions(str(path))

        assert len(exclusions.rules) == 3
        assert exclusions.source == str(path)


class TestServiceWithExclusions:
    """Excluded products leave the score, stay visible, and are graphed."""

    def test_fully_covered_product_leaves_the_score(self):
        """Only the winsxs+Office openssl goes; the Cygwin one and python count."""
        result = _service(_RECORDS).get_result(machine_id="m1")

        assert result["value"] == 105
        assert result["raw_value"] == 115
        assert result["excluded_value"] == 10
        assert result["excluded_count"] == 1
        assert result["vulnerable_count"] == 2
        assert result["details"][0] == (
            "2 vulnerable products, score: 105 (raw 115, 1 excluded by rule: 10)"
        )
        assert result["metrics"] == [
            ("raw", 115),
            ("excluded", 10),
            ("excluded_count", 1),
        ]

    def test_excluded_section_names_the_rules(self):
        """Product, score and the rules that played; no per-path list without -v."""
        details = _service(_RECORDS).get_result(machine_id="m1")["details"]

        start = details.index("Excluded entries (1 products, score: 10):")
        assert details[start + 1 :] == [
            (
                " - openssl 3.0.13 (openssl) - Score: 10 - rule: "
                "openssl *\\windows\\winsxs\\* (line 2); "
                "openssl *\\microsoft office\\root\\office16\\* (line 3)"
            )
        ]

    def test_verbose_lists_the_rule_for_each_path(self):
        """-v shows which rule covered which path."""
        details = _service(_RECORDS, verbose=1).get_result(machine_id="m1")["details"]

        assert f"   - {_WINSXS} <- openssl *\\windows\\winsxs\\* (line 2)" in details
        assert (
            f"   - {_OFFICE} <- openssl *\\microsoft office\\root\\office16\\* (line 3)"
            in details
        )

    def test_nothing_excluded_still_publishes_the_metrics(self):
        """An active filter that took nothing out graphs zero, not a missing value."""
        result = _service([_RECORDS[2]]).get_result(machine_id="m1")

        assert result["value"] == 100
        assert result["metrics"] == [
            ("raw", 100),
            ("excluded", 0),
            ("excluded_count", 0),
        ]
        assert result["details"][0] == "1 vulnerable products, score: 100"

    def test_stale_product_is_not_counted_twice(self):
        """A product the host retired as stale is not excluded again."""
        stale_key = "openssl-3.0.13-openssl"
        verifier = Mock()
        verifier.verify.return_value = VerificationOutcome(
            stale={stale_key: StaleEntry("removed", _WINSXS)}
        )

        result = _service(_RECORDS, verifier=verifier).get_result(machine_id="m1")

        assert result["value"] == 105
        assert result["raw_value"] == 115
        assert result["stale_value"] == 10
        assert result["excluded_value"] == 0
        assert result["metrics"] == [
            ("raw", 115),
            ("stale", 10),
            ("unverified", 0),
            ("excluded", 0),
            ("excluded_count", 0),
        ]

    def test_stale_and_excluded_add_up(self):
        """products = raw - stale - excluded, and the first line says both."""
        verifier = Mock()
        verifier.verify.return_value = VerificationOutcome(
            stale={"python-3.7.9-python": StaleEntry("removed", "d:\\gone\\python.exe")}
        )

        result = _service(_RECORDS, verifier=verifier).get_result(machine_id="m1")

        assert result["value"] == 5
        assert (
            result["raw_value"] - result["stale_value"] - result["excluded_value"]
            == result["value"]
        )
        assert result["details"][0].startswith(
            "1 vulnerable products, score: 5 "
            "(raw 115, 1 stale excluded: 100, 1 excluded by rule: 10), "
        )
        stale_at = result["details"].index(
            "Stale entries excluded (1 products, score: 100):"
        )
        assert result["details"][stale_at + 2] == ""
        assert result["details"][stale_at + 3].startswith("Excluded entries")

    def test_everything_excluded_still_explains_itself(self):
        """A host whose score drops to 0 by rule still lists what the rules took."""
        result = _service([_RECORDS[0]]).get_result(machine_id="m1")

        assert result["value"] == 0
        assert result["details"][0] == (
            "0 vulnerable products, score: 0 (raw 10, 1 excluded by rule: 10)"
        )


class TestCli:
    """--exclude-file reaches the service, and a broken file ends UNKNOWN."""

    def test_missing_file_is_unknown(self, tmp_path):
        """No API call is made and the exit code is 3."""
        missing = tmp_path / "missing.exclude"

        result = CliRunner().invoke(
            main, ["products", "-d", "h", "--exclude-file", str(missing)]
        )

        assert result.exit_code == 3
        assert result.output.startswith("UNKNOWN: exclude file ")
        assert "missing.exclude" in result.output

    def test_invalid_rule_is_unknown(self, tmp_path):
        """A rule without a path glob is refused."""
        path = tmp_path / "bad.exclude"
        path.write_text("openssl\n", encoding="utf-8")

        result = CliRunner().invoke(
            main, ["products", "-d", "h", "--exclude-file", str(path)]
        )

        assert result.exit_code == 3
        assert "line 1" in result.output

    @patch("check_msdefender.cli.commands.products.load_config")
    @patch("check_msdefender.cli.commands.products.get_authenticator")
    @patch("check_msdefender.cli.commands.products.DefenderClient")
    @patch("check_msdefender.cli.commands.products.ProductsService")
    @patch("check_msdefender.cli.commands.products.NagiosPlugin")
    def test_rules_reach_the_service(
        self, mock_nagios, mock_service, _client, _auth, mock_config, tmp_path
    ):
        """The parsed rules are handed to ProductsService."""
        mock_config.return_value = configparser.ConfigParser()
        mock_nagios.return_value.check.return_value = 0
        path = tmp_path / "rules.exclude"
        path.write_text(_RULES, encoding="utf-8")

        result = CliRunner().invoke(
            main, ["products", "-d", "h", "--exclude-file", str(path)]
        )

        assert result.exit_code == 0
        exclusions = mock_service.call_args.kwargs["exclusions"]
        assert [rule.line for rule in exclusions.rules] == [2, 3, 5]

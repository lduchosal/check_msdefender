"""Tests of 'intel update': MSRC and CISA KEV download into the RCE cache (ken #1303, spec tests
1-3).
"""

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

import pytest
import requests
from click.testing import CliRunner

from check_msdefender.cli import main
from check_msdefender.core.exceptions import ConfigurationError
from check_msdefender.services.intel_service import (
    KEV_FILE,
    KEV_URL,
    MSRC_FILE,
    MSRC_URL,
    IntelUpdater,
    load_intel,
)

FIXTURES = Path(__file__).parent.parent / "fixtures" / "rce"
NOW = datetime(2026, 12, 9, 5, 0, tzinfo=timezone.utc)


def _fixture(name: str) -> dict:
    """Load a JSON fixture of the RCE test data."""
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _response(body: object = None, status: int = 200, text: str | None = None) -> Mock:
    """Build a requests-like response returning ``body`` as JSON, or failing to parse ``text``."""
    response = Mock(ok=status < 400, status_code=status)
    if text is not None:
        response.json.side_effect = ValueError("Expecting value")
    else:
        response.json.return_value = body
    return response


def _session(*responses: Mock) -> Mock:
    """Build a session answering the given responses in order."""
    session = Mock()
    session.get.side_effect = list(responses)
    return session


def _read(path: Path) -> dict:
    """Read a written cache file."""
    return json.loads(path.read_text(encoding="utf-8"))


class TestIntelUpdate:
    """Spec tests 1 to 3, and the failure modes around them."""

    def test_writes_both_files_in_the_spec_format(self, tmp_path):
        """Test 1: msrc_rce.json and kev.json follow the format of section 2, code 0."""
        session = _session(
            _response(_fixture("msrc_rce_page.json")), _response(_fixture("kev.json"))
        )

        code, line = IntelUpdater(str(tmp_path), session=session, now=NOW).update()

        assert code == 0
        assert line == "intel update: msrc 7 RCE, kev 2 (2026.12.08)"
        msrc = _read(tmp_path / MSRC_FILE)
        assert msrc["fetched_at"] == "2026-12-09T05:00:00Z"
        assert msrc["cves"]["CVE-2026-142748"] == {
            "tag": ".NET Framework",
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U/RL:O/RC:C",
            "baseScore": 9.8,
            "exploited": False,
        }
        kev = _read(tmp_path / KEV_FILE)
        assert kev["fetched_at"] == "2026-12-09T05:00:00Z"
        assert kev["catalogVersion"] == "2026.12.08"
        assert kev["cves"]["CVE-2026-50522"] == {"dateAdded": "2026-07-22"}
        assert session.get.call_args_list[0].args[0] == MSRC_URL
        assert session.get.call_args_list[1].args[0] == KEV_URL
        assert "$select" not in MSRC_URL
        assert "$count" not in MSRC_URL

    def test_follows_odata_next_link(self, tmp_path):
        """Test 2: an MSRC list split over two pages is read whole, the next link used verbatim."""
        page = _fixture("msrc_rce_page.json")
        next_link = "https://api.msrc.microsoft.com/sug/v2.0/sugodata/next?$skip=4"
        first = {"value": page["value"][:4], "@odata.nextLink": next_link}
        second = {"value": page["value"][4:]}
        session = _session(
            _response(first), _response(second), _response(_fixture("kev.json"))
        )

        code, _ = IntelUpdater(str(tmp_path), session=session, now=NOW).update()

        assert code == 0
        assert session.get.call_args_list[1].args[0] == next_link
        assert len(_read(tmp_path / MSRC_FILE)["cves"]) == 7

    def test_msrc_403_html_keeps_previous_file(self, tmp_path):
        """Test 3: MSRC answers 403 with HTML -> code 1, the old msrc_rce.json is intact."""
        previous = '{"fetched_at": "2026-12-01T05:00:00Z", "cves": {}}'
        (tmp_path / MSRC_FILE).write_text(previous, encoding="utf-8")
        session = _session(
            _response(status=403, text="<html>Forbidden</html>"),
            _response(_fixture("kev.json")),
        )

        code, line = IntelUpdater(str(tmp_path), session=session, now=NOW).update()

        assert code == 1
        assert (tmp_path / MSRC_FILE).read_text(encoding="utf-8") == previous
        assert "msrc FAILED (HTTP 403" in line
        assert "kev 2 (2026.12.08)" in line

    def test_non_json_answer_fails_the_source(self, tmp_path):
        """A 200 answer that is not JSON is a failure, not an empty list."""
        session = _session(_response(text="<html/>"), _response(_fixture("kev.json")))

        code, line = IntelUpdater(str(tmp_path), session=session, now=NOW).update()

        assert code == 1
        assert "is not JSON" in line
        assert not (tmp_path / MSRC_FILE).exists()

    def test_both_sources_failing_is_code_2(self, tmp_path):
        """Both sources down: code 2, nothing written."""
        session = Mock()
        session.get.side_effect = requests.ConnectionError("unreachable")

        code, line = IntelUpdater(str(tmp_path), session=session, now=NOW).update()

        assert code == 2
        assert line == (
            "intel update: msrc FAILED (unreachable), kev FAILED (unreachable)"
        )

    def test_empty_lists_never_overwrite_the_cache(self, tmp_path):
        """An empty MSRC or KEV answer is suspicious: the previous cache stays."""
        session = _session(_response({"value": []}), _response({"vulnerabilities": []}))

        code, _ = IntelUpdater(str(tmp_path), session=session, now=NOW).update()

        assert code == 2

    def test_unbounded_pagination_is_aborted(self, tmp_path):
        """A server that keeps sending next links does not loop forever."""
        looping = {"value": [], "@odata.nextLink": "https://api.msrc.microsoft.com/x"}
        session = Mock()
        session.get.side_effect = lambda url, **_: (
            _response(_fixture("kev.json")) if url == KEV_URL else _response(looping)
        )

        code, line = IntelUpdater(str(tmp_path), session=session, now=NOW).update()

        assert code == 1
        assert "pagination aborted" in line

    def test_keeps_latest_revision_of_duplicates(self, tmp_path):
        """Two entries for one CVE: the most recent latestRevisionDate wins, offsets included."""
        old = {
            "cveNumber": "CVE-2026-1000",
            "tag": "Old",
            "baseScore": "5.0",
            "vectorString": "",
            "exploited": "No",
            "latestRevisionDate": "2026-12-08T08:00:00-08:00",
        }
        new = {
            **old,
            "tag": "New",
            "exploited": "Yes",
            "baseScore": "",
            "latestRevisionDate": "2026-12-08T17:00:00Z",
        }
        session = _session(
            _response({"value": [new, old, "junk", {"tag": "no cve"}]}),
            _response(_fixture("kev.json")),
        )

        IntelUpdater(str(tmp_path), session=session, now=NOW).update()

        entry = _read(tmp_path / MSRC_FILE)["cves"]["CVE-2026-1000"]
        assert entry["tag"] == "New"
        assert entry["exploited"] is True
        assert entry["baseScore"] is None

    def test_unwritable_directory_fails_clearly(self, tmp_path):
        """A cache directory that cannot be created ends with a clear message, code 2."""
        blocker = tmp_path / "file"
        blocker.write_text("", encoding="utf-8")

        code, line = IntelUpdater(str(blocker / "cache"), session=Mock()).update()

        assert code == 2
        assert line.startswith(f"intel update: cannot write to {blocker / 'cache'}")

    def test_failed_write_leaves_no_temporary_file(self, tmp_path):
        """A rename that fails fails the source and removes its temporary file."""
        session = _session(
            _response(_fixture("msrc_rce_page.json")), _response(_fixture("kev.json"))
        )
        with patch(
            "check_msdefender.services.intel_service.os.replace",
            side_effect=OSError("disk full"),
        ):
            code, line = IntelUpdater(str(tmp_path), session=session, now=NOW).update()

        assert code == 2
        assert "msrc FAILED (disk full)" in line
        assert not list(tmp_path.iterdir())

    def test_cache_files_follow_the_umask(self, tmp_path):
        """No chmod: the cache files get the permissions of the cron user's umask."""
        session = _session(
            _response(_fixture("msrc_rce_page.json")), _response(_fixture("kev.json"))
        )
        previous = os.umask(0o022)
        try:
            IntelUpdater(str(tmp_path), session=session, now=NOW).update()
        finally:
            os.umask(previous)

        assert (tmp_path / MSRC_FILE).stat().st_mode & 0o777 == 0o644

    def test_creates_missing_directory(self, tmp_path):
        """The cache directory is created when it does not exist yet."""
        target = tmp_path / "a" / "b"
        session = _session(
            _response(_fixture("msrc_rce_page.json")), _response(_fixture("kev.json"))
        )

        code, _ = IntelUpdater(str(target), session=session, now=NOW).update()

        assert code == 0
        assert (target / MSRC_FILE).is_file()


class TestLoadIntel:
    """Reading the cache back, as the check does."""

    def _write_cache(self, directory: Path, fetched_at: datetime = NOW) -> None:
        """Populate a cache directory from the fixtures."""
        session = _session(
            _response(_fixture("msrc_rce_page.json")), _response(_fixture("kev.json"))
        )
        IntelUpdater(str(directory), session=session, now=fetched_at).update()

    def test_round_trip(self, tmp_path):
        """What intel update writes, load_intel reads."""
        self._write_cache(tmp_path)

        intel = load_intel(str(tmp_path))

        assert intel.msrc["CVE-2026-50522"].tag == "Microsoft Office SharePoint"
        assert intel.msrc["CVE-2026-50522"].base_score == 9.8
        assert intel.kev == {
            "CVE-2026-145693": "2026-12-07",
            "CVE-2026-50522": "2026-07-22",
        }
        assert intel.msrc_fetched_at == NOW

    def test_ages(self, tmp_path):
        """Ages are measured from the fetched_at stamps."""
        self._write_cache(tmp_path)
        intel = load_intel(str(tmp_path))
        later = NOW + timedelta(days=9, hours=3)

        assert intel.ages_days(later) == {MSRC_FILE: 9, KEV_FILE: 9}
        assert intel.msrc_age_hours(later) == 219

    def test_missing_cache(self, tmp_path):
        """A missing file points at intel update."""
        with pytest.raises(
            ConfigurationError, match="run 'check_msdefender intel update'"
        ):
            load_intel(str(tmp_path))

    @pytest.mark.parametrize(
        "content", ["not json", "[]", '{"fetched_at": "2026-12-09T05:00:00Z"}']
    )
    def test_corrupt_cache(self, tmp_path, content):
        """A corrupt cache file is a configuration error, never an empty list."""
        self._write_cache(tmp_path)
        (tmp_path / MSRC_FILE).write_text(content, encoding="utf-8")

        with pytest.raises(ConfigurationError, match="RCE intel cache"):
            load_intel(str(tmp_path))


class TestIntelCommand:
    """The 'intel update' CLI command."""

    def test_cli_runs_the_updater(self, tmp_path):
        """The command prints the updater line and exits with its code."""
        config = tmp_path / "c.ini"
        config.write_text(f"[intel]\ndir = {tmp_path}\ntimeout = 5\n", encoding="utf-8")
        with patch("check_msdefender.cli.commands.intel.IntelUpdater") as updater:
            updater.return_value.update.return_value = (
                1,
                "intel update: msrc FAILED (x), kev 2",
            )
            result = CliRunner().invoke(main, ["intel", "update", "-c", str(config)])

        assert result.exit_code == 1
        assert result.output == "intel update: msrc FAILED (x), kev 2\n"
        updater.assert_called_once_with(str(tmp_path), timeout=5)

    def test_cli_intel_dir_overrides_config(self, tmp_path, monkeypatch):
        """--intel-dir wins; the default config file may be absent."""
        monkeypatch.chdir(tmp_path)
        with patch("check_msdefender.cli.commands.intel.IntelUpdater") as updater:
            updater.return_value.update.return_value = (0, "intel update: ok")
            result = CliRunner().invoke(main, ["intel", "update", "--intel-dir", "/x"])

        assert result.exit_code == 0
        updater.assert_called_once_with("/x", timeout=60)

    def test_cli_explicit_missing_config_fails(self, tmp_path):
        """A config named with -c must exist."""
        result = CliRunner().invoke(
            main, ["intel", "update", "-c", str(tmp_path / "missing.ini")]
        )

        assert result.exit_code == 2
        assert "Configuration file not found" in result.output

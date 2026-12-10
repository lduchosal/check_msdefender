"""
Threat intelligence for ``vulnerabilities --rce``: download it, cache it, read it back.

``check_msdefender intel update`` runs once a day from a single cron on the Nagios server. It
downloads two public lists and writes them to the cache directory (``[intel] dir``):

- ``msrc_rce.json``: the vulnerabilities Microsoft (MSRC) classes as Remote Code Execution;
- ``kev.json``: the CISA catalog of Known Exploited Vulnerabilities.

The checks only ever *read* that cache (:func:`load_intel`): a Nagios check must stay fast and
deterministic, so it never downloads anything, even when the cache is missing or stale. Each file
is written to a temporary file then renamed, so a check never reads half a file, and a source that
fails keeps its previous file.
"""

from __future__ import annotations

import json
import os
import tempfile
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, cast

import requests

from check_msdefender.core.defender import build_session
from check_msdefender.core.exceptions import ConfigurationError

MSRC_URL = (
    "https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability"
    "?$filter=impact%20eq%20%27Remote%20Code%20Execution%27&$top=500"
)
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

MSRC_FILE = "msrc_rce.json"
KEV_FILE = "kev.json"

# 3846 RCE entries fit in 8 pages of 500 today; the cap only stops a server that keeps
# answering with a next link.
_MAX_PAGES = 100


class IntelSourceError(Exception):
    """One source could not be downloaded or did not look like what it should."""


@dataclass(frozen=True)
class MsrcEntry:
    """What the check needs to know about one Microsoft RCE."""

    tag: str
    vector: str
    base_score: float | None
    exploited: bool


@dataclass
class IntelCache:
    """Both lists as read from the cache directory."""

    msrc: dict[str, MsrcEntry] = field(default_factory=dict[str, MsrcEntry])
    kev: dict[str, str] = field(default_factory=dict[str, str])
    msrc_fetched_at: datetime | None = None
    kev_fetched_at: datetime | None = None

    def ages_days(self, now: datetime) -> dict[str, int]:
        """Return the age in whole days of each cache file."""
        ages: dict[str, int] = {}
        for name, fetched_at in (
            (MSRC_FILE, self.msrc_fetched_at),
            (KEV_FILE, self.kev_fetched_at),
        ):
            if fetched_at is not None:
                ages[name] = int((now - fetched_at).total_seconds() // 86400)
        return ages

    def msrc_age_hours(self, now: datetime) -> int:
        """Return the age in whole hours of ``msrc_rce.json``."""
        if self.msrc_fetched_at is None:
            return 0
        return int((now - self.msrc_fetched_at).total_seconds() // 3600)


# ---------------------------------------------------------------------------
# Reading the cache (the check)
# ---------------------------------------------------------------------------


def load_intel(directory: str) -> IntelCache:
    """
    Read both cache files.

    Raises:
        ConfigurationError: a file is missing (run ``intel update``) or unreadable.
    """
    base = Path(directory)
    missing = [name for name in (MSRC_FILE, KEV_FILE) if not (base / name).is_file()]
    if missing:
        raise ConfigurationError(
            f"RCE intel cache missing in {directory}: run 'check_msdefender intel update'"
        )
    msrc = _read_cache(base / MSRC_FILE)
    kev = _read_cache(base / KEV_FILE)
    try:
        return IntelCache(
            msrc={cve: _msrc_from_cache(item) for cve, item in msrc["cves"].items()},
            kev={
                cve: str(item.get("dateAdded", "")) for cve, item in kev["cves"].items()
            },
            msrc_fetched_at=_parse_time(msrc["fetched_at"]),
            kev_fetched_at=_parse_time(kev["fetched_at"]),
        )
    except (KeyError, TypeError, AttributeError, ValueError) as exc:
        raise ConfigurationError(
            f"RCE intel cache in {directory} is malformed: {exc!r}"
        ) from exc


def _read_cache(path: Path) -> dict[str, Any]:
    """Read one cache file as a JSON object."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise ConfigurationError(f"RCE intel cache {path}: cannot read: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigurationError(f"RCE intel cache {path}: not a JSON object")
    return cast("dict[str, Any]", data)


def _msrc_from_cache(item: dict[str, Any]) -> MsrcEntry:
    """Rebuild an MSRC entry from its cached form."""
    score = item.get("baseScore")
    return MsrcEntry(
        tag=str(item.get("tag") or ""),
        vector=str(item.get("vectorString") or ""),
        base_score=float(score) if score is not None else None,
        exploited=bool(item.get("exploited", False)),
    )


def _parse_time(value: str) -> datetime:
    """Parse a cached ``fetched_at`` stamp (UTC, ``Z`` suffix)."""
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


# ---------------------------------------------------------------------------
# Downloading (intel update)
# ---------------------------------------------------------------------------


@dataclass
class SourceOutcome:
    """How one source went: its summary on success, the reason on failure."""

    name: str
    summary: str = ""
    error: str = ""

    @property
    def ok(self) -> bool:
        """Return True when the source was downloaded and written."""
        return not self.error

    def __str__(self) -> str:
        """Return the outcome as it appears on the ``intel update`` line."""
        return (
            f"{self.name} {self.summary}"
            if self.ok
            else f"{self.name} FAILED ({self.error})"
        )


class IntelUpdater:
    """Download the MSRC RCE list and the CISA KEV catalog into the cache directory."""

    def __init__(
        self,
        directory: str,
        timeout: int = 60,
        session: requests.Session | None = None,
        now: datetime | None = None,
    ) -> None:
        """Initialize with the cache directory, the per-request timeout and an optional session."""
        self.directory = Path(directory)
        self.timeout = timeout
        self.session = session or build_session()
        self.now = now

    def update(self) -> tuple[int, str]:
        """
        Refresh both sources and return the exit code and the one-line report.

        0 when both succeed, 1 when one fails, 2 when both fail (or the directory is not writable).
        """
        try:
            self._prepare_directory()
        except OSError as exc:
            return 2, f"intel update: cannot write to {self.directory}: {exc}"
        outcomes = [
            self._refresh("msrc", MSRC_FILE, self._fetch_msrc),
            self._refresh("kev", KEV_FILE, self._fetch_kev),
        ]
        failures = sum(1 for outcome in outcomes if not outcome.ok)
        return failures, "intel update: " + ", ".join(
            str(outcome) for outcome in outcomes
        )

    def _prepare_directory(self) -> None:
        """Create the cache directory if needed and prove it is writable."""
        self.directory.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=self.directory, prefix=".probe-"):
            pass

    def _refresh(self, name: str, filename: str, fetch: Any) -> SourceOutcome:
        """Download one source and replace its cache file; keep the old file on failure."""
        try:
            payload, summary = fetch()
            payload = {"fetched_at": self._stamp(), **payload}
            self._write(filename, payload)
        except (IntelSourceError, requests.RequestException, OSError) as exc:
            return SourceOutcome(name, error=str(exc) or type(exc).__name__)
        return SourceOutcome(name, summary=summary)

    def _stamp(self) -> str:
        """Return the ``fetched_at`` stamp, UTC to the second."""
        now = self.now or datetime.now(timezone.utc)
        return now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _write(self, filename: str, payload: dict[str, Any]) -> None:
        """
        Write a cache file atomically: temporary file in the same directory, then rename.

        Raises:
            OSError: the file cannot be written; the temporary file is removed.
        """
        # A unique name opened exclusively ("x"): the file gets the permissions of the umask
        # of the Nagios user running the cron, like any file it creates -- no chmod.
        temporary = self.directory / f".{filename}.{uuid.uuid4().hex}.tmp"
        try:
            with temporary.open("x", encoding="utf-8") as stream:
                json.dump(payload, stream, indent=1, sort_keys=True)
            os.replace(temporary, self.directory / filename)
        except OSError:
            temporary.unlink(missing_ok=True)
            raise

    def _get_json(self, url: str) -> dict[str, Any]:
        """GET a URL and return its JSON object body."""
        response = self.session.get(
            url, timeout=self.timeout, headers={"Accept": "application/json"}
        )
        if not response.ok:
            raise IntelSourceError(
                f"HTTP {response.status_code} on {url.split('?', 1)[0]}"
            )
        try:
            body = response.json()
        except ValueError as exc:
            raise IntelSourceError(
                f"response of {url.split('?', 1)[0]} is not JSON"
            ) from exc
        if not isinstance(body, dict):
            raise IntelSourceError(
                f"response of {url.split('?', 1)[0]} is not a JSON object"
            )
        return cast("dict[str, Any]", body)

    def _fetch_msrc(self) -> tuple[dict[str, Any], str]:
        """Read every page of the MSRC RCE list, keeping the latest revision of each CVE."""
        latest: dict[str, tuple[str, dict[str, Any]]] = {}
        url: str | None = MSRC_URL
        pages = 0
        while url:
            pages += 1
            if pages > _MAX_PAGES:
                raise IntelSourceError(
                    f"more than {_MAX_PAGES} pages, pagination aborted"
                )
            body = self._get_json(url)
            entries = body.get("value")
            if not isinstance(entries, list):
                raise IntelSourceError("MSRC page without a 'value' list")
            for entry in cast("list[Any]", entries):
                _keep_latest(latest, entry)
            next_link = body.get("@odata.nextLink")
            url = next_link if isinstance(next_link, str) and next_link else None
        if not latest:
            raise IntelSourceError("MSRC returned no RCE, previous cache kept")
        cves = {
            cve: _msrc_to_cache(entry) for cve, (_, entry) in sorted(latest.items())
        }
        return {"cves": cves}, f"{len(cves)} RCE"

    def _fetch_kev(self) -> tuple[dict[str, Any], str]:
        """Read the CISA KEV catalog."""
        body = self._get_json(KEV_URL)
        entries = body.get("vulnerabilities")
        if not isinstance(entries, list) or not entries:
            raise IntelSourceError(
                "KEV catalog without vulnerabilities, previous cache kept"
            )
        cves: dict[str, dict[str, str]] = {}
        for entry in cast("list[Any]", entries):
            if isinstance(entry, dict) and (
                cve := cast("dict[str, Any]", entry).get("cveID")
            ):
                cves[str(cve).upper()] = {
                    "dateAdded": str(cast("dict[str, Any]", entry).get("dateAdded", ""))
                }
        version = str(body.get("catalogVersion", ""))
        return {"catalogVersion": version, "cves": cves}, f"{len(cves)} ({version})"


def _keep_latest(latest: dict[str, tuple[str, dict[str, Any]]], entry: Any) -> None:
    """Record an MSRC entry unless a later revision of the same CVE is already known."""
    if not isinstance(entry, dict):
        return
    item = cast("dict[str, Any]", entry)
    cve = str(item.get("cveNumber") or "").upper()
    if not cve:
        return
    revision = _revision_key(item.get("latestRevisionDate"))
    if cve not in latest or revision > latest[cve][0]:
        latest[cve] = (revision, item)


def _revision_key(value: Any) -> str:
    """Return a sortable UTC form of an MSRC revision date (offsets vary between entries)."""
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return ""
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()


def _msrc_to_cache(item: dict[str, Any]) -> dict[str, Any]:
    """Keep the fields the check needs, with MSRC's strings turned into numbers and booleans."""
    try:
        score: float | None = float(item.get("baseScore") or "")
    except ValueError:
        score = None
    return {
        "tag": str(item.get("tag") or ""),
        "vectorString": str(item.get("vectorString") or ""),
        "baseScore": score,
        "exploited": str(item.get("exploited", "")).strip().lower() == "yes",
    }

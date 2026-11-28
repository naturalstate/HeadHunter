"""
Wayback Machine integration.

After a live scan, this check asks the Internet Archive how the target
looked in the past. It uses two public endpoints:

  * the CDX API (web.archive.org/cdx/search/cdx) to enumerate captures
  * the ``id_`` raw-replay URL (web.archive.org/web/<ts>id_/<url>) to pull
    an archived response back with its *original* headers intact

From that we do three useful things:

  1. Grade a handful of historical homepage snapshots and build a
     grade-over-time timeline.
  2. Diff consecutive snapshots to show which security headers were
     added or dropped, and when the grade moved.
  3. List distinct archived URLs/endpoints under the host — old paths
     worth re-scanning live (admin panels, APIs, backups).

Archived header capture is imperfect: the Archive strips or rewrites
some headers at crawl time, so treat the timeline as indicative, not
authoritative. Everything degrades gracefully — if the Archive is
unreachable or has no captures, the report just says so.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime

import httpx

from ..http import DEFAULT_USER_AGENT
from ..types import ISSUE_ORDER, Issue
from .headers import RULES, build_header_report

CDX_URL = "https://web.archive.org/cdx/search/cdx"
REPLAY_FMT = "https://web.archive.org/web/{ts}id_/{url}"

# The security headers we track across time — the graded core set
_TRACKED = [rule.header for rule in RULES]


@dataclass(frozen = True, slots = True)
class Snapshot:
    """One graded historical capture of the homepage."""
    timestamp: str          # raw CDX stamp, yyyymmddhhmmss
    when: str               # human ISO-ish date
    url: str
    status: str
    grade: str = "-"
    score: int = 0
    present: list[str] = field(default_factory = list)   # security headers seen
    error: str = ""


@dataclass(frozen = True, slots = True)
class Endpoint:
    """A distinct archived URL under the host, worth re-scanning live."""
    url: str
    status: str
    first_seen: str


@dataclass
class WaybackReport:
    host: str
    snapshots: list[Snapshot] = field(default_factory = list)
    endpoints: list[Endpoint] = field(default_factory = list)
    issues: list[Issue] = field(default_factory = list)
    error: str = ""


def _fmt_ts(ts: str) -> str:
    """20200131123000 → 2020-01-31."""
    try:
        return datetime.strptime(ts[:8], "%Y%m%d").strftime("%Y-%m-%d")
    except ValueError:
        return ts


def _cdx(params: dict, *, timeout: float) -> list[list[str]]:
    """
    Run one CDX query and return its data rows (the header row dropped).
    Returns [] on any transport/parse failure so callers stay simple.
    """
    resp = httpx.get(
        CDX_URL,
        params = {"output": "json", **params},
        timeout = timeout,
        follow_redirects = True,
        headers = {"User-Agent": DEFAULT_USER_AGENT},
    )
    resp.raise_for_status()
    rows = resp.json()
    return rows[1:] if len(rows) > 1 else []


def _pick_spread(rows: list[list[str]], n: int) -> list[list[str]]:
    """Choose up to n rows evenly spread across a time-ordered list."""
    if len(rows) <= n:
        return rows
    step = (len(rows) - 1) / (n - 1)
    return [rows[round(i * step)] for i in range(n)]


def _grade_snapshot(ts: str, url: str, status: str, *, timeout: float) -> Snapshot:
    """Pull one capture back raw and grade its security headers."""
    replay = REPLAY_FMT.format(ts = ts, url = url)
    try:
        resp = httpx.get(
            replay, timeout = timeout, follow_redirects = True,
            headers = {"User-Agent": DEFAULT_USER_AGENT},
        )
    except httpx.RequestError as exc:
        return Snapshot(ts, _fmt_ts(ts), url, status, error = f"{type(exc).__name__}")
    report = build_header_report(url, resp)
    present = [f.rule.header for f in report.findings if f.status == "ok"]
    return Snapshot(
        timestamp = ts, when = _fmt_ts(ts), url = url, status = status,
        grade = report.grade, score = report.score, present = present,
    )


def _diff_issues(snapshots: list[Snapshot]) -> list[Issue]:
    """
    Walk the graded timeline oldest→newest and note each change in the
    security-header posture: headers added or removed, and grade moves.
    """
    issues: list[Issue] = []
    graded = [s for s in snapshots if not s.error]
    for prev, cur in zip(graded, graded[1:]):
        added = sorted(set(cur.present) - set(prev.present))
        removed = sorted(set(prev.present) - set(cur.present))
        if removed:
            issues.append(Issue(
                "medium",
                f"Security headers dropped by {cur.when}",
                f"{', '.join(removed)} were present in the {prev.when} capture "
                f"but gone by {cur.when}",
                "Confirm the live site still sends these — a regression may "
                "have shipped",
            ))
        if added:
            issues.append(Issue(
                "info",
                f"Security headers added by {cur.when}",
                f"{', '.join(added)} first appear in the {cur.when} capture",
            ))
        if prev.grade != cur.grade:
            # A drop in grade is worth more attention than an improvement
            worse = prev.score > cur.score
            issues.append(Issue(
                "low" if worse else "info",
                f"Grade {prev.grade} → {cur.grade} between {prev.when} and {cur.when}",
                f"Header score moved {prev.score} → {cur.score}",
            ))
    issues.sort(key = lambda i: ISSUE_ORDER[i.level])
    return issues


def analyse_wayback(
    host: str, *,
    timeout: float = 15.0,
    max_snapshots: int = 5,
    max_endpoints: int = 15,
) -> WaybackReport:
    """
    Query the Archive for ``host`` and build the historical report.

    ``host`` should be a bare hostname (``example.com``); we query both
    the homepage captures and the ``host/*`` endpoint index.
    """
    report = WaybackReport(host = host)

    # 1. Homepage captures, de-duplicated by content digest
    try:
        rows = _cdx(
            {"url": host, "fl": "timestamp,original,statuscode,digest",
             "collapse": "digest", "limit": 200},
            timeout = timeout,
        )
    except (httpx.HTTPError, json.JSONDecodeError, ValueError) as exc:
        report.error = f"CDX query failed: {type(exc).__name__}: {exc}"
        return report

    if not rows:
        report.error = "No captures found in the Wayback Machine for this host."
        return report

    for ts, original, status, *_ in _pick_spread(rows, max_snapshots):
        report.snapshots.append(
            _grade_snapshot(ts, original, status, timeout = timeout)
        )
    report.issues = _diff_issues(report.snapshots)

    # 2. Distinct archived endpoints under the host — recon leads
    try:
        erows = _cdx(
            {"url": f"{host}/*", "fl": "original,statuscode,timestamp",
             "collapse": "urlkey", "limit": 500},
            timeout = timeout,
        )
    except (httpx.HTTPError, json.JSONDecodeError, ValueError):
        erows = []

    # Rank the archived URLs by recon value. A capture that returned a
    # real page (2xx/3xx) is far more useful than a junk 404, and paths
    # that smell like admin/API/config/backup surface area jump the queue.
    interesting = ("admin", "api", "login", "auth", "config", "backup",
                   ".git", ".env", "wp-", "phpmyadmin", "debug", "test",
                   "upload", "internal", "private", "token", "key")

    def _rank(ep: Endpoint) -> tuple[int, int]:
        status_rank = {"2": 0, "3": 1}.get((ep.status or " ")[0], 2)
        lead_rank = 0 if any(k in ep.url.lower() for k in interesting) else 1
        return (lead_rank, status_rank)

    seen: set[str] = set()
    endpoints: list[Endpoint] = []
    for original, status, ts, *_ in erows:
        if original in seen:
            continue
        seen.add(original)
        endpoints.append(Endpoint(original, status, _fmt_ts(ts)))

    endpoints.sort(key = _rank)
    report.endpoints = endpoints[:max_endpoints]
    return report

"""
Optional integration with the Open Cookie Database.

https://github.com/jkwakman/Open-Cookie-Database  (Apache-2.0)

The built-in fingerprint table in cookies.py always works offline. This
module adds a much larger, community-maintained table on top: the user
downloads it once with `headhunter update-db`, it lands in
``headhunter/data/open-cookie-database.csv``, and identify_cookie()
consults it as a fallback when the built-in table has no match.

We deliberately keep the built-in table as the PRIMARY source: it is
curated, carries a security-relevant category, and never changes under
the user's feet. The external DB is breadth, not authority.
"""
from __future__ import annotations

import csv
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

# Raw CSV, pinned to the repo's main branch. The columns are:
# ID, Platform, Category, Cookie / Data Key name, Domain, Description,
# Retention period, Data Controller, User Privacy & GDPR Rights Portals,
# Wildcard match
DB_URL: str = (
    "https://raw.githubusercontent.com/jkwakman/Open-Cookie-Database/"
    "master/open-cookie-database.csv"
)

DATA_DIR: Path = Path(__file__).resolve().parent.parent / "data"
DB_PATH: Path = DATA_DIR / "open-cookie-database.csv"


@dataclass(frozen = True, slots = True)
class ExternalCookie:
    """One row of the Open Cookie Database, trimmed to what we show."""
    name: str
    platform: str
    category: str
    description: str
    wildcard: bool


def is_available() -> bool:
    """True when the external database has been downloaded."""
    return DB_PATH.is_file()


@lru_cache(maxsize = 1)
def _load() -> tuple[list[ExternalCookie], list[ExternalCookie]]:
    """
    Parse the CSV once into (exact-match rows, wildcard/prefix rows).

    Returns empty lists when the file is missing or unreadable — a
    broken download must never crash a scan.
    """
    if not DB_PATH.is_file():
        return ([], [])
    exact: list[ExternalCookie] = []
    wild: list[ExternalCookie] = []
    try:
        with DB_PATH.open(encoding = "utf-8", newline = "") as handle:
            for row in csv.DictReader(handle):
                name = (row.get("Cookie / Data Key name") or "").strip()
                if not name:
                    continue
                entry = ExternalCookie(
                    name = name,
                    platform = (row.get("Platform") or "Unknown").strip(),
                    category = (row.get("Category") or "Unknown").strip(),
                    description = (row.get("Description") or "").strip(),
                    wildcard = str(row.get("Wildcard match", "")).strip() in ("1", "true", "True"),
                )
                (wild if entry.wildcard else exact).append(entry)
    except (OSError, csv.Error):
        return ([], [])
    return (exact, wild)


def lookup_external(name: str) -> ExternalCookie | None:
    """
    Look a cookie name up in the external DB: exact match first, then
    the longest wildcard (prefix) match. Returns None when the DB is
    absent or has no entry.
    """
    exact, wild = _load()
    if not exact and not wild:
        return None
    lowered = name.lower()
    for entry in exact:
        if entry.name.lower() == lowered:
            return entry
    matches = [w for w in wild if lowered.startswith(w.name.lower().rstrip("*"))]
    return max(matches, key = lambda w: len(w.name), default = None)


def download(timeout: float = 30.0) -> tuple[int, int]:
    """
    Download the database to DB_PATH. Returns (rows, bytes).

    Runs only when the user explicitly invokes `update-db`, never during
    a scan. Imports httpx lazily so a scan that never updates does not
    pay for it.
    """
    import httpx

    DATA_DIR.mkdir(parents = True, exist_ok = True)
    response = httpx.get(DB_URL, timeout = timeout, follow_redirects = True)
    response.raise_for_status()
    text = response.text
    DB_PATH.write_text(text, encoding = "utf-8")
    _load.cache_clear()
    rows = max(0, text.count("\n") - 1)
    return (rows, len(text.encode("utf-8")))

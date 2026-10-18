"""
Mass scanning — grade many hosts in one run.

The single-target flow in cli.py fetches one URL and prints a rich,
multi-panel report. Mass mode is the opposite shape: fan out across a
whole list (a file of hosts, a CIDR range, or an inline host:port list),
scan them concurrently under a rate limit, and collapse each host down
to a single summary row (grade + issue counts).

Everything here reuses the ordinary synchronous checks — fetch() plus
the header, deep-header, and cookie analysers — run inside a thread pool
so the existing code stays untouched. A shared RateLimiter paces the
request starts so we never hammer a host.

AUTHORISED USE ONLY. Expanding a CIDR and scanning every address is an
active fan-out of real HTTP requests; only point it at hosts you own or
have written permission to test.
"""
from __future__ import annotations

import ipaddress
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

import httpx

from .checks.cookies import build_cookie_report
from .checks.headers import build_header_report
from .checks.headers_deep import deep_header_issues
from .http import DEFAULT_USER_AGENT, fetch

# Refuse to silently expand a range into tens of thousands of requests.
# A /22 (1024 addresses) is already a big deliberate scan; anything
# larger should be narrowed by the user on purpose.
MAX_CIDR_HOSTS: int = 1024


# ---- target parsing ---------------------------------------------------------

def _normalise_token(
    token: str, *, default_port: int, default_scheme: str,
) -> str:
    """
    Turn one bare target token into a full URL.

    Accepts things like ``example.com``, ``example.com:8443``,
    ``https://example.com``, or ``10.0.0.5``. A token that already has a
    scheme is trusted as-is. Otherwise we attach a port (explicit, or the
    default) and pick a scheme from the port where it is unambiguous.
    """
    token = token.strip()
    if token.startswith(("http://", "https://")):
        return token

    # Split an optional :port, being careful not to mangle IPv6 literals
    host, port = token, default_port
    if token.startswith("["):  # [::1]:8443 style
        host, _, rest = token.partition("]")
        host += "]"
        if rest.startswith(":"):
            port = int(rest[1:])
    elif token.count(":") == 1:  # host:port (one colon → not IPv6)
        h, _, p = token.partition(":")
        host, port = h, int(p)

    # Port strongly implies a scheme; fall back to the caller's default
    scheme = {80: "http", 443: "https"}.get(port, default_scheme)
    if (scheme, port) in (("https", 443), ("http", 80)):
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


def _expand_cidr(token: str, *, default_port: int, default_scheme: str) -> list[str]:
    """Expand a CIDR block into one URL per usable address."""
    network = ipaddress.ip_network(token, strict = False)
    # /32 and /31 have no "hosts" per ipaddress; fall back to the net addr
    addrs = list(network.hosts()) or [network.network_address]
    if len(addrs) > MAX_CIDR_HOSTS:
        raise ValueError(
            f"{token} expands to {len(addrs)} hosts (max {MAX_CIDR_HOSTS}). "
            "Narrow the range."
        )
    port = default_port
    scheme = {80: "http", 443: "https"}.get(port, default_scheme)
    suffix = "" if (scheme, port) in (("https", 443), ("http", 80)) else f":{port}"
    return [f"{scheme}://{addr}{suffix}" for addr in addrs]


def _looks_like_cidr(token: str) -> bool:
    if "/" not in token or token.startswith(("http://", "https://")):
        return False
    try:
        ipaddress.ip_network(token, strict = False)
        return True
    except ValueError:
        return False


def parse_targets(
    spec: str, *, default_port: int = 443, default_scheme: str = "https",
) -> list[str]:
    """
    Resolve a target spec into a de-duplicated list of URLs.

    The spec is one of:
      * a path to a file with one target per line (``#`` comments allowed)
      * a CIDR range (``10.0.0.0/24``)
      * an inline, comma/space-separated list of hosts or host:port pairs
    """
    # A file of targets?
    path = Path(spec)
    if path.is_file():
        tokens = [
            line.split("#", 1)[0].strip()
            for line in path.read_text(encoding = "utf-8").splitlines()
        ]
    else:
        tokens = spec.replace(",", " ").split()

    urls: list[str] = []
    for token in tokens:
        if not token:
            continue
        if _looks_like_cidr(token):
            urls.extend(_expand_cidr(
                token, default_port = default_port, default_scheme = default_scheme,
            ))
        else:
            urls.append(_normalise_token(
                token, default_port = default_port, default_scheme = default_scheme,
            ))

    # De-dupe while preserving order
    return list(dict.fromkeys(urls))


# ---- rate limiting ----------------------------------------------------------

class RateLimiter:
    """
    A tiny lock-guarded gate: block until at least ``interval`` seconds
    have passed since the previous caller was released. With several
    worker threads this spaces request *starts* so the aggregate rate
    stays near the configured requests-per-second.
    """

    def __init__(self, per_second: float) -> None:
        self._interval = 1.0 / per_second if per_second > 0 else 0.0
        self._lock = threading.Lock()
        self._next = 0.0

    def wait(self) -> None:
        if self._interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            sleep_for = self._next - now
            if sleep_for > 0:
                time.sleep(sleep_for)
                now = time.monotonic()
            self._next = now + self._interval


# ---- scanning ---------------------------------------------------------------

@dataclass(frozen = True, slots = True)
class HostResult:
    """One host's collapsed outcome — a single summary-table row."""
    url: str
    final_url: str = ""
    status_code: int | None = None
    grade: str = "-"
    score: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    error: str = ""

    @property
    def ok(self) -> bool:
        return not self.error


def _scan_one(
    url: str, *, timeout: float, user_agent: str, limiter: RateLimiter,
) -> HostResult:
    """Fetch one host and reduce the header/cookie findings to counts."""
    limiter.wait()
    try:
        response = fetch(url, timeout = timeout, user_agent = user_agent)
    except httpx.RequestError as exc:
        return HostResult(url, error = f"{type(exc).__name__}: {exc}")
    except Exception as exc:  # pragma: no cover - defensive, keeps batch alive
        return HostResult(url, error = f"{type(exc).__name__}: {exc}")

    header_report = build_header_report(url, response)
    deep = deep_header_issues(response)
    cookie_report = build_cookie_report(response)

    # Fold every finding into high / medium / low tallies. Header findings
    # carry a rule severity; deep + cookie findings carry an issue level
    # (we drop "info", which is neutral context rather than a problem).
    high = medium = low = 0
    for finding in header_report.findings:
        if finding.status == "ok":
            continue
        sev = finding.rule.severity
        high += sev == "high"
        medium += sev == "medium"
        low += sev == "low"
    for issue in (*deep, *(i for f in cookie_report.findings for i in f.issues)):
        high += issue.level == "high"
        medium += issue.level == "medium"
        low += issue.level == "low"

    return HostResult(
        url = url,
        final_url = str(response.url),
        status_code = response.status_code,
        grade = header_report.grade,
        score = header_report.score,
        high = high, medium = medium, low = low,
    )


@dataclass
class MassReport:
    results: list[HostResult] = field(default_factory = list)

    @property
    def scanned(self) -> int:
        return len(self.results)

    @property
    def reachable(self) -> int:
        return sum(1 for r in self.results if r.ok)

    def exit_code(self) -> int:
        """2 if any host graded F or had a high finding, 1 for C/D/medium."""
        code = 0
        for r in self.results:
            if not r.ok:
                continue
            if r.grade == "F" or r.high:
                return 2
            if r.grade in ("C", "D") or r.medium:
                code = max(code, 1)
        return code


def scan_many(
    urls: list[str], *,
    concurrency: int = 10,
    per_host_timeout: float = 10.0,
    rate: float = 0.0,
    user_agent: str = DEFAULT_USER_AGENT,
    on_result = None,
) -> MassReport:
    """
    Scan every URL in a thread pool, at most ``concurrency`` at a time and
    no faster than ``rate`` requests/second (0 = unlimited). ``on_result``,
    if given, is called with each HostResult as it lands (for a live
    progress bar). Results come back in the original target order.
    """
    limiter = RateLimiter(rate)
    results: dict[str, HostResult] = {}

    with ThreadPoolExecutor(max_workers = max(1, concurrency)) as pool:
        futures = {
            pool.submit(
                _scan_one, url,
                timeout = per_host_timeout, user_agent = user_agent, limiter = limiter,
            ): url
            for url in urls
        }
        for future in as_completed(futures):
            result = future.result()
            results[futures[future]] = result
            if on_result is not None:
                on_result(result)

    return MassReport([results[url] for url in urls])

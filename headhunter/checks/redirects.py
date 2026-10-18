"""
Redirect-chain analysis.

httpx already followed the redirects; this check reads back the hops in
``response.history`` and flags the security-relevant ones:

  * HTTPS → HTTP downgrades anywhere in the chain
  * a cookie set on a plain-HTTP hop (exposed before TLS begins)
  * the first hop being an HTTP → HTTPS bounce with no HSTS on arrival
    (the initial plaintext request is SSL-strippable)
  * cross-host redirects (useful recon; informational)
  * excessively long chains

It does not itself test for open redirects — that belongs with active
request crafting, not with reading a chain we already followed.
"""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlparse

import httpx

from ..types import ISSUE_ORDER, Issue


@dataclass(frozen = True, slots = True)
class Hop:
    status: int
    from_url: str
    to_url: str
    set_cookie: bool


@dataclass(frozen = True, slots = True)
class RedirectReport:
    hops: list[Hop]
    issues: list[Issue]

    @property
    def count(self) -> int:
        return len(self.hops)


def _scheme(url: str) -> str:
    return urlparse(url).scheme


def _host(url: str) -> str:
    return urlparse(url).hostname or ""


def analyse_redirects(response: httpx.Response) -> RedirectReport:
    """
    Walk response.history and build the hop list plus any issues.
    """
    chain = [*response.history, response]
    hops: list[Hop] = []
    for i, resp in enumerate(response.history):
        nxt = chain[i + 1]
        hops.append(Hop(
            status = resp.status_code,
            from_url = str(resp.url),
            to_url = str(nxt.url),
            set_cookie = "set-cookie" in resp.headers,
        ))

    issues: list[Issue] = []

    for hop in hops:
        if _scheme(hop.from_url) == "https" and _scheme(hop.to_url) == "http":
            issues.append(Issue(
                "high",
                "HTTPS → HTTP downgrade",
                f"{hop.from_url} redirected to insecure {hop.to_url}",
                "Never redirect from HTTPS down to HTTP",
            ))
        if hop.set_cookie and _scheme(hop.from_url) == "http":
            issues.append(Issue(
                "high",
                "Cookie set on a plain-HTTP hop",
                f"A Set-Cookie was sent by {hop.from_url} before TLS — it crossed "
                "the network in the clear",
                "Set cookies only after the redirect to HTTPS completes",
            ))

    # The classic SSL-strip surface: the user typed/clicked http:// and the
    # site bounces to https://, but if the final response carries no HSTS,
    # that first plaintext request is interceptable on every visit
    if hops and _scheme(hops[0].from_url) == "http" and _scheme(str(response.url)) == "https":
        if "strict-transport-security" not in response.headers:
            issues.append(Issue(
                "medium",
                "HTTP entry point without HSTS",
                "The chain starts on http:// and upgrades to https://, but the "
                "final response sets no Strict-Transport-Security, so the first "
                "request each visit is SSL-strippable",
                "Add HSTS (and submit to the preload list) so browsers go "
                "straight to HTTPS",
            ))

    # Cross-host hops — informational recon value (where did we end up?)
    for hop in hops:
        if _host(hop.from_url) != _host(hop.to_url):
            issues.append(Issue(
                "info",
                "Cross-host redirect",
                f"{_host(hop.from_url)} → {_host(hop.to_url)}",
            ))

    if len(hops) >= 5:
        issues.append(Issue(
            "low",
            "Long redirect chain",
            f"{len(hops)} redirects before the final response — each hop adds "
            "latency and surface area",
            "Collapse the chain to a single redirect where possible",
        ))

    issues.sort(key = lambda i: ISSUE_ORDER[i.level])
    return RedirectReport(hops, issues)

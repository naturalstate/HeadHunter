"""
Cross-Origin Resource Sharing (CORS) analysis.

A permissive CORS policy lets a malicious website read responses from
this site in the victim's authenticated browser session. The dangerous
shapes are well known:

  * reflecting an arbitrary Origin back in Access-Control-Allow-Origin
    while also allowing credentials — the attacker's page can then read
    the victim's private data
  * trusting `null`, which any sandboxed iframe can send
  * `Access-Control-Allow-Origin: *` together with credentials (browsers
    reject this combination, but seeing it signals a misunderstanding)
  * trusting the whole base domain via a sloppy suffix match, so
    evil-example.com or example.com.attacker.com is accepted

We probe by sending a few crafted Origin values and seeing what the
server reflects. This issues a small number of extra GET requests to the
SAME url the user already asked us to scan — no new hosts.
"""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlparse

import httpx

from ..http import DEFAULT_USER_AGENT
from ..types import ISSUE_ORDER, Issue


@dataclass(frozen = True, slots = True)
class CorsProbe:
    """What the server did with one Origin we sent."""
    sent_origin: str
    allow_origin: str | None
    allow_credentials: bool


@dataclass(frozen = True, slots = True)
class CorsReport:
    probes: list[CorsProbe]
    issues: list[Issue]
    # True when the site returned no CORS headers at all (the safe default)
    no_cors: bool

    @property
    def worst(self) -> str:
        if not self.issues:
            return "info"
        return min((i.level for i in self.issues), key = lambda lvl: ISSUE_ORDER[lvl])


def _evil_origin(url: str) -> tuple[str, str, str]:
    """
    Derive three test origins from the target:
      - a totally unrelated attacker origin
      - the registrable domain with an attacker prefix (suffix-match bait)
      - the literal string "null"
    """
    host = urlparse(url).hostname or "example.com"
    unrelated = "https://evil.example"
    # Bait a naive endswith() check: <target>.attacker-controlled
    suffix_bait = f"https://{host}.attacker.example"
    return (unrelated, suffix_bait, "null")


def analyse_cors(
    url: str,
    *,
    timeout: float = 10.0,
    user_agent: str = DEFAULT_USER_AGENT,
) -> CorsReport:
    """
    Send a handful of Origin-bearing requests and judge the reflections.
    """
    unrelated, suffix_bait, null_origin = _evil_origin(url)
    probes: list[CorsProbe] = []
    issues: list[Issue] = []

    for origin in (unrelated, suffix_bait, null_origin):
        try:
            resp = httpx.get(
                url,
                timeout = timeout,
                follow_redirects = True,
                headers = {"User-Agent": user_agent, "Origin": origin},
            )
        except httpx.RequestError:
            continue
        acao = resp.headers.get("access-control-allow-origin")
        acac = (resp.headers.get("access-control-allow-credentials") or "").lower() == "true"
        probes.append(CorsProbe(origin, acao, acac))

    if not probes:
        return CorsReport(probes, [], no_cors = True)

    any_cors = any(p.allow_origin is not None for p in probes)

    for probe in probes:
        acao = probe.allow_origin
        if acao is None:
            continue
        reflected = acao == probe.sent_origin
        if reflected and probe.allow_credentials:
            issues.append(Issue(
                "high",
                "Reflects arbitrary Origin with credentials",
                f"Sent Origin: {probe.sent_origin} and the server returned it in "
                "Access-Control-Allow-Origin together with "
                "Allow-Credentials: true — any site can read authenticated responses",
                "Reflect only an explicit allow-list of trusted origins; never "
                "combine a reflected Origin with credentials",
            ))
        elif reflected:
            issues.append(Issue(
                "medium",
                "Reflects arbitrary Origin",
                f"Sent Origin: {probe.sent_origin} and the server echoed it back. "
                "Without credentials the risk is lower, but any origin can read "
                "non-credentialed responses",
                "Return only origins from a trusted allow-list",
            ))
        elif acao == "null":
            issues.append(Issue(
                "high" if probe.allow_credentials else "medium",
                "Trusts the 'null' origin",
                "Access-Control-Allow-Origin: null is returned — any sandboxed "
                "iframe or data: document can send Origin: null and read the response",
                "Never allow the null origin",
            ))
        elif acao == "*" and probe.allow_credentials:
            issues.append(Issue(
                "low",
                "Wildcard ACAO with credentials flag",
                "Access-Control-Allow-Origin: * alongside Allow-Credentials: true "
                "— browsers reject this pairing, but it signals a misconfigured policy",
                "Decide between a wildcard (no credentials) or an allow-list (with)",
            ))

    issues.sort(key = lambda i: ISSUE_ORDER[i.level])
    return CorsReport(probes, issues, no_cors = not any_cors)

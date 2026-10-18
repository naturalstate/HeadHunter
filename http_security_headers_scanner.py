"""
©AngelaMos | 2026
http_headers_scanner.py

Scan a URL and grade its HTTP security headers A–F

When a browser asks a website for a page, the server sends back the
page itself PLUS a bunch of metadata called "HTTP response headers."
Some of those headers are security-critical: they tell the browser
"only talk to me over HTTPS," "do not let other sites embed me in
an iframe," "ignore guesses about file types," and more

If a website forgets these headers, real attacks become easier:
clickjacking, MIME-sniffing, mixed-content downgrades, XSS that
otherwise would have been stopped by a good Content-Security-Policy.
This script connects to a URL, pulls the headers, and tells you which
ones are missing or weak

────────────────────────────────────────────────────────────────────
The headers we care about
────────────────────────────────────────────────────────────────────
  Strict-Transport-Security  forces HTTPS for return visits
  Content-Security-Policy    controls which scripts/styles may load
  X-Content-Type-Options     disables MIME-sniffing
  X-Frame-Options            controls iframe embedding (clickjacking)
  Referrer-Policy            limits Referer leakage
  Permissions-Policy         disables browser features the page does
                             not need (camera, microphone, etc.)

Each rule has a severity (high / medium / low). The score is the
percentage of weighted points the site earned. The grade comes from
the score: 90+ A, 80+ B, 70+ C, 60+ D, otherwise F. This mirrors the
model used by the Mozilla Observatory

────────────────────────────────────────────────────────────────────
What this script does NOT do
────────────────────────────────────────────────────────────────────
  - It does not crawl the site, only the URL you give it
  - It does not parse complex CSP directives (just checks presence)
  - It does not test for actual XSS or open redirects

This is foundational: learn the headers, then graduate to bigger
tools like Mozilla Observatory or `securityheaders.com`

────────────────────────────────────────────────────────────────────
What this file exposes
────────────────────────────────────────────────────────────────────
  HeaderRule        — one rule (header name, severity, description, ...)
  HeaderFinding     — the result of evaluating one rule
  ScanReport        — full report (url, status_code, findings, score, grade)
  evaluate_header() — run one rule against a set of headers
  scan()            — fetch a URL and run every rule
  main()            — CLI entry point used by `headers <url>`
"""

# Standard library: parse command-line flags like `--timeout 5` into
# a tidy object so we do not have to slice `sys.argv` by hand.
import argparse
# Standard library: decode base64 / JSON inside cookie values (JWTs).
import base64
import binascii
import json
# Standard library: regular expressions — we use `re.search` to match
# header values against rule patterns (e.g. `max-age\s*=\s*[1-9]` for
# HSTS, which must reject `max-age=0`).
import re
# Standard library: access to interpreter internals — we use it for
# stderr writes and to exit the process with a specific status code.
import sys
# Standard library: a decorator that turns a class into a small,
# immutable data record without writing `__init__` boilerplate.
from dataclasses import dataclass
# Standard library: work out how long a cookie lives from Expires.
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
# Standard library: a type hint that pins a value to a small fixed
# set of strings (here: severity levels like "good"/"warn"). Mypy
# catches typos.
from typing import Literal

# Third-party (httpx): the HTTP client that actually fetches the URL.
# Modern replacement for `requests` — supports timeouts and HTTP/2.
import httpx
# Third-party (rich): the printer that draws colored output to the
# terminal, with full Unicode and width handling.
from rich.console import Console
# Third-party (rich): draws a bordered box around content — we use
# it for the summary banner at the top of the report.
from rich.panel import Panel
# Third-party (rich): builds the colored ASCII table that lists each
# header finding with its severity.
from rich.table import Table
# Third-party (rich): box styles (rounded corners, etc.) for tables/panels.
from rich import box
# Third-party (rich): lets us stitch the grade and score bar side by side.
from rich.text import Text
# Third-party (rich): stacks several renderables inside one panel.
from rich.console import Group
# Third-party (rich): escapes `[` in header values so rich does not
# mistake them for color markup.
from rich.markup import escape

# =============================================================================
# Branding — the banner shown at the top of every run
# =============================================================================

TOOL_NAME: str = "HEADHUNTER"
TOOL_VERSION: str = "0.1.0"
TOOL_TAGLINE: str = "HTTP header & cookie recon toolkit"

BANNER_LINES: list[str] = [
    "██╗  ██╗███████╗ █████╗ ██████╗ ██╗  ██╗██╗   ██╗███╗   ██╗████████╗███████╗██████╗",
    "██║  ██║██╔════╝██╔══██╗██╔══██╗██║  ██║██║   ██║████╗  ██║╚══██╔══╝██╔════╝██╔══██╗",
    "███████║█████╗  ███████║██║  ██║███████║██║   ██║██╔██╗ ██║   ██║   █████╗  ██████╔╝",
    "██╔══██║██╔══╝  ██╔══██║██║  ██║██╔══██║██║   ██║██║╚██╗██║   ██║   ██╔══╝  ██╔══██╗",
    "██║  ██║███████╗██║  ██║██████╔╝██║  ██║╚██████╔╝██║ ╚████║   ██║   ███████╗██║  ██║",
    "╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚═╝  ╚═╝",
]

# One color per banner row — a top-to-bottom cyan → magenta gradient
BANNER_GRADIENT: list[str] = [
    "#00f5ff", "#00c8ff", "#3d9bff", "#7a6bff", "#b44dff", "#ff3df2",
]


def _render_banner(console: Console) -> None:
    """
    Print the gradient ASCII banner, or a one-line fallback when the
    terminal is too narrow to fit it without wrapping
    """
    if console.width < len(BANNER_LINES[0]) + 2:
        console.print(
            f"[bold #00f5ff]{TOOL_NAME}[/] [dim]v{TOOL_VERSION}[/] "
            f"[#b44dff]· {TOOL_TAGLINE}[/]\n"
        )
        return

    console.print()
    for line, color in zip(BANNER_LINES, BANNER_GRADIENT):
        console.print(f"[bold {color}]{line}[/]", highlight = False)
    console.print(
        f"[dim]{'─' * 19}[/] [#b44dff]{TOOL_TAGLINE}[/] "
        f"[dim]· v{TOOL_VERSION} {'─' * 19}[/]\n",
        highlight = False,
    )

# =============================================================================
# Severity type — three valid values
# =============================================================================
# Literal["high", "medium", "low"] is a type hint that says "this string
# can ONLY be one of these three values." Mypy will catch typos like
# "hgih" at edit time. We chose Literal over an Enum because Carter's
# style guide prefers Literals for small fixed sets

Severity = Literal["high", "medium", "low"]
Status = Literal["ok", "weak", "missing"]


# =============================================================================
# HeaderRule — one rule we evaluate against the response
# =============================================================================


@dataclass(frozen = True, slots = True)
class HeaderRule:
    """
    A single security-header check

    `frozen=True` makes the dataclass immutable — once created, its
    fields cannot change. `slots=True` makes instances lightweight in
    memory. Together these two flags create a clean "value object"

    Fields
    ------
    header
        The HTTP header name to look for (case-insensitive)
    severity
        How important the header is. Drives the point value below
    description
        One sentence explaining what the header does. Shown in output
    recommendation
        Concrete fix the user should apply if the header is missing
    must_match
        Optional regex pattern (case-insensitive) the value MUST match.
        Use a plain word for substring matching (e.g. ``nosniff``), or a
        real regex for stricter checks. Example: ``max-age\\s*=\\s*[1-9]``
        requires ``max-age`` to be a positive integer, which rejects the
        actively-harmful ``max-age=0``. If this is set and the value
        does not match, we report `weak` instead of `ok`
    """
    header: str
    severity: Severity
    description: str
    recommendation: str
    must_match: str | None = None


# =============================================================================
# The rules table — single source of truth for what we check
# =============================================================================
# Adding a header to this list is the only change needed to extend
# the scanner. The check logic is generic — it walks this list at
# runtime and applies each rule the same way

RULES: list[HeaderRule] = [
    HeaderRule(
        header = "Strict-Transport-Security",
        severity = "high",
        description = (
            "Tells the browser to ONLY connect over HTTPS for the "
            "next N seconds, defeating SSL-stripping attacks"
        ),
        recommendation = (
            "Add: Strict-Transport-Security: "
            "max-age=31536000; includeSubDomains"
        ),
        # Require max-age to be a positive integer — `max-age=0`
        # actively disables HSTS, so we must reject it. The regex
        # accepts whitespace around `=` to tolerate `max-age = 60`.
        must_match = r"max-age\s*=\s*[1-9]",
    ),
    HeaderRule(
        header = "Content-Security-Policy",
        severity = "high",
        description = (
            "Controls which scripts, styles, frames, and connections "
            "the browser may load — the strongest XSS defense"
        ),
        recommendation = (
            "Add a Content-Security-Policy that disallows "
            "'unsafe-inline' and limits sources to trusted origins"
        ),
    ),
    HeaderRule(
        header = "X-Content-Type-Options",
        severity = "medium",
        description = (
            "Stops browsers from second-guessing the Content-Type "
            "and treating a .txt file as HTML — defeats MIME-sniffing"
        ),
        recommendation = "Add: X-Content-Type-Options: nosniff",
        # Value must literally be `nosniff`; anything else is broken.
        # `re.search("nosniff", ...)` is a substring match here — no
        # special regex characters in the pattern.
        must_match = "nosniff",
    ),
    HeaderRule(
        header = "X-Frame-Options",
        severity = "medium",
        description = (
            "Prevents another site from embedding this page in an "
            "iframe, defeating clickjacking attacks"
        ),
        recommendation = (
            "Add: X-Frame-Options: DENY (or use "
            "Content-Security-Policy: frame-ancestors 'none')"
        ),
    ),
    HeaderRule(
        header = "Referrer-Policy",
        severity = "low",
        description = (
            "Limits how much of the current URL leaks to other sites "
            "when the user clicks an outbound link"
        ),
        recommendation = (
            "Add: Referrer-Policy: strict-origin-when-cross-origin"
        ),
    ),
    HeaderRule(
        header = "Permissions-Policy",
        severity = "low",
        description = (
            "Disables browser features the page does not use "
            "(camera, microphone, geolocation, payments, etc.)"
        ),
        recommendation = (
            "Add: Permissions-Policy: "
            "camera=(), microphone=(), geolocation=()"
        ),
    ),
]


# =============================================================================
# Severity → points. Drives the final score
# =============================================================================
# Each present-and-correct header earns its full points; weak presence
# earns half points; missing earns zero. Total achievable = sum of
# all rule points. The score is (earned / total) * 100, rounded

SEVERITY_POINTS: dict[Severity,
                      int] = {
                          "high": 30,
                          "medium": 15,
                          "low": 5,
                      }


# =============================================================================
# HeaderFinding — the result of evaluating one rule
# =============================================================================


@dataclass(frozen = True, slots = True)
class HeaderFinding:
    """
    Outcome of running one HeaderRule against the response headers

    Fields
    ------
    rule
        The rule we evaluated. Carrying it inside the finding means
        the renderer never has to look up the rule again
    status
        "ok"      — header is present and (if applicable) the value
                    matches must_match
        "weak"    — header is present but the value is wrong
        "missing" — header is not in the response at all
    actual_value
        Whatever the server actually sent for this header, or None
        when the header was missing entirely
    note
        Short human-readable explanation. Shown in the table next
        to the status column
    """
    rule: HeaderRule
    status: Status
    actual_value: str | None
    note: str


# =============================================================================
# ScanReport — the full result returned by scan()
# =============================================================================


@dataclass(frozen = True, slots = True)
class ScanReport:
    """
    A full scan result for one URL

    The `score` and `grade` properties are computed on demand from
    the findings, so they always reflect whatever the rules table
    looked like at scan time
    """
    url: str
    final_url: str
    status_code: int
    findings: list[HeaderFinding]

    @property
    def score(self) -> int:
        """
        Return a 0–100 score reflecting the weighted findings

        Formula
        -------
            earned = full points for every "ok"
                   + half points for every "weak"
                   + zero  for every "missing"
            score  = round(earned / total * 100)
        """
        total = sum(SEVERITY_POINTS[r.severity] for r in RULES)
        # Guard against an empty rules table — would only matter if
        # someone deletes RULES while testing. Keeps the code total
        if total == 0:
            return 0

        earned = 0.0
        for finding in self.findings:
            full = SEVERITY_POINTS[finding.rule.severity]
            if finding.status == "ok":
                earned += full
            elif finding.status == "weak":
                earned += full / 2
            # "missing" earns 0 — no else branch needed

        # Round-half-up via int(x + 0.5) avoids Python's banker's
        # rounding, which would map round(0.5) -> 0 and round(2.5) -> 2
        # — surprising for a score that should always round up at the
        # .5 boundary
        return int((earned / total) * 100 + 0.5)

    @property
    def grade(self) -> str:
        """
        Map the score to a letter grade A–F
        """
        score = self.score
        if score >= 90:
            return "A"
        if score >= 80:
            return "B"
        if score >= 70:
            return "C"
        if score >= 60:
            return "D"
        return "F"


# =============================================================================
# Header evaluation — pure function, no I/O
# =============================================================================
# Splitting this out from scan() makes it trivially testable: pass in
# a rule and a dict of headers, get back a finding. No network needed


def evaluate_header(
    rule: HeaderRule,
    response_headers: dict[str,
                           str],
) -> HeaderFinding:
    """
    Apply a single HeaderRule to a set of response headers

    HTTP header names are case-insensitive per RFC 7230 — `HSTS` and
    `hsts` and `Hsts` are the same header. We normalize both sides
    to lowercase before comparing
    """
    target = rule.header.lower()

    # Walk the response headers manually instead of building a
    # case-insensitive dict. The input is always a plain dict here —
    # scan() converts httpx's Headers object before calling us, so
    # tests can pass any dict[str, str] without ceremony
    actual_value: str | None = None
    for name, value in response_headers.items():
        if name.lower() == target:
            actual_value = value
            break

    if actual_value is None:
        return HeaderFinding(
            rule = rule,
            status = "missing",
            actual_value = None,
            note = f"Header `{rule.header}` is not set",
        )

    # If the rule has no must_match check, presence is enough
    if rule.must_match is None:
        return HeaderFinding(
            rule = rule,
            status = "ok",
            actual_value = actual_value,
            note = "Present",
        )

    # Otherwise verify the value matches the required pattern.
    # re.search finds the pattern anywhere in the string — for a plain
    # word like `nosniff` that behaves as a substring check; for a
    # real regex like `max-age\s*=\s*[1-9]` it enforces a richer
    # condition (positive integer after `max-age=`)
    if re.search(rule.must_match, actual_value, re.IGNORECASE):
        return HeaderFinding(
            rule = rule,
            status = "ok",
            actual_value = actual_value,
            note = f"Present and matches `{rule.must_match}`",
        )

    return HeaderFinding(
        rule = rule,
        status = "weak",
        actual_value = actual_value,
        note = (
            f"Present but does not match `{rule.must_match}` "
            f"(got `{actual_value}`)"
        ),
    )


# =============================================================================
# scan() — fetch the URL and apply every rule
# =============================================================================


# A polite, identifiable User-Agent. Some servers block requests with
# the default httpx UA or no UA at all
DEFAULT_USER_AGENT: str = (
    "headhunter/0.1 "
    "(+https://github.com/CarterPerez-dev/Cybersecurity-Projects)"
)


def scan(
    url: str,
    *,
    timeout: float = 10.0,
    user_agent: str = DEFAULT_USER_AGENT,
) -> ScanReport:
    """
    Fetch `url` once and grade its response headers

    Parameters
    ----------
    url
        Full URL including the scheme. Bare hostnames like
        "example.com" are NOT supported because we cannot guess
        whether the user wanted http or https
    timeout
        Seconds before we give up on a slow server. Default 10
    user_agent
        Sent as the User-Agent header. Some sites serve different
        responses to bots; the default identifies us honestly

    Returns
    -------
    ScanReport
        Containing the findings, status code, and final URL after
        any redirects

    Raises
    ------
    httpx.RequestError
        On DNS failure, connection refusal, timeout, etc. The CLI
        catches these to print a clean error message
    """
    response = fetch(url, timeout = timeout, user_agent = user_agent)
    return build_header_report(url, response)


def fetch(
    url: str,
    *,
    timeout: float = 10.0,
    user_agent: str = DEFAULT_USER_AGENT,
) -> httpx.Response:
    """
    Make the one request every check shares

    follow_redirects=True means http://example.com → https://example.com
    is followed automatically. We grade the FINAL URL, not the first
    one, because that is the one users actually see. The hops along the
    way are kept in `response.history` — the cookie check reads those
    too, since redirects often set cookies
    """
    return httpx.get(
        url,
        timeout = timeout,
        follow_redirects = True,
        headers = {"User-Agent": user_agent},
    )


def build_header_report(url: str, response: httpx.Response) -> ScanReport:
    """
    Grade the security headers of an already-fetched response
    """
    # httpx Headers object behaves like a dict for our purposes.
    # dict(response.headers) gives us a regular dict[str, str]
    response_headers = dict(response.headers)

    # Run every rule against the response. List comprehension is
    # cleaner than a for-loop with .append() here
    findings = [evaluate_header(rule, response_headers) for rule in RULES]

    return ScanReport(
        url = url,
        final_url = str(response.url),
        status_code = response.status_code,
        findings = findings,
    )


# =============================================================================
# Cookies — parse every Set-Cookie, identify it, and audit its attributes
# =============================================================================
# A cookie's *attributes* decide how safely the browser handles it:
#
#   Secure      only sent over HTTPS
#   HttpOnly    invisible to JavaScript (blunts XSS session theft)
#   SameSite    whether it rides along on cross-site requests (CSRF)
#   Domain      which hosts receive it (unset = only the exact host)
#   Path        which URL paths receive it
#   Expires /   how long it lives; unset = "session cookie" that dies
#   Max-Age     when the browser closes
#
# Two name prefixes are enforced by browsers:
#   __Secure-   must have Secure
#   __Host-     must have Secure, Path=/ and NO Domain (locked to host)
#
# Limitation: we only see cookies the SERVER sets via Set-Cookie. Cookies
# that JavaScript creates after the page loads (most analytics) are
# invisible to a plain HTTP client.

IssueLevel = Literal["high", "medium", "low", "info"]

ISSUE_ORDER: dict[IssueLevel, int] = {"high": 0, "medium": 1, "low": 2, "info": 3}

# Browsers clamp cookie lifetimes to 400 days (RFC 6265bis)
MAX_COOKIE_DAYS: int = 400

# Names that usually hold something worth stealing. Used only when the
# cookie is not in the known-cookie table below
SENSITIVE_NAME_PATTERN: str = (
    r"sess|sid|token|auth|jwt|login|logged|remember|account|user|identity|api[-_]?key"
)
CSRF_NAME_PATTERN: str = r"csrf|xsrf"

JWT_PATTERN: str = r"^eyJ[\w-]+\.eyJ[\w-]+\.[\w-]*$"
BIGIP_PATTERN: str = r"^(\d+)\.(\d+)\.0000$"


@dataclass(frozen = True, slots = True)
class KnownCookie:
    """
    One entry in the built-in cookie fingerprint table

    match
        "exact"  — the cookie name equals `name` (case-insensitive)
        "prefix" — the cookie name starts with `name`
    category
        Drives how strict the attribute checks are. "Session" and
        "Security" cookies get the harshest treatment; "Analytics"
        and "Marketing" cookies are usually JS-readable by design
    """
    name: str
    vendor: str
    category: str
    purpose: str
    match: Literal["exact", "prefix"] = "exact"


# Small, hand-curated fingerprint table — enough to recognise the common
# CDNs, load balancers, frameworks and trackers. Swap in or merge a
# bigger database later (e.g. the Open Cookie Database) without
# touching the check logic
KNOWN_COOKIES: list[KnownCookie] = [
    # --- CDN / WAF / bot management ---------------------------------------
    KnownCookie("__cf_bm", "Cloudflare", "Security", "Bot Management score"),
    KnownCookie("cf_clearance", "Cloudflare", "Security", "Passed a Cloudflare challenge"),
    KnownCookie("_cfuvid", "Cloudflare", "Security", "Rate limiting visitor ID"),
    KnownCookie("__cfruid", "Cloudflare", "Security", "Rate limiting visitor ID (legacy)"),
    KnownCookie("__cflb", "Cloudflare", "Load balancing", "Load balancer session affinity"),
    KnownCookie("__cfwaitingroom", "Cloudflare", "Functional", "Waiting Room queue position"),
    KnownCookie("cfz_", "Cloudflare Zaraz", "Analytics", "Server-side tag manager state", "prefix"),
    KnownCookie("cf_chl_", "Cloudflare", "Security", "Challenge state", "prefix"),
    KnownCookie("_abck", "Akamai", "Security", "Bot Manager sensor data"),
    KnownCookie("ak_bmsc", "Akamai", "Security", "Bot Manager"),
    KnownCookie("bm_sv", "Akamai", "Security", "Bot Manager"),
    KnownCookie("bm_sz", "Akamai", "Security", "Bot Manager"),
    KnownCookie("bm_mi", "Akamai", "Security", "Bot Manager"),
    KnownCookie("visid_incap_", "Imperva Incapsula", "Security", "Visitor ID", "prefix"),
    KnownCookie("incap_ses_", "Imperva Incapsula", "Security", "Session", "prefix"),
    KnownCookie("nlbi_", "Imperva Incapsula", "Load balancing", "Load balancer", "prefix"),
    KnownCookie("reese84", "Imperva", "Security", "Advanced Bot Protection"),
    KnownCookie("sucuri_cloudproxy_uuid_", "Sucuri", "Security", "WAF visitor ID", "prefix"),
    KnownCookie("datadome", "DataDome", "Security", "Bot protection"),
    KnownCookie("_px", "HUMAN (PerimeterX)", "Security", "Bot defender", "prefix"),
    # --- Cloud load balancers / affinity -----------------------------------
    KnownCookie("AWSALB", "AWS", "Load balancing", "Application Load Balancer stickiness"),
    KnownCookie("AWSALBCORS", "AWS", "Load balancing", "ALB stickiness (cross-site)"),
    KnownCookie("AWSALBTG", "AWS", "Load balancing", "ALB target group stickiness"),
    KnownCookie("AWSALBTGCORS", "AWS", "Load balancing", "ALB target group stickiness (cross-site)"),
    KnownCookie("AWSALBAPP-", "AWS", "Load balancing", "ALB application cookie stickiness", "prefix"),
    KnownCookie("AWSELB", "AWS", "Load balancing", "Classic Load Balancer stickiness"),
    KnownCookie("ARRAffinity", "Microsoft Azure", "Load balancing", "App Service instance affinity"),
    KnownCookie("ARRAffinitySameSite", "Microsoft Azure", "Load balancing", "App Service affinity (cross-site)"),
    KnownCookie("GCLB", "Google Cloud", "Load balancing", "Load balancer session affinity"),
    KnownCookie("BIGipServer", "F5 BIG-IP", "Load balancing", "Pool member persistence", "prefix"),
    KnownCookie("TS01", "F5 BIG-IP ASM", "Security", "WAF integrity cookie", "prefix"),
    KnownCookie("SERVERID", "HAProxy", "Load balancing", "Backend server persistence"),
    KnownCookie("ROUTEID", "Apache mod_proxy", "Load balancing", "Balancer route"),
    KnownCookie("__vercel_live_token", "Vercel", "Functional", "Preview comments"),
    KnownCookie("_vercel_jwt", "Vercel", "Session", "Deployment protection"),
    KnownCookie("nf_jwt", "Netlify", "Session", "Netlify Identity"),
    # --- Frameworks / platforms ----------------------------------------------
    KnownCookie("PHPSESSID", "PHP", "Session", "Default PHP session ID"),
    KnownCookie("JSESSIONID", "Java (Servlet)", "Session", "Java EE / Tomcat session ID"),
    KnownCookie("ASP.NET_SessionId", "ASP.NET", "Session", "ASP.NET session ID"),
    KnownCookie(".ASPXAUTH", "ASP.NET", "Session", "Forms authentication ticket"),
    KnownCookie(".AspNetCore.Session", "ASP.NET Core", "Session", "Session state"),
    KnownCookie(".AspNetCore.Identity.Application", "ASP.NET Core", "Session", "Identity login"),
    KnownCookie(".AspNetCore.Antiforgery.", "ASP.NET Core", "CSRF", "Anti-forgery token", "prefix"),
    KnownCookie(".AspNetCore.", "ASP.NET Core", "Functional", "Framework cookie", "prefix"),
    KnownCookie("connect.sid", "Express (Node.js)", "Session", "express-session ID"),
    KnownCookie("sessionid", "Django", "Session", "Django session ID"),
    KnownCookie("csrftoken", "Django", "CSRF", "CSRF token"),
    KnownCookie("laravel_session", "Laravel", "Session", "Laravel session"),
    KnownCookie("XSRF-TOKEN", "Laravel / Angular", "CSRF", "CSRF token read by JavaScript"),
    KnownCookie("_session_id", "Ruby on Rails", "Session", "Rails session"),
    KnownCookie("rack.session", "Ruby (Rack)", "Session", "Rack session"),
    KnownCookie("ci_session", "CodeIgniter", "Session", "CodeIgniter session"),
    KnownCookie("CAKEPHP", "CakePHP", "Session", "CakePHP session"),
    KnownCookie("frontend", "Magento", "Session", "Magento storefront session"),
    KnownCookie("wordpress_logged_in_", "WordPress", "Session", "Logged-in user", "prefix"),
    KnownCookie("wordpress_sec_", "WordPress", "Session", "Admin auth", "prefix"),
    KnownCookie("wordpress_", "WordPress", "Session", "Auth cookie", "prefix"),
    KnownCookie("wp-settings-", "WordPress", "Functional", "Admin UI preferences", "prefix"),
    KnownCookie("wp_lang", "WordPress", "Functional", "Language preference"),
    KnownCookie("next-auth.session-token", "NextAuth.js", "Session", "Login session"),
    KnownCookie("next-auth.csrf-token", "NextAuth.js", "CSRF", "CSRF token"),
    KnownCookie("next-auth.callback-url", "NextAuth.js", "Functional", "Post-login redirect"),
    KnownCookie("_shopify_y", "Shopify", "Analytics", "Visitor tracking"),
    KnownCookie("_shopify_s", "Shopify", "Analytics", "Session tracking"),
    KnownCookie("_secure_session_id", "Shopify", "Session", "Checkout session"),
    KnownCookie("_shopify_essential", "Shopify", "Session", "Essential store session"),
    KnownCookie("SS_MID", "Squarespace", "Analytics", "Visitor ID"),
    KnownCookie("crumb", "Squarespace", "CSRF", "CSRF token"),
    KnownCookie("_wixCIDX", "Wix", "Analytics", "Visitor ID"),
    KnownCookie("svSession", "Wix", "Session", "Visitor session"),
    # --- Analytics / marketing ------------------------------------------------
    KnownCookie("_ga", "Google Analytics", "Analytics", "Client ID"),
    KnownCookie("_ga_", "Google Analytics 4", "Analytics", "Session state", "prefix"),
    KnownCookie("_gid", "Google Analytics", "Analytics", "24-hour visitor ID"),
    KnownCookie("_gat", "Google Analytics", "Analytics", "Request throttling", "prefix"),
    KnownCookie("_gcl_", "Google Ads", "Marketing", "Conversion linker", "prefix"),
    KnownCookie("NID", "Google", "Marketing", "Preferences / ad personalisation"),
    KnownCookie("_fbp", "Meta (Facebook)", "Marketing", "Pixel browser ID"),
    KnownCookie("_fbc", "Meta (Facebook)", "Marketing", "Ad click ID"),
    KnownCookie("_clck", "Microsoft Clarity", "Analytics", "User ID"),
    KnownCookie("_clsk", "Microsoft Clarity", "Analytics", "Session"),
    KnownCookie("MUID", "Microsoft", "Marketing", "Cross-site user ID"),
    KnownCookie("_uetsid", "Microsoft Ads", "Marketing", "UET session"),
    KnownCookie("_uetvid", "Microsoft Ads", "Marketing", "UET visitor"),
    KnownCookie("_hj", "Hotjar", "Analytics", "Session recording", "prefix"),
    KnownCookie("__hstc", "HubSpot", "Marketing", "Visitor tracking"),
    KnownCookie("hubspotutk", "HubSpot", "Marketing", "Visitor identity"),
    KnownCookie("__hssc", "HubSpot", "Marketing", "Session tracking"),
    KnownCookie("__hssrc", "HubSpot", "Marketing", "Session restart detection"),
    KnownCookie("__cf_", "Cloudflare", "Security", "Cloudflare cookie", "prefix"),
    KnownCookie("_pk_", "Matomo", "Analytics", "Visitor / session", "prefix"),
    KnownCookie("AMCV_", "Adobe Experience Cloud", "Analytics", "Visitor ID", "prefix"),
    KnownCookie("kndctr_", "Adobe Experience Platform", "Analytics", "Web SDK visitor identity", "prefix"),
    KnownCookie("s_cc", "Adobe Analytics", "Analytics", "Cookie support check"),
    KnownCookie("ajs_", "Segment", "Analytics", "User / anonymous ID", "prefix"),
    KnownCookie("intercom-", "Intercom", "Functional", "Chat widget session", "prefix"),
    KnownCookie("__stripe_mid", "Stripe", "Security", "Fraud prevention device ID"),
    KnownCookie("__stripe_sid", "Stripe", "Security", "Fraud prevention session"),
    KnownCookie("_dd_s", "Datadog RUM", "Analytics", "Real-user monitoring session"),
    # --- Consent managers -----------------------------------------------------
    KnownCookie("OptanonConsent", "OneTrust", "Consent", "Cookie consent choices"),
    KnownCookie("OptanonAlertBoxClosed", "OneTrust", "Consent", "Banner dismissed"),
    KnownCookie("CookieConsent", "Cookiebot", "Consent", "Cookie consent choices"),
    KnownCookie("cookieyes-consent", "CookieYes", "Consent", "Cookie consent choices"),
]

# Categories where the cookie is meant to be read by JavaScript, so a
# missing HttpOnly is expected rather than a bug
JS_READABLE_CATEGORIES: set[str] = {"Analytics", "Marketing", "Consent", "CSRF"}
SENSITIVE_CATEGORIES: set[str] = {"Session"}


@dataclass(frozen = True, slots = True)
class Cookie:
    """
    One parsed Set-Cookie header

    `attributes` keys are lowercased (`secure`, `httponly`, `samesite`,
    `domain`, ...). Flag attributes like Secure map to an empty string
    """
    name: str
    value: str
    attributes: dict[str, str]
    raw: str
    set_by_url: str

    @property
    def secure(self) -> bool:
        return "secure" in self.attributes

    @property
    def httponly(self) -> bool:
        return "httponly" in self.attributes

    @property
    def samesite(self) -> str | None:
        value = self.attributes.get("samesite")
        return value.capitalize() if value else None

    @property
    def over_https(self) -> bool:
        return self.set_by_url.startswith("https://")

    def lifetime_days(self) -> float | None:
        """
        Days until expiry. None = session cookie. Max-Age wins over
        Expires when both are present (RFC 6265 §5.3)
        """
        if "max-age" in self.attributes:
            try:
                return int(self.attributes["max-age"]) / 86400
            except ValueError:
                return None
        if "expires" in self.attributes:
            try:
                expires = parsedate_to_datetime(self.attributes["expires"])
            except (TypeError, ValueError):
                return None
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo = timezone.utc)
            return (expires - datetime.now(timezone.utc)).total_seconds() / 86400
        return None


@dataclass(frozen = True, slots = True)
class CookieIssue:
    level: IssueLevel
    title: str
    detail: str
    fix: str = ""


@dataclass(frozen = True, slots = True)
class CookieFinding:
    cookie: Cookie
    identity: KnownCookie | None
    sensitive: bool
    issues: list[CookieIssue]

    @property
    def worst(self) -> IssueLevel:
        if not self.issues:
            return "info"
        return min(self.issues, key = lambda i: ISSUE_ORDER[i.level]).level


@dataclass(frozen = True, slots = True)
class CookieReport:
    findings: list[CookieFinding]
    final_url: str

    def count(self, level: IssueLevel) -> int:
        return sum(
            1 for f in self.findings for i in f.issues if i.level == level
        )

    @property
    def vendors(self) -> list[str]:
        """
        Distinct technologies the cookies reveal, in first-seen order
        """
        seen: dict[str, None] = {}
        for finding in self.findings:
            if finding.identity:
                seen[finding.identity.vendor] = None
        return list(seen)


def parse_set_cookie(raw: str, set_by_url: str) -> Cookie:
    """
    Parse one Set-Cookie header value

    We parse by hand instead of using `http.cookies.SimpleCookie`,
    which silently drops cookies it considers malformed — exactly the
    ones a security scanner wants to see
    """
    first, *rest = raw.split(";")
    name, _, value = first.partition("=")
    attributes: dict[str, str] = {}
    for part in rest:
        key, _, attr_value = part.strip().partition("=")
        key = key.strip().lower()
        if key:
            attributes[key] = attr_value.strip()
    return Cookie(
        name = name.strip(),
        value = value.strip(),
        attributes = attributes,
        raw = raw,
        set_by_url = set_by_url,
    )


def collect_cookies(response: httpx.Response) -> list[Cookie]:
    """
    Gather every Set-Cookie from the final response AND each redirect
    hop before it. Identical headers are only reported once
    """
    cookies: list[Cookie] = []
    seen: set[str] = set()
    for hop in [*response.history, response]:
        for raw in hop.headers.get_list("set-cookie"):
            if raw in seen:
                continue
            seen.add(raw)
            cookies.append(parse_set_cookie(raw, str(hop.url)))
    return cookies


def identify_cookie(name: str) -> KnownCookie | None:
    """
    Look a cookie name up in KNOWN_COOKIES — exact match first, then
    the longest matching prefix. `__Host-`/`__Secure-` are stripped
    first so `__Host-next-auth.csrf-token` still matches NextAuth
    """
    bare = re.sub(r"^__(Host|Secure)-", "", name, flags = re.IGNORECASE)
    lowered = bare.lower()
    for known in KNOWN_COOKIES:
        if known.match == "exact" and known.name.lower() == lowered:
            return known
    prefixes = [
        k for k in KNOWN_COOKIES
        if k.match == "prefix" and lowered.startswith(k.name.lower())
    ]
    return max(prefixes, key = lambda k: len(k.name), default = None)


def _b64url_json(segment: str) -> dict | None:
    """
    Decode one base64url JWT segment into a dict, or None if it is not
    valid JSON
    """
    try:
        padded = segment + "=" * (-len(segment) % 4)
        decoded = json.loads(base64.urlsafe_b64decode(padded))
    except (ValueError, binascii.Error):
        return None
    return decoded if isinstance(decoded, dict) else None


def _value_issues(cookie: Cookie) -> list[CookieIssue]:
    """
    Look inside the cookie VALUE for things that leak information
    """
    issues: list[CookieIssue] = []

    # F5 BIG-IP encodes the backend server's internal IP and port in
    # the persistence cookie: <ip as little-endian int>.<port byte-swapped>.0000
    bigip = re.match(BIGIP_PATTERN, cookie.value)
    if cookie.name.lower().startswith("bigipserver") and bigip:
        n, p = int(bigip.group(1)), int(bigip.group(2))
        ip = ".".join(str((n >> shift) & 0xFF) for shift in (0, 8, 16, 24))
        port = ((p & 0xFF) << 8) | (p >> 8)
        issues.append(CookieIssue(
            "medium",
            "Leaks internal server address",
            f"BIG-IP persistence cookie decodes to {ip}:{port}",
            "Enable cookie encryption in the BIG-IP persistence profile",
        ))

    if re.match(JWT_PATTERN, cookie.value):
        header = _b64url_json(cookie.value.split(".")[0]) or {}
        payload = _b64url_json(cookie.value.split(".")[1]) or {}
        alg = str(header.get("alg", "?"))
        claims = ", ".join(list(payload)[:8]) or "none"
        if alg.lower() == "none":
            issues.append(CookieIssue(
                "high",
                "Unsigned JWT (alg=none)",
                "Anyone can forge this token by editing the payload",
                "Sign tokens (e.g. HS256/RS256) and reject alg=none server-side",
            ))
        else:
            issues.append(CookieIssue(
                "info",
                "Value is a JWT",
                f"alg={alg}; claims: {claims}. The payload is only "
                "base64, not encrypted — anyone holding it can read it",
            ))

    if len(cookie.raw) > 4096:
        issues.append(CookieIssue(
            "low",
            "Oversized cookie",
            f"{len(cookie.raw)} bytes — browsers may drop cookies over 4096",
        ))
    return issues


def evaluate_cookie(cookie: Cookie) -> CookieFinding:
    """
    Run every attribute check against one cookie
    """
    identity = identify_cookie(cookie.name)
    category = identity.category if identity else None
    is_csrf = category == "CSRF" or (
        identity is None and re.search(CSRF_NAME_PATTERN, cookie.name, re.I)
    )
    sensitive = category in SENSITIVE_CATEGORIES or (
        identity is None
        and not is_csrf
        and bool(re.search(SENSITIVE_NAME_PATTERN, cookie.name, re.I))
    )
    issues: list[CookieIssue] = []
    lifetime = cookie.lifetime_days()

    # A Set-Cookie that expires immediately is the server DELETING a
    # cookie — flag checks are meaningless for it
    if lifetime is not None and lifetime <= 0:
        return CookieFinding(cookie, identity, sensitive, [
            CookieIssue("info", "Deletion cookie", "Expires immediately — the server is clearing it"),
        ])

    name_lower = cookie.name.lower()

    # --- Secure ----------------------------------------------------------
    if not cookie.over_https:
        issues.append(CookieIssue(
            "high" if sensitive else "medium",
            "Set over plain HTTP",
            "The cookie crossed the network unencrypted and can be sniffed",
            "Serve the site over HTTPS only and redirect HTTP before setting cookies",
        ))
    elif not cookie.secure:
        issues.append(CookieIssue(
            "high" if sensitive else "medium",
            "Missing Secure",
            "The browser will also send it over plain HTTP, where it can be intercepted",
            "Add the Secure attribute",
        ))

    # --- HttpOnly --------------------------------------------------------
    if not cookie.httponly:
        if is_csrf or category in JS_READABLE_CATEGORIES:
            issues.append(CookieIssue(
                "info",
                "Readable by JavaScript",
                "Expected for this kind of cookie — scripts need to read it",
            ))
        else:
            issues.append(CookieIssue(
                "high" if sensitive else "low",
                "Missing HttpOnly",
                "Any script on the page (including injected XSS) can read it",
                "Add HttpOnly unless client-side JavaScript truly needs the value",
            ))

    # --- SameSite --------------------------------------------------------
    samesite = cookie.samesite
    if samesite is None:
        issues.append(CookieIssue(
            "medium" if sensitive else "low",
            "Missing SameSite",
            "Browsers disagree on the default (Chrome: Lax, others may send it "
            "cross-site), so CSRF protection is inconsistent",
            "Set SameSite=Lax (or Strict for session cookies)",
        ))
    elif samesite not in ("Lax", "Strict", "None"):
        issues.append(CookieIssue(
            "medium",
            f"Invalid SameSite={cookie.attributes['samesite']}",
            "Browsers ignore unknown values and fall back to their default",
            "Use Lax, Strict, or None",
        ))
    elif samesite == "None" and not cookie.secure:
        issues.append(CookieIssue(
            "high",
            "SameSite=None without Secure",
            "Modern browsers reject this cookie outright",
            "Add Secure, or switch to SameSite=Lax",
        ))
    elif samesite == "None":
        issues.append(CookieIssue(
            "medium" if sensitive else "info",
            "SameSite=None",
            "Sent on every cross-site request — needed for embeds/third-party "
            "use, but exposes the cookie to CSRF",
            "Use Lax/Strict unless cross-site delivery is required",
        ))

    # --- Name prefixes ---------------------------------------------------
    if name_lower.startswith("__secure-") and not cookie.secure:
        issues.append(CookieIssue(
            "high", "__Secure- prefix without Secure",
            "Browsers reject this cookie", "Add Secure",
        ))
    if name_lower.startswith("__host-"):
        problems = []
        if not cookie.secure:
            problems.append("Secure missing")
        if cookie.attributes.get("path") != "/":
            problems.append("Path is not /")
        if "domain" in cookie.attributes:
            problems.append("Domain is set")
        if problems:
            issues.append(CookieIssue(
                "high", "Invalid __Host- cookie",
                f"Browsers reject it: {', '.join(problems)}",
                "Use Secure; Path=/ and no Domain attribute",
            ))
    elif sensitive and not name_lower.startswith("__secure-"):
        issues.append(CookieIssue(
            "info",
            "No __Host- prefix",
            "The prefix makes the browser enforce Secure, Path=/ and no "
            "Domain, so subdomains cannot overwrite the cookie",
            f"Consider renaming to __Host-{cookie.name}",
        ))

    # --- Domain scope ----------------------------------------------------
    if "domain" in cookie.attributes:
        domain = cookie.attributes["domain"].lstrip(".")
        issues.append(CookieIssue(
            "low" if sensitive else "info",
            "Shared with subdomains",
            f"Domain={domain} sends it to every *.{domain} host — a "
            "compromised or taken-over subdomain can read or overwrite it",
            "Omit Domain to lock the cookie to this exact host"
            if sensitive else "",
        ))

    # --- Lifetime --------------------------------------------------------
    if lifetime is not None:
        if lifetime > MAX_COOKIE_DAYS:
            issues.append(CookieIssue(
                "info",
                f"Expires in {lifetime / 365:.0f}+ years",
                f"Browsers cap cookie lifetime at {MAX_COOKIE_DAYS} days",
            ))
        if sensitive and lifetime > 30:
            issues.append(CookieIssue(
                "low",
                "Long-lived session",
                f"Stays valid for {lifetime:.0f} days — a stolen copy keeps "
                "working that long",
                "Shorten the lifetime or rotate the token server-side",
            ))

    issues.extend(_value_issues(cookie))
    issues.sort(key = lambda i: ISSUE_ORDER[i.level])
    return CookieFinding(cookie, identity, sensitive, issues)


def build_cookie_report(response: httpx.Response) -> CookieReport:
    return CookieReport(
        findings = [evaluate_cookie(c) for c in collect_cookies(response)],
        final_url = str(response.url),
    )


# =============================================================================
# CLI rendering — keeps display logic out of the data layer
# =============================================================================


# Status → (icon, label, color). Icons make the table scannable at a glance
STATUS_STYLES: dict[Status,
                    tuple[str, str, str]] = {
                        "ok": ("✔", "PASS", "#00e676"),
                        "weak": ("▲", "WEAK", "#ffb300"),
                        "missing": ("✖", "MISSING", "#ff1744"),
                    }

SEVERITY_STYLES: dict[Severity,
                      str] = {
                          "high": "bold #ff5370",
                          "medium": "#ffcb6b",
                          "low": "#82aaff",
                      }

GRADE_COLORS: dict[str,
                   str] = {
                       "A": "#00e676",
                       "B": "#76ff03",
                       "C": "#ffea00",
                       "D": "#ff9100",
                       "F": "#ff1744",
                   }

ACCENT: str = "#7a6bff"

# Keep every report block the same width as the banner
REPORT_WIDTH: int = len(BANNER_LINES[0])


def _preview(value: str | None, limit: int = 60) -> str:
    """
    Shorten long header values (CSPs can be thousands of characters)
    so the table stays readable
    """
    if value is None:
        return "[grey35 italic]— not set —[/]"
    value = escape(value)
    return value if len(value) <= limit else value[:limit - 1] + "…"


def _score_bar(score: int, color: str, width: int = 30) -> Text:
    """
    Build a horizontal progress bar like ━━━━━━━━──────── for the score
    """
    filled = round(score / 100 * width)
    bar = Text()
    bar.append("━" * filled, style = color)
    bar.append("─" * (width - filled), style = "grey35")
    return bar


def _render_target(
    url: str,
    response: httpx.Response,
    checks: list[str],
    console: Console,
) -> None:
    """
    Print what we asked for, where we ended up, and which checks ran
    """
    final_url = str(response.url)
    status_color = "#00e676" if response.status_code < 400 else "#ff1744"
    console.print(
        f"[{ACCENT}]◆[/] [bold]Target[/]   [cyan underline]{escape(url)}[/]",
        highlight = False,
    )
    if final_url.rstrip("/") != url.rstrip("/"):
        hops = len(response.history)
        console.print(
            f"[{ACCENT}]◆[/] [bold]Final[/]    [cyan]{escape(final_url)}[/] "
            f"[grey50]({hops} redirect{'s' if hops != 1 else ''})[/]",
            highlight = False,
        )
    console.print(
        f"[{ACCENT}]◆[/] [bold]Status[/]   "
        f"[{status_color}]HTTP {response.status_code}[/]",
        highlight = False,
    )
    console.print(
        f"[{ACCENT}]◆[/] [bold]Checks[/]   [grey62]{', '.join(checks)}[/]\n",
        highlight = False,
    )


def _render_report(report: ScanReport, console: Console) -> None:
    """
    Print the header findings table, grade panel, and a list of
    recommended fixes
    """

    # The findings table — one row per rule
    table = Table(
        box = box.ROUNDED,
        border_style = "grey42",
        header_style = f"bold {ACCENT}",
        title = "[bold]Security Headers[/]",
        title_justify = "left",
        width = min(console.width, REPORT_WIDTH),
    )
    table.add_column("", no_wrap = True, justify = "center")
    table.add_column("Header", style = "bold white", no_wrap = True)
    table.add_column("Status", no_wrap = True)
    table.add_column("Severity", no_wrap = True)
    table.add_column("Value", style = "grey62", overflow = "fold", max_width = 48)

    for finding in report.findings:
        icon, label, color = STATUS_STYLES[finding.status]
        sev = finding.rule.severity
        table.add_row(
            f"[{color}]{icon}[/]",
            finding.rule.header,
            f"[bold {color}]{label}[/]",
            f"[{SEVERITY_STYLES[sev]}]{sev.upper()}[/]",
            _preview(finding.actual_value),
        )
    console.print(table)

    # Browsers IGNORE HSTS received over plain HTTP per RFC 6797 §8.1
    # — if the final response was served over http://, any HSTS grade
    # above is misleading. Warn so the user does not walk away with a
    # false sense of security
    if report.final_url.startswith("http://"):
        console.print(
            "[bold #ffb300]⚠  Plain HTTP:[/] browsers IGNORE HSTS over "
            "HTTP, so any HSTS grade above is misleading until the site "
            "enforces HTTPS"
        )

    # The grade panel — big letter, score, and a progress bar
    grade_color = GRADE_COLORS[report.grade]
    passed = sum(1 for f in report.findings if f.status == "ok")
    body = Text()
    body.append(f"  {report.grade}  ", style = f"bold black on {grade_color}")
    body.append("   ")
    body.append(f"{report.score}", style = f"bold {grade_color}")
    body.append(" / 100   ", style = "grey62")
    body.append_text(_score_bar(report.score, grade_color))
    body.append(f"   {passed}/{len(report.findings)} passed", style = "grey62")
    console.print(
        Panel(
            body,
            title = "[bold]Result[/]",
            title_align = "left",
            border_style = grade_color,
            box = box.HEAVY,
            width = min(console.width, REPORT_WIDTH),
            padding = (1, 2),
        )
    )

    # Recommendations for any non-ok findings, so the user has an
    # action list — what to add or fix, most severe first
    actionable = sorted(
        (f for f in report.findings if f.status != "ok"),
        key = lambda f: -SEVERITY_POINTS[f.rule.severity],
    )
    if actionable:
        lines = Text()
        for i, finding in enumerate(actionable):
            icon, _, color = STATUS_STYLES[finding.status]
            if i:
                lines.append("\n\n")
            lines.append(f"{icon} ", style = color)
            lines.append(finding.rule.header, style = "bold white")
            lines.append(
                f"  {finding.rule.severity.upper()}\n",
                style = SEVERITY_STYLES[finding.rule.severity],
            )
            lines.append(f"{finding.rule.description}\n", style = "grey62")
            lines.append("→ ", style = ACCENT)
            lines.append(finding.rule.recommendation, style = "#c3e88d")
        console.print(
            Panel(
                lines,
                title = "[bold]Recommendations[/]",
                title_align = "left",
                border_style = "grey42",
                box = box.ROUNDED,
                padding = (1, 2),
                width = min(console.width, REPORT_WIDTH),
            )
        )
    else:
        console.print("[bold #00e676]✔ All checks passed — nice work.[/]")


ISSUE_STYLES: dict[IssueLevel,
                   str] = {
                       "high": "bold #ff5370",
                       "medium": "#ffcb6b",
                       "low": "#82aaff",
                       "info": "grey50",
                   }

ISSUE_ICONS: dict[IssueLevel,
                  str] = {
                      "high": "✖",
                      "medium": "▲",
                      "low": "●",
                      "info": "·",
                  }


def _flag(enabled: bool) -> str:
    return "[#00e676]✔[/]" if enabled else "[#ff1744]✖[/]"


def _samesite_cell(value: str | None) -> str:
    if value is None:
        return "[grey50]unset[/]"
    color = {"Strict": "#00e676", "Lax": "#76ff03", "None": "#ffb300"}.get(
        value, "#ff1744"
    )
    return f"[{color}]{escape(value)}[/]"


def _lifetime_cell(cookie: Cookie) -> str:
    days = cookie.lifetime_days()
    if days is None:
        return "[grey62]session[/]"
    if days <= 0:
        return "[grey50]deleted[/]"
    if days < 1 / 24:
        return f"{days * 1440:.0f}m"
    if days < 1:
        return f"{days * 24:.0f}h"
    if days < 365:
        return f"{days:.0f}d"
    return f"{days / 365:.1f}y"


def _render_cookie_report(report: CookieReport, console: Console) -> None:
    """
    Print the cookie inventory table, then per-cookie findings
    """
    width = min(console.width, REPORT_WIDTH)
    console.print()

    if not report.findings:
        console.print(
            Panel(
                "[grey62]No Set-Cookie headers in the response or its "
                "redirects.\nCookies created later by JavaScript are not "
                "visible to this check.[/]",
                title = "[bold]Cookies[/]",
                title_align = "left",
                border_style = "grey42",
                box = box.ROUNDED,
                width = width,
            )
        )
        return

    table = Table(
        box = box.ROUNDED,
        border_style = "grey42",
        header_style = f"bold {ACCENT}",
        title = f"[bold]Cookies ({len(report.findings)})[/]",
        title_justify = "left",
        width = width,
    )
    table.add_column("", no_wrap = True, justify = "center")
    table.add_column("Name", style = "bold white", overflow = "fold", min_width = 14, ratio = 3)
    table.add_column("Source", overflow = "fold", min_width = 10, ratio = 2)
    table.add_column("Secure", justify = "center", no_wrap = True)
    table.add_column("HttpOnly", justify = "center", no_wrap = True)
    table.add_column("SameSite", no_wrap = True)
    table.add_column("Expires", justify = "right", no_wrap = True)

    for finding in report.findings:
        cookie = finding.cookie
        worst = finding.worst
        if finding.identity:
            ident = f"[#89ddff]{escape(finding.identity.vendor)}[/]"
        else:
            ident = "[#c792ea]Custom[/]"
        if finding.sensitive:
            ident += " [#ff5370]⚑[/]"
        table.add_row(
            f"[{ISSUE_STYLES[worst]}]{ISSUE_ICONS[worst]}[/]",
            escape(cookie.name),
            ident,
            _flag(cookie.secure),
            _flag(cookie.httponly),
            _samesite_cell(cookie.samesite),
            _lifetime_cell(cookie),
        )
    console.print(table)

    # Summary line — severity counts and the stack the cookies reveal
    summary = Text("  ")
    for level in ("high", "medium", "low"):
        summary.append(f"{ISSUE_ICONS[level]} {report.count(level)} {level}   ", style = ISSUE_STYLES[level])
    if report.vendors:
        summary.append("Detected: ", style = "grey62")
        summary.append(", ".join(report.vendors), style = "#89ddff")
    if any(f.sensitive for f in report.findings):
        summary.append("   ⚑ = likely sensitive", style = "grey50")
    console.print(summary)

    # Per-cookie detail — what each cookie is, then everything we found.
    # A two-column grid keeps wrapped text aligned under its own column
    blocks: list = []
    for finding in report.findings:
        cookie = finding.cookie
        heading = Text(cookie.name, style = "bold white")
        if finding.identity:
            heading.append(
                f"  {finding.identity.vendor} · {finding.identity.category} · "
                f"{finding.identity.purpose}",
                style = "#89ddff",
            )
        else:
            heading.append(
                "  Not in the fingerprint table — likely set by the app itself",
                style = "#c792ea",
            )
        if cookie.set_by_url != report.final_url:
            heading.append(
                f"\nset during redirect by {cookie.set_by_url}", style = "grey42"
            )
        blocks.append(heading)

        grid = Table.grid(padding = (0, 1))
        grid.add_column(no_wrap = True)
        grid.add_column()
        for issue in finding.issues:
            style = ISSUE_STYLES[issue.level]
            text = Text(issue.title, style = "bold" if issue.level != "info" else "grey62")
            text.append(f" — {issue.detail}", style = "grey62")
            if issue.fix:
                text.append("\n→ ", style = ACCENT)
                text.append(issue.fix, style = "#c3e88d")
            grid.add_row(
                Text(f"  {ISSUE_ICONS[issue.level]} {issue.level.upper():<6}", style = style),
                text,
            )
        blocks.append(grid)
        blocks.append(Text())

    console.print(
        Panel(
            Group(*blocks[:-1]),
            title = "[bold]Cookie Analysis[/]",
            title_align = "left",
            border_style = "grey42",
            box = box.ROUNDED,
            padding = (1, 2),
            width = width,
        )
    )


# =============================================================================
# argparse plumbing — broken out so tests can call it directly
# =============================================================================


def _build_argument_parser() -> argparse.ArgumentParser:
    """
    Construct the argparse parser used by main()

    Check selectors can be combined (`-header -cookie`). With none of
    them, only the header check runs — the original behaviour
    """
    parser = argparse.ArgumentParser(
        prog = "headhunter",
        description = (
            "Analyse a URL's HTTP response: grade its security headers "
            "A–F and audit its cookies."
        ),
        epilog = (
            "examples:\n"
            "  %(prog)s -A https://example.com\n"
            "  %(prog)s -header https://example.com\n"
            "  %(prog)s -cookie https://example.com"
        ),
        formatter_class = argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "url",
        help = "Full URL to scan (must include http:// or https://).",
    )

    checks = parser.add_argument_group("checks")
    checks.add_argument(
        "-A",
        "--all",
        action = "store_true",
        help = "Run every check.",
    )
    checks.add_argument(
        "-header",
        "--headers",
        dest = "headers",
        action = "store_true",
        help = "Grade the security headers (default when no check is chosen).",
    )
    checks.add_argument(
        "-cookie",
        "--cookies",
        dest = "cookies",
        action = "store_true",
        help = "Identify and audit every cookie the site sets.",
    )

    parser.add_argument(
        "--timeout",
        type = float,
        default = 10.0,
        help =
        "Seconds to wait before giving up on the request (default: 10).",
    )
    return parser


# =============================================================================
# main() — exit codes mean something
# =============================================================================
# The exit code is the WORST result across the checks that ran:
# 0 → headers A/B and no medium+ cookie issues (green light for CI)
# 1 → headers C/D or a medium cookie issue (warn)
# 2 → headers F, a high cookie issue, or a network error (fail loudly)


def main() -> int:
    """
    CLI entry point — return an exit code reflecting the scan result
    """
    parser = _build_argument_parser()
    args = parser.parse_args()

    run_headers = args.all or args.headers or not args.cookies
    run_cookies = args.all or args.cookies
    checks = [
        name for name, enabled in (
            ("security headers", run_headers),
            ("cookies", run_cookies),
        ) if enabled
    ]

    console = Console()
    _render_banner(console)

    # Catch network errors here so the user sees a clean message
    # instead of a raw traceback. We let httpx's own message bubble
    # through after our prefix — the underlying error usually has
    # useful detail (DNS failure, connection refused, etc.)
    try:
        with console.status(
            f"[{ACCENT}]Hunting headers on[/] [cyan]{escape(args.url)}[/]",
            spinner = "dots",
        ):
            response = fetch(args.url, timeout = args.timeout)
    except httpx.RequestError as exc:
        console.print(
            f"[bold #ff1744]✖ Request failed:[/] "
            f"[grey62]{escape(f'{type(exc).__name__}: {exc}')}[/]"
        )
        return 2

    _render_target(args.url, response, checks, console)
    exit_code = 0

    if run_headers:
        report = build_header_report(args.url, response)
        _render_report(report, console)
        if report.grade in ("C", "D"):
            exit_code = max(exit_code, 1)
        elif report.grade == "F":
            exit_code = 2

    if run_cookies:
        cookie_report = build_cookie_report(response)
        _render_cookie_report(cookie_report, console)
        if cookie_report.count("high"):
            exit_code = 2
        elif cookie_report.count("medium"):
            exit_code = max(exit_code, 1)

    return exit_code


# Standard "if invoked directly as a script" guard — lets the file be
# imported by tests without firing main()
if __name__ == "__main__":
    sys.exit(main())

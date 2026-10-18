"""
Deeper, non-scored header analysis.

The A–F grade in headers.py only asks "is each security header present
and, where we check, roughly valid?". This module is the second pass
that a real review needs:

  * information-disclosure headers that leak the server/stack/version
  * deprecated or dangerous headers that should be removed
  * weak VALUES in otherwise-present security headers (an
    `'unsafe-inline'` CSP, a 5-minute HSTS, ...)
  * empty header values
  * a cacheable response that also sets cookies

Everything here returns generic Issue records (see types.Issue) rather
than affecting the grade, so the grade stays stable and comparable
while the analysis gets as opinionated as it likes.
"""
from __future__ import annotations

import re

import httpx

from ..types import Issue

# -----------------------------------------------------------------------------
# Information disclosure — headers that tell an attacker what you run
# -----------------------------------------------------------------------------
# value: (level-if-bare, human description). If the value carries a
# version number we bump the level, since a version maps to known CVEs.
INFO_LEAK_HEADERS: dict[str, str] = {
    "server": "Reveals the web server software",
    "x-powered-by": "Reveals the application framework/language",
    "x-aspnet-version": "Reveals the exact ASP.NET version",
    "x-aspnetmvc-version": "Reveals the exact ASP.NET MVC version",
    "x-generator": "Reveals the CMS/site generator",
    "x-drupal-dynamic-cache": "Reveals the site runs Drupal",
    "x-drupal-cache": "Reveals the site runs Drupal",
    "x-runtime": "Reveals backend response time (Rails) — aids timing attacks",
    "x-backend-server": "Reveals an internal backend hostname",
    "x-served-by": "Reveals internal cache/server node names",
    "x-powered-by-plesk": "Reveals the Plesk control panel",
    "x-redirect-by": "Reveals the redirect was issued by a CMS plugin",
    "liferay-portal": "Reveals the Liferay portal version",
    "x-turbo-charged-by": "Reveals the LiteSpeed server",
    "x-litespeed-cache": "Reveals the site runs LiteSpeed cache",
}

VERSION_IN_VALUE: re.Pattern[str] = re.compile(r"\d+\.\d+|\/\d")

# -----------------------------------------------------------------------------
# Deprecated / dangerous headers that should be removed
# -----------------------------------------------------------------------------
# header -> (level, why, fix)
DEPRECATED_HEADERS: dict[str, tuple[str, str, str]] = {
    "public-key-pins": (
        "high",
        "HPKP is dead — a wrong or leaked pin can brick the site for months",
        "Remove the header; rely on certificate transparency instead",
    ),
    "public-key-pins-report-only": (
        "medium",
        "HPKP is deprecated and ignored by modern browsers",
        "Remove the header",
    ),
    "expect-ct": (
        "low",
        "Expect-CT is deprecated — Certificate Transparency is now enforced by default",
        "Remove the header",
    ),
    "x-webkit-csp": (
        "low",
        "Legacy CSP header — superseded by Content-Security-Policy",
        "Remove it and use Content-Security-Policy",
    ),
    "x-content-security-policy": (
        "low",
        "Legacy IE/Firefox CSP header — browsers ignore it now",
        "Remove it and use Content-Security-Policy",
    ),
    "pragma": (
        "info",
        "Pragma is an HTTP/1.0 relic kept only for ancient proxies",
        "Use Cache-Control instead",
    ),
}


def _version_level(value: str, bare: str) -> str:
    """Bump bare→medium when the leaked value contains a version number."""
    return "medium" if VERSION_IN_VALUE.search(value) else bare


def _fingerprint_issues(headers: httpx.Headers) -> list[Issue]:
    issues: list[Issue] = []
    for name, why in INFO_LEAK_HEADERS.items():
        if name not in headers:
            continue
        value = headers[name]
        level = _version_level(value, "low")
        detail = f"{why}: `{value}`"
        if level == "medium":
            detail += " — the version maps directly to known CVEs"
        issues.append(Issue(
            level,
            f"{name.title()} discloses server info",
            detail,
            "Remove or blank this header at the proxy/app layer",
        ))
    return issues


def _deprecated_issues(headers: httpx.Headers) -> list[Issue]:
    issues: list[Issue] = []
    for name, (level, why, fix) in DEPRECATED_HEADERS.items():
        if name in headers:
            issues.append(Issue(level, f"{name.title()} is deprecated", why, fix))

    # X-XSS-Protection is special: its mere presence set to 1 can create
    # a cross-site leak in old browsers, so the modern advice is to
    # disable it, not to add it
    xss = headers.get("x-xss-protection")
    if xss is not None and xss.strip().startswith("1"):
        issues.append(Issue(
            "low",
            "X-Xss-Protection is enabled",
            "The legacy XSS auditor is deprecated and its filtering has itself "
            "caused information-leak bugs",
            "Set `X-XSS-Protection: 0` and rely on Content-Security-Policy",
        ))
    return issues


def _csp_issues(headers: httpx.Headers) -> list[Issue]:
    report_only = "content-security-policy-report-only" in headers
    policy = headers.get("content-security-policy") or (
        headers.get("content-security-policy-report-only") if report_only else None
    )
    if not policy:
        return []
    issues: list[Issue] = []
    low = policy.lower()

    if report_only and "content-security-policy" not in headers:
        issues.append(Issue(
            "medium",
            "CSP is report-only",
            "Content-Security-Policy-Report-Only logs violations but blocks "
            "nothing — it provides no actual protection",
            "Move the policy to the enforcing Content-Security-Policy header",
        ))
    if "'unsafe-inline'" in low:
        issues.append(Issue(
            "high",
            "CSP allows 'unsafe-inline'",
            "Inline scripts/styles are permitted, which defeats most of CSP's "
            "XSS protection",
            "Replace with nonces or hashes and drop 'unsafe-inline'",
        ))
    if "'unsafe-eval'" in low:
        issues.append(Issue(
            "medium",
            "CSP allows 'unsafe-eval'",
            "eval() and similar string-to-code APIs are permitted",
            "Remove 'unsafe-eval' and refactor code that relies on it",
        ))
    # A wildcard on a fetch directive is nearly as weak as no CSP
    if re.search(r"(default|script|object)-src[^;]*\*", low):
        issues.append(Issue(
            "high",
            "CSP uses a wildcard source",
            "A `*` source on a script/object/default directive lets scripts "
            "load from anywhere",
            "List explicit trusted origins instead of `*`",
        ))
    if "default-src" not in low and "script-src" not in low:
        issues.append(Issue(
            "medium",
            "CSP has no default-src or script-src",
            "Without one of these, scripts are not restricted at all",
            "Add a restrictive default-src (e.g. default-src 'self')",
        ))
    if "object-src" not in low and "default-src" not in low:
        issues.append(Issue(
            "low",
            "CSP does not set object-src",
            "Legacy plugins (Flash/Java) could still be embedded",
            "Add object-src 'none'",
        ))
    if "frame-ancestors" not in low:
        issues.append(Issue(
            "low",
            "CSP has no frame-ancestors",
            "Clickjacking defence then falls back to X-Frame-Options only",
            "Add frame-ancestors 'none' (or 'self')",
        ))
    if "base-uri" not in low:
        issues.append(Issue(
            "low",
            "CSP has no base-uri",
            "An injected <base> tag could re-point every relative URL",
            "Add base-uri 'none' (or 'self')",
        ))
    return issues


def _hsts_issues(headers: httpx.Headers) -> list[Issue]:
    hsts = headers.get("strict-transport-security")
    if not hsts:
        return []
    issues: list[Issue] = []
    low = hsts.lower()
    match = re.search(r"max-age\s*=\s*(\d+)", low)
    if match:
        seconds = int(match.group(1))
        if seconds == 0:
            issues.append(Issue(
                "high",
                "HSTS max-age is 0",
                "This actively tells browsers to STOP enforcing HTTPS",
                "Set max-age to at least 15552000 (180 days)",
            ))
        elif seconds < 15552000:
            issues.append(Issue(
                "low",
                "HSTS max-age is short",
                f"max-age={seconds}s (~{seconds // 86400} days); the window of "
                "exposure after a visit is small but non-zero",
                "Raise max-age to 31536000 (1 year)",
            ))
    if "includesubdomains" not in low:
        issues.append(Issue(
            "low",
            "HSTS lacks includeSubDomains",
            "Subdomains are not covered, so a http:// subdomain can still be "
            "hit with an SSL-strip attack",
            "Add includeSubDomains once every subdomain is HTTPS-ready",
        ))
    elif "preload" not in low:
        issues.append(Issue(
            "info",
            "HSTS is not preload-eligible",
            "Add `preload` and submit to hstspreload.org to protect the very "
            "first visit",
        ))
    return issues


def _misc_issues(headers: httpx.Headers) -> list[Issue]:
    issues: list[Issue] = []

    # Empty values — usually a misconfigured proxy, and a present-but-empty
    # security header gives a false sense of coverage
    for name in headers:
        if headers[name].strip() == "":
            issues.append(Issue(
                "low",
                f"{name.title()} is empty",
                "The header is present but has no value",
                "Remove it or give it a real value",
            ))

    # A cacheable response that also sets a cookie can leak that cookie to
    # the next user of a shared cache
    cache = (headers.get("cache-control") or "").lower()
    if "set-cookie" in headers and cache and not any(
        token in cache for token in ("no-store", "private", "no-cache")
    ):
        issues.append(Issue(
            "medium",
            "Cacheable response sets a cookie",
            f"Cache-Control: {headers['cache-control']} allows shared caches to "
            "store a response that also carries Set-Cookie",
            "Add `Cache-Control: no-store` (or private) to cookie-setting responses",
        ))
    return issues


def deep_header_issues(response: httpx.Response) -> list[Issue]:
    """
    Run every deeper check against one response and return the issues,
    most severe first.
    """
    headers = response.headers
    issues: list[Issue] = []
    issues += _fingerprint_issues(headers)
    issues += _deprecated_issues(headers)
    issues += _csp_issues(headers)
    issues += _hsts_issues(headers)
    issues += _misc_issues(headers)
    from ..types import ISSUE_ORDER
    issues.sort(key = lambda i: ISSUE_ORDER[i.level])
    return issues

"""
Cookie discovery and auditing.

Every Set-Cookie (including those set on redirect hops) is parsed,
identified against a fingerprint table, and checked for attribute and
value problems. identify_cookie() consults the optional Open Cookie
Database first (see cookiedb.py) and falls back to the built-in table.
"""
import base64
import binascii
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Literal

import httpx

from .cookiedb import lookup_external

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
    builtin = max(prefixes, key = lambda k: len(k.name), default = None)
    if builtin is not None:
        return builtin

    # Fall back to the much larger Open Cookie Database, if downloaded.
    # Its categories are privacy-oriented (Analytics/Marketing/...), so
    # wrap the hit as a KnownCookie and let the attribute checks treat
    # it the same as a built-in entry
    external = lookup_external(bare)
    if external is not None:
        return KnownCookie(
            name = external.name.rstrip("*"),
            vendor = external.platform,
            category = external.category,
            purpose = external.description or "see Open Cookie Database",
            match = "prefix" if external.wildcard else "exact",
        )
    return None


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

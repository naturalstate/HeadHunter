"""
The single HTTP request every check shares.

Fetching once and handing the same response to each check keeps the
tool to one round-trip per target no matter how many checks are run.
"""
import httpx

# A polite, identifiable User-Agent. Some servers block requests with
# the default httpx UA or no UA at all
DEFAULT_USER_AGENT: str = (
    "headhunter/0.2 "
    "(+https://github.com/CarterPerez-dev/Cybersecurity-Projects)"
)

# Ready-made User-Agent strings selectable with --user-agent <name>.
# Some sites serve different headers to browsers vs. bots, so being
# able to pose as a real browser is a genuine recon need
USER_AGENTS: dict[str, str] = {
    "default": DEFAULT_USER_AGENT,
    "chrome": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
    ),
    "firefox": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:126.0) "
        "Gecko/20100101 Firefox/126.0"
    ),
    "safari": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15"
    ),
    "iphone": (
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) "
        "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 "
        "Safari/604.1"
    ),
    "googlebot": (
        "Mozilla/5.0 (compatible; Googlebot/2.1; "
        "+http://www.google.com/bot.html)"
    ),
    "curl": "curl/8.4.0",
}


def fetch(
    url: str,
    *,
    timeout: float = 10.0,
    user_agent: str = DEFAULT_USER_AGENT,
    extra_headers: dict[str, str] | None = None,
    follow_redirects: bool = True,
    method: str = "GET",
) -> httpx.Response:
    """
    Make the one request every check shares.

    follow_redirects=True means http://example.com → https://example.com
    is followed automatically. We grade the FINAL URL, not the first
    one, because that is the one users actually see. The hops along the
    way are kept in `response.history` — the cookie and redirect checks
    read those too, since redirects often set cookies.

    `extra_headers` lets the caller inject custom request headers (for
    Host-header or forwarded-IP testing); they override the defaults.
    """
    headers = {"User-Agent": user_agent}
    if extra_headers:
        headers.update(extra_headers)
    return httpx.request(
        method,
        url,
        timeout = timeout,
        follow_redirects = follow_redirects,
        headers = headers,
    )

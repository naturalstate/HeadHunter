"""
Argument parsing and the main() entry point.

Check selectors (-A / -header / -cookie) combine; with none chosen,
only the header check runs — the tool's original behaviour.
"""
import argparse
import sys

import httpx
from rich.console import Console

from . import __version__
from .checks.cookies import build_cookie_report
from .checks.cors import analyse_cors
from .checks.redirects import analyse_redirects
from .decode import decode_response
from .checks.headers import build_header_report
from .checks.headers_deep import deep_header_issues
from .http import USER_AGENTS, fetch
from .render import (
    render_banner_wrap, render_cookie_report, render_issues, render_redirects,
    render_decodings, render_report, render_target,
)
from .theme import ACCENT


def _build_argument_parser() -> argparse.ArgumentParser:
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
            "  %(prog)s -cookie https://example.com\n"
            "  %(prog)s update-db"
        ),
        formatter_class = argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "url",
        help = "Full URL to scan, or 'update-db' to fetch the cookie database.",
    )

    checks = parser.add_argument_group("checks")
    checks.add_argument("-A", "--all", action = "store_true", help = "Run every check.")
    checks.add_argument(
        "-header", "--headers", dest = "headers", action = "store_true",
        help = "Grade the security headers (default when no check is chosen).",
    )
    checks.add_argument(
        "-cookie", "--cookies", dest = "cookies", action = "store_true",
        help = "Identify and audit every cookie the site sets.",
    )
    checks.add_argument(
        "-cors", "--cors", dest = "cors", action = "store_true",
        help = "Probe the CORS policy with crafted Origin headers (extra requests).",
    )
    checks.add_argument(
        "-redirect", "--redirects", dest = "redirects", action = "store_true",
        help = "Analyse the redirect chain (downgrades, cookies on HTTP hops).",
    )
    checks.add_argument(
        "-decode", "--decode", dest = "decode", action = "store_true",
        help = "Auto-decode base64/JWT/hex/url-encoded header and cookie values.",
    )

    request = parser.add_argument_group("request")
    request.add_argument(
        "--timeout", type = float, default = 10.0,
        help = "Seconds to wait before giving up (default: 10).",
    )
    request.add_argument(
        "--user-agent", default = "default", metavar = "NAME_OR_STRING",
        help = f"UA preset ({', '.join(USER_AGENTS)}) or a literal string.",
    )
    request.add_argument(
        "-H", "--header-option", dest = "request_headers", action = "append",
        default = [], metavar = "'Name: value'",
        help = "Add a custom request header (repeatable).",
    )
    return parser


def _resolve_user_agent(value: str) -> str:
    return USER_AGENTS.get(value, value)


def _parse_request_headers(raw: list[str]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for item in raw:
        name, sep, val = item.partition(":")
        if sep:
            headers[name.strip()] = val.strip()
    return headers


def main() -> int:
    parser = _build_argument_parser()
    args = parser.parse_args()

    console = Console()
    render_banner_wrap(console, __version__)

    # Sub-command: update the Open Cookie Database, then exit
    if args.url == "update-db":
        from .checks import cookiedb
        try:
            rows, size = cookiedb.download()
        except httpx.HTTPError as exc:
            console.print(f"[bold #ff1744]✖ Download failed:[/] [grey62]{exc}[/]")
            return 2
        console.print(
            f"[#00e676]✔ Cookie database updated[/] [grey62]— {rows} entries, "
            f"{size // 1024} KiB[/]\n[grey50]{cookiedb.DB_PATH}[/]"
        )
        return 0

    run_headers = args.all or args.headers or not (args.cookies or args.cors or args.redirects)
    run_cookies = args.all or args.cookies
    run_cors = args.all or args.cors
    run_redirects = args.all or args.redirects
    run_decode = args.all or args.decode
    checks = [
        name for name, on in (
            ("security headers", run_headers),
            ("cookies", run_cookies),
            ("CORS", run_cors),
            ("redirects", run_redirects),
            ("decode", run_decode),
        ) if on
    ]

    try:
        with console.status(
            f"[{ACCENT}]Hunting headers on[/] [cyan]{args.url}[/]", spinner = "dots",
        ):
            response = fetch(
                args.url,
                timeout = args.timeout,
                user_agent = _resolve_user_agent(args.user_agent),
                extra_headers = _parse_request_headers(args.request_headers),
            )
    except httpx.RequestError as exc:
        console.print(
            f"[bold #ff1744]✖ Request failed:[/] "
            f"[grey62]{type(exc).__name__}: {exc}[/]"
        )
        return 2

    render_target(args.url, response, checks, console)
    exit_code = 0

    if run_headers:
        report = build_header_report(args.url, response)
        render_report(report, console)
        if report.grade in ("C", "D"):
            exit_code = max(exit_code, 1)
        elif report.grade == "F":
            exit_code = 2

        deep = deep_header_issues(response)
        render_issues(
            "Header Analysis", deep, console,
            empty_note = "No information leaks, deprecated headers, or weak values.",
        )
        if any(i.level == "high" for i in deep):
            exit_code = max(exit_code, 1)

    if run_cookies:
        cookie_report = build_cookie_report(response)
        render_cookie_report(cookie_report, console)
        if cookie_report.count("high"):
            exit_code = 2
        elif cookie_report.count("medium"):
            exit_code = max(exit_code, 1)

    if run_cors:
        with console.status(f"[{ACCENT}]Probing CORS policy[/]", spinner = "dots"):
            cors_report = analyse_cors(
                str(response.url),
                timeout = args.timeout,
                user_agent = _resolve_user_agent(args.user_agent),
            )
        note = (
            "No CORS headers returned — cross-origin reads are denied by default."
            if cors_report.no_cors
            else "CORS policy looks safe for the origins tested."
        )
        render_issues("CORS", cors_report.issues, console, empty_note = note)
        if any(i.level == "high" for i in cors_report.issues):
            exit_code = 2
        elif any(i.level == "medium" for i in cors_report.issues):
            exit_code = max(exit_code, 1)

    if run_redirects:
        redirect_report = analyse_redirects(response)
        render_redirects(redirect_report, console)
        if any(i.level == "high" for i in redirect_report.issues):
            exit_code = 2
        elif any(i.level == "medium" for i in redirect_report.issues):
            exit_code = max(exit_code, 1)

    if run_decode:
        render_decodings(decode_response(response), console)

    return exit_code

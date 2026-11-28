"""
Argument parsing and the main() entry point.

Check selectors (-A / -header / -cookie) combine; with none chosen,
only the header check runs — the tool's original behaviour.
"""
import argparse
import sys
from pathlib import Path

import httpx
from rich.console import Console

from . import __version__, export
from .policy import check_policy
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
    checks.add_argument(
        "--wayback", dest = "wayback", action = "store_true",
        help = "Query the Wayback Machine for historical snapshots and archived endpoints.",
    )

    mass = parser.add_argument_group("mass scanning")
    mass.add_argument(
        "-mass", "--mass", dest = "mass", action = "store_true",
        help = (
            "Treat the target as a batch: a file of hosts (one per line), a "
            "CIDR range, or a comma/space list of host[:port]. Scans "
            "concurrently and prints one summary row per host. AUTHORISED "
            "HOSTS ONLY."
        ),
    )
    mass.add_argument(
        "--concurrency", type = int, default = 10, metavar = "N",
        help = "Max hosts scanned at once in mass mode (default: 10).",
    )
    mass.add_argument(
        "--rate", type = float, default = 0.0, metavar = "RPS",
        help = "Cap request starts to RPS requests/second (0 = unlimited).",
    )
    mass.add_argument(
        "--port", type = int, default = 443, metavar = "PORT",
        help = "Default port for bare hosts/CIDR in mass mode (default: 443).",
    )
    mass.add_argument(
        "--scheme", choices = ("https", "http"), default = "https",
        help = "Default scheme when the port doesn't imply one (default: https).",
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

    output = parser.add_argument_group("output")
    output.add_argument(
        "-o", "--output", metavar = "PATH",
        help = "Write the report to a file (.json/.html/.md; format inferred).",
    )
    output.add_argument(
        "--format", choices = ("json", "html", "md"),
        help = "Force the export format regardless of the output extension.",
    )
    output.add_argument(
        "--summary", action = "store_true",
        help = "Print the JSON report to stdout and skip the pretty output (for CI).",
    )
    output.add_argument(
        "--policy", metavar = "FILE",
        help = "Check the result against a policy file and fail if it is violated.",
    )
    return parser


def _resolve_user_agent(value: str) -> str:
    return USER_AGENTS.get(value, value)


def _format_from_path(path: str) -> str:
    ext = Path(path).suffix.lower().lstrip(".")
    return {"json": "json", "html": "html", "htm": "html", "md": "md",
            "markdown": "md"}.get(ext, "json")


def _parse_request_headers(raw: list[str]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for item in raw:
        name, sep, val = item.partition(":")
        if sep:
            headers[name.strip()] = val.strip()
    return headers


def _run_mass(args, console: Console) -> int:
    """Resolve the target spec, scan every host, and report the batch."""
    from . import mass
    from .render import render_mass

    try:
        urls = mass.parse_targets(
            args.url, default_port = args.port, default_scheme = args.scheme,
        )
    except (ValueError, OSError) as exc:
        console.print(f"[bold #ff1744]✖ Bad target spec:[/] [grey62]{exc}[/]")
        return 2
    if not urls:
        console.print("[bold #ff1744]✖ No targets found in the spec.[/]")
        return 2

    quiet = args.summary or (args.output is not None)
    user_agent = _resolve_user_agent(args.user_agent)

    if quiet:
        report = mass.scan_many(
            urls, concurrency = args.concurrency, per_host_timeout = args.timeout,
            rate = args.rate, user_agent = user_agent,
        )
    else:
        # Live progress bar that ticks as each host lands
        from rich.progress import (
            BarColumn, MofNCompleteColumn, Progress, SpinnerColumn, TextColumn,
        )
        with Progress(
            SpinnerColumn(style = ACCENT),
            TextColumn("[grey62]Scanning[/]"),
            BarColumn(complete_style = ACCENT, finished_style = "#00e676"),
            MofNCompleteColumn(),
            console = console, transient = True,
        ) as progress:
            task = progress.add_task("scan", total = len(urls))
            report = mass.scan_many(
                urls, concurrency = args.concurrency, per_host_timeout = args.timeout,
                rate = args.rate, user_agent = user_agent,
                on_result = lambda _r: progress.advance(task),
            )
        render_mass(report, console)

    # Machine-readable batch output
    need_doc = args.summary or args.output is not None
    if need_doc:
        document = export.build_batch_document(report)
        msg_console = Console(stderr = True) if args.summary else console
        if args.summary:
            print(export.to_json(document))
        if args.output is not None:
            fmt = args.format or _format_from_path(args.output)
            try:
                Path(args.output).write_text(
                    export.render_batch_document(document, fmt), encoding = "utf-8"
                )
            except (OSError, ValueError) as exc:
                msg_console.print(f"[bold #ff1744]✖ Export failed:[/] [grey62]{exc}[/]")
                return 2
            msg_console.print(
                f"[#00e676]✔ Wrote {fmt.upper()} batch report[/] "
                f"[grey50]{args.output}[/]"
            )

    return report.exit_code()


def main() -> int:
    parser = _build_argument_parser()
    args = parser.parse_args()

    console = Console()
    # Keep stdout clean (valid JSON) when the user asked for a machine
    # artifact; the banner would otherwise pollute --summary output
    banner_quiet = args.summary or (args.output is not None)
    if not banner_quiet:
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

    # Mass mode: fan out across many hosts and print a summary table
    if args.mass:
        return _run_mass(args, console)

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

    # Quiet when the user only wants a machine-readable artifact
    quiet = args.summary or (args.output is not None)
    show = not quiet
    exit_code = 0

    if show:
        render_target(args.url, response, checks, console)

    header_report = deep = cookie_report = cors_report = redirect_report = None
    decodings = None

    if run_headers:
        header_report = build_header_report(args.url, response)
        deep = deep_header_issues(response)
        if show:
            render_report(header_report, console)
            render_issues(
                "Header Analysis", deep, console,
                empty_note = "No information leaks, deprecated headers, or weak values.",
            )
        if header_report.grade in ("C", "D"):
            exit_code = max(exit_code, 1)
        elif header_report.grade == "F":
            exit_code = 2
        if any(i.level == "high" for i in deep):
            exit_code = max(exit_code, 1)

    if run_cookies:
        cookie_report = build_cookie_report(response)
        if show:
            render_cookie_report(cookie_report, console)
        if cookie_report.count("high"):
            exit_code = 2
        elif cookie_report.count("medium"):
            exit_code = max(exit_code, 1)

    if run_cors:
        if show:
            console.print(f"[{ACCENT}]Probing CORS policy…[/]")
        cors_report = analyse_cors(
            str(response.url),
            timeout = args.timeout,
            user_agent = _resolve_user_agent(args.user_agent),
        )
        if show:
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
        if show:
            render_redirects(redirect_report, console)
        if any(i.level == "high" for i in redirect_report.issues):
            exit_code = 2
        elif any(i.level == "medium" for i in redirect_report.issues):
            exit_code = max(exit_code, 1)

    if run_decode:
        decodings = decode_response(response)
        if show:
            render_decodings(decodings, console)

    # Wayback is opt-in only (not swept into -A): it queries a third-party
    # service, archive.org, rather than the target itself
    wayback_report = None
    if args.wayback:
        from urllib.parse import urlparse
        from .checks.wayback import analyse_wayback
        from .render import render_wayback
        host = urlparse(str(response.url)).hostname or args.url
        if show:
            console.print(f"[{ACCENT}]Querying the Wayback Machine for[/] [cyan]{host}[/]…")
        wayback_report = analyse_wayback(host, timeout = max(args.timeout, 15.0))
        if show:
            render_wayback(wayback_report, console)

    # Build the canonical document once; exports and policy derive from it
    need_doc = args.output is not None or args.summary or args.policy is not None
    document = None
    if need_doc:
        document = export.build_document(
            args.url, response,
            header_report = header_report, header_analysis = deep,
            cookie_report = cookie_report, cors_report = cors_report,
            redirect_report = redirect_report, decodings = decodings,
            wayback_report = wayback_report,
        )

    # In --summary mode stdout must stay valid JSON, so every human
    # message (export confirmations, the policy panel) goes to stderr
    msg_console = Console(stderr = True) if args.summary else console

    if args.summary:
        print(export.to_json(document))

    if args.output is not None:
        fmt = args.format or _format_from_path(args.output)
        try:
            Path(args.output).write_text(
                export.render_document(document, fmt), encoding = "utf-8"
            )
        except (OSError, ValueError) as exc:
            msg_console.print(f"[bold #ff1744]✖ Export failed:[/] [grey62]{exc}[/]")
            return 2
        msg_console.print(
            f"[#00e676]✔ Wrote {fmt.upper()} report[/] [grey50]{args.output}[/]"
        )

    # A policy result is the whole point of the run, so it drives the
    # exit code outright: 0 pass / 2 fail, regardless of advisory findings
    if args.policy is not None:
        return 0 if check_policy(args.policy, document, msg_console) else 2

    return exit_code

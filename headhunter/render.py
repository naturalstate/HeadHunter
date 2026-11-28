"""
Terminal rendering for every report, built on rich.

The data layer (checks/) knows nothing about colour or layout; all of
that lives here, keyed off the palette in theme.py.
"""
from rich.box import HEAVY, ROUNDED
from rich.console import Console, Group
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import box_compat as box
from .checks.cookies import Cookie, CookieReport
from .checks.headers import SEVERITY_POINTS, ScanReport
from .theme import (
    ACCENT,
    GRADE_COLORS,
    ISSUE_ICONS,
    ISSUE_STYLES,
    REPORT_WIDTH,
    SEVERITY_STYLES,
    STATUS_STYLES,
)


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



# ---- public names used by the CLI -------------------------------------------

def render_banner_wrap(console: Console, version: str) -> None:
    from .theme import render_banner
    render_banner(console, version)


render_target = _render_target
render_report = _render_report
render_cookie_report = _render_cookie_report


def render_issues(
    title: str,
    issues: "list",
    console: Console,
    *,
    empty_note: str = "Nothing flagged.",
) -> None:
    """
    Render a list of generic types.Issue records in a titled panel —
    shared by the deep header analysis, CORS, and redirect checks.
    """
    width = min(console.width, REPORT_WIDTH)
    if not issues:
        console.print(Panel(
            f"[#00e676]✔ {escape(empty_note)}[/]",
            title = f"[bold]{title}[/]", title_align = "left",
            border_style = "grey42", box = box.ROUNDED, width = width,
        ))
        return

    grid = Table.grid(padding = (0, 1))
    grid.add_column(no_wrap = True, vertical = "top")
    grid.add_column()
    for issue in issues:
        style = ISSUE_STYLES[issue.level]
        text = Text(issue.title, style = "bold" if issue.level != "info" else "grey62")
        text.append(f" — {issue.detail}", style = "grey62")
        if issue.fix:
            text.append("\n→ ", style = ACCENT)
            text.append(issue.fix, style = "#c3e88d")
        grid.add_row(
            Text(f"{ISSUE_ICONS[issue.level]} {issue.level.upper():<6}", style = style),
            text,
        )
    console.print(Panel(
        grid, title = f"[bold]{title}[/]", title_align = "left",
        border_style = "grey42", box = box.ROUNDED, padding = (1, 2), width = width,
    ))


def render_redirects(report, console: Console) -> None:
    """Show the redirect chain as a step list, then any issues."""
    from urllib.parse import urlparse
    width = min(console.width, REPORT_WIDTH)
    if not report.hops:
        console.print(Panel(
            "[grey62]No redirects — the first response was final.[/]",
            title = "[bold]Redirects[/]", title_align = "left",
            border_style = "grey42", box = box.ROUNDED, width = width,
        ))
        return
    chain = Text()
    for i, hop in enumerate(report.hops):
        if i:
            chain.append("\n")
        scheme = urlparse(hop.to_url).scheme
        arrow_color = "#ff1744" if scheme == "http" else "grey62"
        chain.append(f"{hop.status} ", style = "bold #ffcb6b")
        chain.append(escape(hop.from_url), style = "grey62")
        chain.append("  →  ", style = arrow_color)
        chain.append(escape(hop.to_url), style = "white")
        if hop.set_cookie:
            chain.append("  🍪 set-cookie", style = "#c792ea")
    console.print(Panel(
        chain, title = f"[bold]Redirects ({report.count})[/]", title_align = "left",
        border_style = "grey42", box = box.ROUNDED, padding = (1, 2), width = width,
    ))
    if report.issues:
        render_issues("Redirect Issues", report.issues, console)


def render_wayback(report, console: Console) -> None:
    """Show the historical grade timeline, header diffs, and recon leads."""
    width = min(console.width, REPORT_WIDTH)
    console.print()
    if report.error:
        console.print(Panel(
            f"[grey62]{escape(report.error)}[/]",
            title = "[bold]Wayback Machine[/]", title_align = "left",
            border_style = "grey42", box = box.ROUNDED, width = width,
        ))
        return

    # Timeline table — one row per graded snapshot
    table = Table(
        box = box.ROUNDED, border_style = "grey42",
        header_style = f"bold {ACCENT}",
        title = f"[bold]Wayback Timeline — {escape(report.host)} "
                f"({len(report.snapshots)} snapshots)[/]",
        title_justify = "left", width = width,
    )
    table.add_column("Date", no_wrap = True)
    table.add_column("HTTP", justify = "center", no_wrap = True)
    table.add_column("Grade", justify = "center", no_wrap = True)
    table.add_column("Score", justify = "right", no_wrap = True)
    table.add_column("Security headers present", overflow = "fold")
    for s in report.snapshots:
        if s.error:
            table.add_row(s.when, "[grey42]—[/]", "[grey42]—[/]", "",
                          f"[grey50]replay failed ({escape(s.error)})[/]")
            continue
        grade_color = GRADE_COLORS.get(s.grade, "grey62")
        present = ", ".join(s.present) if s.present else "[grey42]none[/]"
        table.add_row(
            s.when, f"[grey62]{escape(str(s.status))}[/]",
            f"[bold {grade_color}]{s.grade}[/]", f"[{grade_color}]{s.score}[/]",
            escape(present) if s.present else present,
        )
    console.print(table)

    if report.issues:
        render_issues("Posture Over Time", report.issues, console)

    # Archived endpoints worth a live re-scan
    if report.endpoints:
        body = Text()
        for i, ep in enumerate(report.endpoints):
            if i:
                body.append("\n")
            body.append(f"{ep.status:>3} ", style = "#ffcb6b")
            body.append(f"{ep.first_seen}  ", style = "grey50")
            body.append(escape(ep.url), style = "#89ddff")
        console.print(Panel(
            body,
            title = f"[bold]Archived Endpoints ({len(report.endpoints)}) — "
                    "re-scan live[/]",
            title_align = "left", border_style = "grey42", box = box.ROUNDED,
            padding = (1, 2), width = width,
        ))


def render_mass(report, console: Console) -> None:
    """One compact row per host: grade, score, and issue tallies."""
    width = min(console.width, REPORT_WIDTH)
    table = Table(
        box = box.ROUNDED,
        border_style = "grey42",
        header_style = f"bold {ACCENT}",
        title = f"[bold]Mass Scan — {report.reachable}/{report.scanned} reachable[/]",
        title_justify = "left",
        width = width,
    )
    table.add_column("Target", style = "cyan", overflow = "fold", ratio = 3)
    table.add_column("HTTP", justify = "center", no_wrap = True)
    table.add_column("Grade", justify = "center", no_wrap = True)
    table.add_column("Score", justify = "right", no_wrap = True)
    table.add_column("High", justify = "right", no_wrap = True)
    table.add_column("Med", justify = "right", no_wrap = True)
    table.add_column("Low", justify = "right", no_wrap = True)

    for r in report.results:
        host = r.url.split("://", 1)[-1]
        if not r.ok:
            table.add_row(
                host, "[#ff1744]✖[/]", "[grey42]—[/]", "[grey42]—[/]",
                "", "", f"[grey50]{escape(r.error)}[/]",
            )
            continue
        sc = "#00e676" if (r.status_code or 0) < 400 else "#ff1744"
        grade_color = GRADE_COLORS.get(r.grade, "grey62")
        table.add_row(
            host,
            f"[{sc}]{r.status_code}[/]",
            f"[bold {grade_color}]{r.grade}[/]",
            f"[{grade_color}]{r.score}[/]",
            f"[#ff5370]{r.high}[/]" if r.high else "[grey42]0[/]",
            f"[#ffcb6b]{r.medium}[/]" if r.medium else "[grey42]0[/]",
            f"[#82aaff]{r.low}[/]" if r.low else "[grey42]0[/]",
        )
    console.print(table)


def render_decodings(decodings: "list", console: Console) -> None:
    """Show auto-decoded header/cookie values in a panel."""
    width = min(console.width, REPORT_WIDTH)
    if not decodings:
        console.print(Panel(
            "[grey62]Nothing in the headers or cookies decoded to readable "
            "text.[/]",
            title = "[bold]Decoded Values[/]", title_align = "left",
            border_style = "grey42", box = box.ROUNDED, width = width,
        ))
        return
    body = Text()
    for i, d in enumerate(decodings):
        if i:
            body.append("\n\n")
        body.append(d.source, style = "bold white")
        body.append(f"  [{d.kind}]\n", style = "#89ddff")
        body.append("  ")
        body.append(escape(d.original if len(d.original) <= 70 else d.original[:69] + "…"), style = "grey50")
        for line in d.decoded.splitlines():
            body.append("\n  → ", style = ACCENT)
            body.append(escape(line), style = "#c3e88d")
    console.print(Panel(
        body, title = "[bold]Decoded Values[/]", title_align = "left",
        border_style = "grey42", box = box.ROUNDED, padding = (1, 2), width = width,
    ))

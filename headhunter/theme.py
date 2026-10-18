"""
Branding, colour palette, and shared layout constants.

Every colour the tool prints is named here so the whole look can be
retuned in one place.
"""
from rich.console import Console

from .types import IssueLevel, Severity, Status

TOOL_NAME: str = "HEADHUNTER"
TOOL_TAGLINE: str = "HTTP header & cookie recon toolkit"

BANNER_LINES: list[str] = [
    "██╗  ██╗███████╗ █████╗ ██████╗ ██╗  ██╗██╗   ██╗███╗   ██╗████████╗███████╗██████╗",
    "██║  ██║██╔════╝██╔══██╗██╔══██╗██║  ██║██║   ██║████╗  ██║╚══██╔══╝██╔════╝██╔══██╗",
    "███████║█████╗  ███████║██║  ██║███████║██║   ██║██╔██╗ ██║   ██║   █████╗  ██████╔╝",
    "██╔══██║██╔══╝  ██╔══██║██║  ██║██╔══██║██║   ██║██║╚██╗██║   ██║   ██╔══╝  ██╔══██╗",
    "██║  ██║███████╗██║  ██║██████╔╝██║  ██║╚██████╔╝██║ ╚████║   ██║   ███████╗██║  ██║",
    "╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚═╝  ╚═╝",
]

# One colour per banner row — a top-to-bottom cyan → magenta gradient
BANNER_GRADIENT: list[str] = [
    "#00f5ff", "#00c8ff", "#3d9bff", "#7a6bff", "#b44dff", "#ff3df2",
]

ACCENT: str = "#7a6bff"

# Keep every report block the same width as the banner
REPORT_WIDTH: int = len(BANNER_LINES[0])

# Header pass/weak/missing → (icon, label, colour)
STATUS_STYLES: dict[Status, tuple[str, str, str]] = {
    "ok": ("✔", "PASS", "#00e676"),
    "weak": ("▲", "WEAK", "#ffb300"),
    "missing": ("✖", "MISSING", "#ff1744"),
}

SEVERITY_STYLES: dict[Severity, str] = {
    "high": "bold #ff5370",
    "medium": "#ffcb6b",
    "low": "#82aaff",
}

GRADE_COLORS: dict[str, str] = {
    "A": "#00e676",
    "B": "#76ff03",
    "C": "#ffea00",
    "D": "#ff9100",
    "F": "#ff1744",
}

# Generic issue levels (cookies, cors, redirects, deep headers)
ISSUE_STYLES: dict[IssueLevel, str] = {
    "high": "bold #ff5370",
    "medium": "#ffcb6b",
    "low": "#82aaff",
    "info": "grey50",
}

ISSUE_ICONS: dict[IssueLevel, str] = {
    "high": "✖",
    "medium": "▲",
    "low": "●",
    "info": "·",
}


def render_banner(console: Console, version: str) -> None:
    """
    Print the gradient ASCII banner, or a one-line fallback when the
    terminal is too narrow to fit it without wrapping.
    """
    if console.width < len(BANNER_LINES[0]) + 2:
        console.print(
            f"[bold #00f5ff]{TOOL_NAME}[/] [dim]v{version}[/] "
            f"[#b44dff]· {TOOL_TAGLINE}[/]\n"
        )
        return

    console.print()
    for line, color in zip(BANNER_LINES, BANNER_GRADIENT):
        console.print(f"[bold {color}]{line}[/]", highlight = False)
    console.print(
        f"[dim]{'─' * 19}[/] [#b44dff]{TOOL_TAGLINE}[/] "
        f"[dim]· v{version} {'─' * 19}[/]\n",
        highlight = False,
    )

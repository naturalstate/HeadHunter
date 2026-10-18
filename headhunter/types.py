"""
Shared type aliases used across HEADHUNTER's check and render modules.

Keeping them here lets theme.py, the checks, and the renderers all
annotate against the same vocabulary without importing one another.
"""
from typing import Literal

# Header-check severities and the per-header pass/weak/missing status
Severity = Literal["high", "medium", "low"]
Status = Literal["ok", "weak", "missing"]

# Generic finding levels used by cookies, CORS, redirects, and headers'
# deeper analysis. "info" is neutral context, not a problem
IssueLevel = Literal["high", "medium", "low", "info"]

# Sort key — lower number sorts first (most severe at the top)
ISSUE_ORDER: dict[IssueLevel, int] = {
    "high": 0,
    "medium": 1,
    "low": 2,
    "info": 3,
}


from dataclasses import dataclass, field


@dataclass(frozen = True, slots = True)
class Issue:
    """
    A generic finding used by the newer checks (headers deep-dive,
    CORS, redirects). `level` drives colour and sort order; `fix` is an
    optional remediation line.
    """
    level: IssueLevel
    title: str
    detail: str
    fix: str = ""


def worst_level(issues: "list[Issue]") -> IssueLevel:
    """
    Return the most severe level in a list of issues, or "info" when
    the list is empty.
    """
    if not issues:
        return "info"
    return min((i.level for i in issues), key = lambda lvl: ISSUE_ORDER[lvl])

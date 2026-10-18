"""
Policy-file testing for CI.

Point ``--policy policy.json`` at a scan and the exit code reflects
whether the site meets your team's baseline. This is the "write tests
for your API's response headers" idea: commit a policy file, run
headhunter in CI, and fail the build when a required header disappears
or a cookie regresses.

Policy file (JSON) — every key is optional:

    {
      "min_grade": "B",
      "require_headers": ["Strict-Transport-Security",
                          "Content-Security-Policy"],
      "max_header_issue": "medium",
      "max_cookie_issue": "medium",
      "max_cors_issue": "high",
      "max_redirect_issue": "high"
    }

"max_*_issue" means "no issue at or above this level is allowed". A
level of "none" forbids nothing; "high" forbids only high; "low"
forbids low/medium/high; and so on.
"""
from __future__ import annotations

import json
from typing import Any

from rich.box import ROUNDED
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

_GRADE_RANK = {"A": 5, "B": 4, "C": 3, "D": 2, "F": 1}
_LEVEL_RANK = {"none": 0, "info": 1, "low": 2, "medium": 3, "high": 4}


def _issues_at_or_above(issues: list[dict], threshold: str) -> list[dict]:
    floor = _LEVEL_RANK.get(threshold, 99)
    return [i for i in issues if _LEVEL_RANK.get(i.get("level", "info"), 0) >= floor]


def _collect_cookie_issues(doc: dict) -> list[dict]:
    out: list[dict] = []
    for finding in doc.get("cookies", {}).get("findings", []):
        out.extend(finding.get("issues", []))
    return out


def evaluate_policy(policy: dict[str, Any], doc: dict[str, Any]) -> list[str]:
    """
    Return a list of human-readable violation strings. Empty = pass.
    """
    violations: list[str] = []

    want_grade = policy.get("min_grade")
    if want_grade:
        have = doc.get("headers", {}).get("grade")
        if have is None:
            violations.append(f"min_grade {want_grade}: no header grade in report")
        elif _GRADE_RANK.get(have, 0) < _GRADE_RANK.get(want_grade, 0):
            violations.append(f"grade {have} is below the required {want_grade}")

    for name in policy.get("require_headers", []):
        findings = doc.get("headers", {}).get("findings", [])
        match = next((f for f in findings if f["header"].lower() == name.lower()), None)
        if match is None:
            violations.append(f"required header not checked: {name}")
        elif match["status"] == "missing":
            violations.append(f"required header missing: {name}")
        elif match["status"] == "weak":
            violations.append(f"required header present but weak: {name}")

    thresholds = {
        "max_header_issue": ("header analysis", doc.get("header_analysis", [])),
        "max_cookie_issue": ("cookie", _collect_cookie_issues(doc)),
        "max_cors_issue": ("CORS", doc.get("cors", {}).get("issues", [])),
        "max_redirect_issue": ("redirect", doc.get("redirects", {}).get("issues", [])),
    }
    for key, (label, issues) in thresholds.items():
        threshold = policy.get(key)
        if not threshold or threshold == "none":
            continue
        hits = _issues_at_or_above(issues, threshold)
        for hit in hits:
            violations.append(
                f"{label} issue at/above {threshold}: [{hit['level']}] {hit['title']}"
            )

    return violations


def check_policy(path: str, doc: dict[str, Any], console: Console) -> bool:
    """
    Load a policy file, evaluate it, print a pass/fail panel, and return
    True on pass.
    """
    try:
        policy = json.loads(open(path, encoding = "utf-8").read())
    except (OSError, json.JSONDecodeError) as exc:
        console.print(f"[bold #ff1744]✖ Policy error:[/] [grey62]{exc}[/]")
        return False

    violations = evaluate_policy(policy, doc)
    if not violations:
        console.print(Panel(
            "[#00e676]✔ Policy satisfied[/]",
            title = "[bold]Policy[/]", title_align = "left",
            border_style = "#00e676", box = ROUNDED,
        ))
        return True

    body = Text()
    for i, v in enumerate(violations):
        if i:
            body.append("\n")
        body.append("✖ ", style = "bold #ff1744")
        body.append(v, style = "grey70")
    console.print(Panel(
        body, title = f"[bold]Policy — {len(violations)} violation(s)[/]",
        title_align = "left", border_style = "#ff1744", box = ROUNDED, padding = (1, 2),
    ))
    return False

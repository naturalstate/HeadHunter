"""
Export a scan to JSON, Markdown, or HTML.

The CLI assembles whichever reports ran into one plain dict via
build_document(); the writers below turn that dict into a file. JSON is
the canonical form (everything else is derived from it), which is also
what the --summary CI mode and the policy checker consume.
"""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from typing import Any

import httpx

from . import __version__


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec = "seconds")


def build_document(
    url: str,
    response: httpx.Response,
    *,
    header_report: Any = None,
    header_analysis: list | None = None,
    cookie_report: Any = None,
    cors_report: Any = None,
    redirect_report: Any = None,
    decodings: list | None = None,
    wayback_report: Any = None,
) -> dict[str, Any]:
    """Collect the reports that ran into one JSON-serialisable dict."""
    doc: dict[str, Any] = {
        "tool": "headhunter",
        "version": __version__,
        "generated": _iso_now(),
        "target": {
            "url": url,
            "final_url": str(response.url),
            "status_code": response.status_code,
            "redirects": len(response.history),
        },
    }

    if header_report is not None:
        doc["headers"] = {
            "grade": header_report.grade,
            "score": header_report.score,
            "findings": [
                {
                    "header": f.rule.header,
                    "status": f.status,
                    "severity": f.rule.severity,
                    "value": f.actual_value,
                    "note": f.note,
                    "recommendation": f.rule.recommendation,
                }
                for f in header_report.findings
            ],
        }

    if header_analysis is not None:
        doc["header_analysis"] = [
            {"level": i.level, "title": i.title, "detail": i.detail, "fix": i.fix}
            for i in header_analysis
        ]

    if cookie_report is not None:
        doc["cookies"] = {
            "count": len(cookie_report.findings),
            "vendors": cookie_report.vendors,
            "findings": [
                {
                    "name": f.cookie.name,
                    "vendor": f.identity.vendor if f.identity else None,
                    "category": f.identity.category if f.identity else None,
                    "sensitive": f.sensitive,
                    "secure": f.cookie.secure,
                    "httponly": f.cookie.httponly,
                    "samesite": f.cookie.samesite,
                    "lifetime_days": f.cookie.lifetime_days(),
                    "issues": [
                        {"level": i.level, "title": i.title, "detail": i.detail, "fix": i.fix}
                        for i in f.issues
                    ],
                }
                for f in cookie_report.findings
            ],
        }

    if cors_report is not None:
        doc["cors"] = {
            "no_cors": cors_report.no_cors,
            "issues": [
                {"level": i.level, "title": i.title, "detail": i.detail, "fix": i.fix}
                for i in cors_report.issues
            ],
        }

    if redirect_report is not None:
        doc["redirects"] = {
            "count": redirect_report.count,
            "hops": [
                {"status": h.status, "from": h.from_url, "to": h.to_url,
                 "set_cookie": h.set_cookie}
                for h in redirect_report.hops
            ],
            "issues": [
                {"level": i.level, "title": i.title, "detail": i.detail, "fix": i.fix}
                for i in redirect_report.issues
            ],
        }

    if wayback_report is not None:
        doc["wayback"] = {
            "host": wayback_report.host,
            "error": wayback_report.error or None,
            "snapshots": [
                {"timestamp": s.timestamp, "when": s.when, "url": s.url,
                 "status": s.status, "grade": s.grade, "score": s.score,
                 "present": s.present, "error": s.error or None}
                for s in wayback_report.snapshots
            ],
            "endpoints": [
                {"url": e.url, "status": e.status, "first_seen": e.first_seen}
                for e in wayback_report.endpoints
            ],
            "issues": [
                {"level": i.level, "title": i.title, "detail": i.detail, "fix": i.fix}
                for i in wayback_report.issues
            ],
        }

    if decodings is not None:
        doc["decoded"] = [
            {"source": d.source, "kind": d.kind, "original": d.original,
             "decoded": d.decoded}
            for d in decodings
        ]

    return doc


def build_batch_document(report: Any) -> dict[str, Any]:
    """Collapse a mass-scan MassReport into a JSON-serialisable dict."""
    return {
        "tool": "headhunter",
        "version": __version__,
        "generated": _iso_now(),
        "mode": "mass",
        "summary": {
            "scanned": report.scanned,
            "reachable": report.reachable,
        },
        "hosts": [
            {
                "url": r.url,
                "final_url": r.final_url,
                "status_code": r.status_code,
                "grade": r.grade,
                "score": r.score,
                "issues": {"high": r.high, "medium": r.medium, "low": r.low},
                "error": r.error or None,
            }
            for r in report.results
        ],
    }


def batch_to_markdown(doc: dict[str, Any]) -> str:
    out = [
        f"# HEADHUNTER mass scan — {doc['summary']['reachable']}/"
        f"{doc['summary']['scanned']} reachable",
        "",
        f"_Generated {doc['generated']} · headhunter v{doc['version']}_",
        "",
        "| Target | HTTP | Grade | Score | High | Med | Low | Error |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for h in doc["hosts"]:
        i = h["issues"]
        out.append(
            f"| {h['url']} | {h['status_code'] or '—'} | {h['grade']} | "
            f"{h['score']} | {i['high']} | {i['medium']} | {i['low']} | "
            f"{h['error'] or ''} |"
        )
    out.append("")
    return "\n".join(out)


def batch_to_html(doc: dict[str, Any]) -> str:
    e = html.escape
    s = doc["summary"]
    rows = []
    for h in doc["hosts"]:
        i = h["issues"]
        bg = _GRADE_BG.get(h["grade"], "#888")
        grade = (
            f"<span class='grade' style='background:{bg}'>{h['grade']}</span>"
            if not h["error"] else "—"
        )
        rows.append(
            f"<tr><td><code>{e(h['url'])}</code></td><td>{h['status_code'] or '—'}</td>"
            f"<td>{grade}</td><td>{h['score']}</td><td>{i['high']}</td>"
            f"<td>{i['medium']}</td><td>{i['low']}</td>"
            f"<td class='muted'>{e(h['error'] or '')}</td></tr>"
        )
    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        f"<title>HEADHUNTER mass scan</title><style>{_HTML_CSS}</style></head>"
        f"<body><div class='wrap'><h1>HEADHUNTER mass scan</h1>"
        f"<p class='muted'>{s['reachable']}/{s['scanned']} reachable · "
        f"generated {e(doc['generated'])} · v{e(doc['version'])}</p>"
        "<table><tr><th>Target</th><th>HTTP</th><th>Grade</th><th>Score</th>"
        "<th>High</th><th>Med</th><th>Low</th><th>Error</th></tr>"
        f"{''.join(rows)}</table></div></body></html>"
    )


def render_batch_document(doc: dict[str, Any], fmt: str) -> str:
    """Write a batch document in the requested format (json/md/html)."""
    writer = {
        "json": to_json, "md": batch_to_markdown, "markdown": batch_to_markdown,
        "html": batch_to_html,
    }.get(fmt.lower())
    if writer is None:
        raise ValueError(f"unknown export format: {fmt}")
    return writer(doc)


def to_json(doc: dict[str, Any]) -> str:
    return json.dumps(doc, indent = 2, ensure_ascii = False)


def _md_issues(issues: list[dict]) -> list[str]:
    lines = []
    for i in issues:
        lines.append(f"- **[{i['level'].upper()}] {i['title']}** — {i['detail']}")
        if i["fix"]:
            lines.append(f"  - _Fix:_ {i['fix']}")
    return lines


def to_markdown(doc: dict[str, Any]) -> str:
    t = doc["target"]
    out = [
        f"# HEADHUNTER report — {t['url']}",
        "",
        f"- **Final URL:** {t['final_url']}",
        f"- **Status:** HTTP {t['status_code']}  ·  **Redirects:** {t['redirects']}",
        f"- **Generated:** {doc['generated']}  ·  headhunter v{doc['version']}",
        "",
    ]
    if "headers" in doc:
        h = doc["headers"]
        out += [f"## Security Headers — Grade {h['grade']} ({h['score']}/100)", ""]
        out += ["| Header | Status | Severity | Value |", "|---|---|---|---|"]
        for f in h["findings"]:
            val = (f["value"] or "—").replace("|", "\\|")
            out.append(f"| {f['header']} | {f['status']} | {f['severity']} | {val[:60]} |")
        out.append("")
    if doc.get("header_analysis"):
        out += ["## Header Analysis", ""] + _md_issues(doc["header_analysis"]) + [""]
    if "cookies" in doc:
        c = doc["cookies"]
        out += [f"## Cookies ({c['count']})", ""]
        if c["vendors"]:
            out += [f"_Detected:_ {', '.join(c['vendors'])}", ""]
        for f in c["findings"]:
            who = f["vendor"] or "Custom"
            out.append(f"### `{f['name']}` — {who}")
            out.append(
                f"Secure={f['secure']} HttpOnly={f['httponly']} "
                f"SameSite={f['samesite']} sensitive={f['sensitive']}"
            )
            out += _md_issues(f["issues"]) + [""]
    if doc.get("cors"):
        out += ["## CORS", ""]
        out += (_md_issues(doc["cors"]["issues"]) or ["- No issues."]) + [""]
    if doc.get("redirects"):
        r = doc["redirects"]
        out += [f"## Redirects ({r['count']})", ""]
        for hop in r["hops"]:
            out.append(f"- `{hop['status']}` {hop['from']} → {hop['to']}")
        out += [""] + _md_issues(r["issues"]) + [""]
    if doc.get("wayback"):
        w = doc["wayback"]
        out += [f"## Wayback — {w['host']}", ""]
        if w["error"]:
            out += [f"_{w['error']}_", ""]
        else:
            out += ["| Date | HTTP | Grade | Score | Headers present |",
                    "|---|---|---|---|---|"]
            for s in w["snapshots"]:
                out.append(
                    f"| {s['when']} | {s['status']} | {s['grade']} | {s['score']} | "
                    f"{', '.join(s['present']) or '—'} |"
                )
            out.append("")
            out += _md_issues(w["issues"])
            if w["endpoints"]:
                out += ["", "**Archived endpoints to re-scan:**"]
                out += [f"- `{e['status']}` {e['url']} _(first seen {e['first_seen']})_"
                        for e in w["endpoints"]]
            out.append("")
    if doc.get("decoded"):
        out += ["## Decoded Values", ""]
        for d in doc["decoded"]:
            out.append(f"- **{d['source']}** [{d['kind']}]: `{d['decoded'][:120]}`")
        out.append("")
    return "\n".join(out)


_HTML_CSS = """
:root { color-scheme: light dark; --bg:#0d1117; --fg:#e6edf3; --muted:#8b949e;
  --card:#161b22; --border:#30363d; --accent:#7a6bff; }
@media (prefers-color-scheme: light) { :root { --bg:#fff; --fg:#1f2328;
  --muted:#656d76; --card:#f6f8fa; --border:#d0d7de; } }
* { box-sizing:border-box; } body { margin:0; padding:2rem; background:var(--bg);
  color:var(--fg); font:15px/1.5 ui-sans-serif,system-ui,-apple-system,sans-serif; }
.wrap { max-width:900px; margin:0 auto; } h1 { font-size:1.5rem; }
h2 { margin-top:2rem; border-bottom:1px solid var(--border); padding-bottom:.3rem; }
.grade { display:inline-block; padding:.2em .6em; border-radius:.4em; font-weight:700;
  color:#000; } table { width:100%; border-collapse:collapse; margin:.5rem 0; }
th,td { text-align:left; padding:.4rem .6rem; border-bottom:1px solid var(--border);
  font-size:.9rem; vertical-align:top; } th { color:var(--muted); font-weight:600; }
.issue { padding:.5rem .7rem; margin:.3rem 0; border-left:3px solid var(--border);
  background:var(--card); border-radius:0 .3rem .3rem 0; }
.high { border-color:#ff5370; } .medium { border-color:#ffb300; }
.low { border-color:#82aaff; } .info { border-color:var(--muted); }
.lvl { font-weight:700; font-size:.75rem; letter-spacing:.05em; }
.fix { color:var(--accent); font-size:.85rem; } code { background:var(--card);
  padding:.1em .3em; border-radius:.2em; font-size:.85em; word-break:break-all; }
.muted { color:var(--muted); font-size:.85rem; }
"""

_GRADE_BG = {"A": "#00e676", "B": "#76ff03", "C": "#ffea00", "D": "#ff9100", "F": "#ff1744"}


def _html_issues(issues: list[dict]) -> str:
    parts = []
    for i in issues:
        fix = f"<div class='fix'>→ {html.escape(i['fix'])}</div>" if i["fix"] else ""
        parts.append(
            f"<div class='issue {i['level']}'><span class='lvl'>{i['level'].upper()}</span> "
            f"{html.escape(i['title'])} — <span class='muted'>{html.escape(i['detail'])}</span>{fix}</div>"
        )
    return "\n".join(parts)


def to_html(doc: dict[str, Any]) -> str:
    t = doc["target"]
    e = html.escape
    body = [
        f"<h1>HEADHUNTER report</h1>",
        f"<p class='muted'>{e(t['url'])} → {e(t['final_url'])}<br>"
        f"HTTP {t['status_code']} · {t['redirects']} redirect(s) · "
        f"generated {e(doc['generated'])} · v{e(doc['version'])}</p>",
    ]
    if "headers" in doc:
        h = doc["headers"]
        bg = _GRADE_BG.get(h["grade"], "#888")
        body.append(
            f"<h2>Security Headers</h2><p><span class='grade' style='background:{bg}'>"
            f"Grade {h['grade']}</span> &nbsp; {h['score']}/100</p>"
        )
        rows = "".join(
            f"<tr><td><code>{e(f['header'])}</code></td><td>{f['status']}</td>"
            f"<td>{f['severity']}</td><td><code>{e((f['value'] or '—')[:80])}</code></td></tr>"
            for f in h["findings"]
        )
        body.append(
            "<table><tr><th>Header</th><th>Status</th><th>Severity</th><th>Value</th></tr>"
            f"{rows}</table>"
        )
    if doc.get("header_analysis"):
        body.append("<h2>Header Analysis</h2>" + _html_issues(doc["header_analysis"]))
    if "cookies" in doc:
        c = doc["cookies"]
        body.append(f"<h2>Cookies ({c['count']})</h2>")
        if c["vendors"]:
            body.append(f"<p class='muted'>Detected: {e(', '.join(c['vendors']))}</p>")
        for f in c["findings"]:
            who = e(f["vendor"] or "Custom")
            flags = f"Secure={f['secure']} · HttpOnly={f['httponly']} · SameSite={f['samesite']}"
            body.append(
                f"<h3 style='margin:.8rem 0 .2rem'><code>{e(f['name'])}</code> "
                f"<span class='muted'>{who}</span></h3><p class='muted'>{flags}</p>"
                + _html_issues(f["issues"])
            )
    if doc.get("cors"):
        body.append("<h2>CORS</h2>" + (_html_issues(doc["cors"]["issues"]) or "<p>No issues.</p>"))
    if doc.get("redirects"):
        r = doc["redirects"]
        hops = "".join(
            f"<div class='issue info'><code>{hop['status']}</code> {e(hop['from'])} → {e(hop['to'])}</div>"
            for hop in r["hops"]
        )
        body.append(f"<h2>Redirects ({r['count']})</h2>{hops}" + _html_issues(r["issues"]))
    if doc.get("wayback"):
        w = doc["wayback"]
        body.append(f"<h2>Wayback — {e(w['host'])}</h2>")
        if w["error"]:
            body.append(f"<p class='muted'>{e(w['error'])}</p>")
        else:
            rows = "".join(
                f"<tr><td>{e(s['when'])}</td><td>{s['status']}</td>"
                f"<td>{s['grade']}</td><td>{s['score']}</td>"
                f"<td class='muted'>{e(', '.join(s['present']) or '—')}</td></tr>"
                for s in w["snapshots"]
            )
            body.append(
                "<table><tr><th>Date</th><th>HTTP</th><th>Grade</th>"
                f"<th>Score</th><th>Headers present</th></tr>{rows}</table>"
                + _html_issues(w["issues"])
            )
            if w["endpoints"]:
                eps = "".join(
                    f"<div class='issue info'><code>{s['status']}</code> "
                    f"{e(s['url'])} <span class='muted'>(first seen {e(s['first_seen'])})</span></div>"
                    for s in w["endpoints"]
                )
                body.append(f"<h3>Archived endpoints to re-scan</h3>{eps}")
    if doc.get("decoded"):
        items = "".join(
            f"<div class='issue info'><b>{e(d['source'])}</b> [{d['kind']}]<br>"
            f"<code>{e(d['decoded'][:200])}</code></div>"
            for d in doc["decoded"]
        )
        body.append(f"<h2>Decoded Values</h2>{items}")
    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        f"<title>HEADHUNTER — {e(t['url'])}</title><style>{_HTML_CSS}</style></head>"
        f"<body><div class='wrap'>{''.join(body)}</div></body></html>"
    )


WRITERS = {"json": to_json, "md": to_markdown, "markdown": to_markdown, "html": to_html}


def render_document(doc: dict[str, Any], fmt: str) -> str:
    writer = WRITERS.get(fmt.lower())
    if writer is None:
        raise ValueError(f"unknown export format: {fmt}")
    return writer(doc)

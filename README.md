<p align="center">
  <img src="HeadHunter_logo.png" alt="HEADHUNTER" width="100%">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.10+-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/platform-macOS%20%7C%20Linux-4c566a?style=flat-square" alt="Platform: macOS | Linux">
  <img src="https://img.shields.io/badge/license-MIT-22c55e?style=flat-square" alt="License: MIT">
  <img src="https://img.shields.io/badge/built%20with-httpx%20%2B%20rich-ec4899?style=flat-square" alt="Built with httpx + rich">
  <img src="https://img.shields.io/badge/PRs-welcome-14b8a6?style=flat-square" alt="PRs welcome">
</p>

<p align="center">
  <b>An HTTP header &amp; cookie recon toolkit for the terminal.</b><br>
  Grade security headers A–F, audit cookies, probe CORS, trace redirects,
  decode encoded values, scan many hosts at once, check the Wayback
  Machine, and export to JSON / HTML / Markdown — or fail your CI build
  against a policy.
</p>

---

## Contents

- [What it does](#what-it-does)
- [Install](#install)
- [Quick start](#quick-start)
- [Checks](#checks)
- [Request options](#request-options)
- [Output &amp; exports](#output--exports)
- [Mass scanning](#mass-scanning)
- [Wayback Machine](#wayback-machine)
- [Cookie database](#cookie-database)
- [Policy files (CI)](#policy-files-ci)
- [Exit codes](#exit-codes)
- [Examples](#examples)
- [Project layout](#project-layout)
- [Scope &amp; responsible use](#scope--responsible-use)
- [Credits](#credits)

---

## What it does

Point HEADHUNTER at a URL and it inspects the HTTP response from several
angles:

| Area | What you get |
|------|--------------|
| **Security headers** | A–F grade across HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy. |
| **Deep header analysis** | Information-disclosure headers (`Server`, `X-Powered-By`, version leaks), deprecated/dangerous headers (HPKP, Expect-CT, enabled `X-XSS-Protection`), weak values (`'unsafe-inline'` CSP, wildcard sources, short/zero HSTS), empty values, and cacheable-response-sets-cookie. |
| **Cookies** | Fingerprints each cookie (CDN / WAF / load balancer / framework / analytics / consent), audits `Secure` / `HttpOnly` / `SameSite` / `__Host-`/`__Secure-` prefixes / `Domain` scope / lifetime, and inspects values (decodes F5 BIG-IP internal IP:port, flags unsigned JWTs). |
| **CORS** | Reflects crafted / `null` / suffix-bait `Origin` headers and flags policies that echo them back — especially with `Allow-Credentials: true`. |
| **Redirects** | HTTPS→HTTP downgrades, cookies set on plain-HTTP hops, and `http://` entry points that upgrade without HSTS. |
| **Decode** | Auto-decodes base64 / JWT / hex / url-encoded header and cookie values, offline. |
| **Mass scan** | Grade a whole file of hosts, a CIDR range, or an inline list concurrently, one summary row per host. |
| **Wayback** | Pulls historical snapshots from the Internet Archive, builds a grade-over-time timeline, and lists archived endpoints worth re-scanning. |

Only the server's response is inspected — cookies and headers created
later by JavaScript are not visible. This is a point-in-time recon tool,
not a crawler or an exploitation framework.

---

## Install

### Prerequisites

You need **Python 3.10+**. Check what you have:

```bash
python3 --version
```

<details>
<summary><b>Installing Python, pip &amp; pipx</b> (macOS / Linux / Windows)</summary>

**Python** — download from [python.org/downloads](https://www.python.org/downloads/),
or use a package manager:

```bash
brew install python          # macOS (Homebrew — https://brew.sh)
sudo apt install python3     # Debian / Ubuntu
```

**pip** ships *with* Python — there's nothing extra to install. Run it as
`python3 -m pip` (or `pip3`). If it's somehow missing:

```bash
python3 -m ensurepip --upgrade
```

**pipx** (optional, for the clean command install in Option A) is a
separate tool:

```bash
brew install pipx && pipx ensurepath     # macOS
python3 -m pip install --user pipx && python3 -m pipx ensurepath   # anywhere
```

See the official guides: [pip](https://pip.pypa.io/en/stable/installation/) ·
[pipx](https://pipx.pypa.io/stable/installation/) ·
[venv](https://docs.python.org/3/library/venv.html).

</details>

Then grab the code:

```bash
git clone https://github.com/naturalstate/HeadHunter.git
cd HeadHunter
```

### Option A — install as a command (recommended)

```bash
pipx install .
```

pipx drops it in its own isolated environment and puts `headhunter` on
your PATH, so you can run it from anywhere:

```bash
headhunter -A https://example.com
```

### Option B — run from a virtual environment

On modern macOS and most Linux distros, Python refuses a bare
`pip install` system-wide (the *externally-managed-environment* error),
so you work inside a **venv** — a throwaway sandbox for the dependencies:

```bash
python3 -m venv .venv          # create it (once)
source .venv/bin/activate       # activate it — your prompt gets a (.venv) prefix
pip install -r requirements.txt # install httpx + rich into the sandbox
python3 -m headhunter -A https://example.com
```

Run `deactivate` to leave the sandbox; `source .venv/bin/activate` again
next time. On Windows the activate command is
`.venv\Scripts\activate` instead.

> You can also run it straight from the source tree without the package
> metadata: `python3 headhunter.py -A https://example.com`.

### Skip the activation dance (recommended)

Re-activating a venv every session gets old fast. The trick: install the
package **into** the venv once, then point an alias at the command it
creates. Inside a venv, `pip install .` is *not* blocked, and it writes a
self-contained launcher at `.venv/bin/headhunter` whose shebang already
points at the venv's Python — so it just works, no activation needed.

```bash
cd HeadHunter
python3 -m venv .venv          # create the sandbox once
.venv/bin/pip install .         # install headhunter *into* it
```

Then add an alias to your shell startup file — `~/.zshrc` on macOS
(zsh is the default), or `~/.bashrc` on most Linux:

```bash
echo "alias headhunter='$PWD/.venv/bin/headhunter'" >> ~/.zshrc
source ~/.zshrc                 # reload it now (new terminals pick it up automatically)
```

Now `headhunter -A https://example.com` works from any directory, in any
terminal, forever — the alias always runs the venv's copy, so your system
Python stays untouched. (`pipx install .` from Option A does essentially
the same thing automatically; this is the manual equivalent if you'd
rather not install pipx.)

All examples below use the `headhunter` command; swap in
`python3 -m headhunter` (from an activated venv) if you prefer.

---

## Quick start

```bash
headhunter https://example.com          # headers only (the default)
headhunter -A https://example.com        # run every check
headhunter -cookie https://example.com   # just the cookie audit
headhunter -h                            # full help
```

With no check flag, HEADHUNTER grades the security headers and runs the
deep analysis. Add flags to turn on more.

---

## Checks

Combine freely — e.g. `-header -cookie -cors`.

| Flag | What it does |
|------|--------------|
| `-A`, `--all` | Run every check **except** `--wayback` (which calls a third party). |
| `-header`, `--headers` | Grade the core security headers, then the deep analysis. |
| `-cookie`, `--cookies` | Identify and audit every cookie the site sets. |
| `-cors`, `--cors` | Probe the CORS policy with crafted `Origin` headers (extra requests). |
| `-redirect`, `--redirects` | Analyse the redirect chain. |
| `-decode`, `--decode` | Auto-decode base64 / JWT / hex / url-encoded values. |
| `--wayback` | Query the Wayback Machine (opt-in; see below). |

---

## Request options

| Flag | Meaning |
|------|---------|
| `--timeout N` | Seconds before giving up (default: 10). |
| `--user-agent NAME` | A preset — `default`, `chrome`, `firefox`, `safari`, `iphone`, `googlebot`, `curl` — or a literal UA string. |
| `-H 'Name: value'` | Add a custom request header (repeatable) — e.g. host-header or forwarded-IP testing. |

```bash
headhunter --user-agent googlebot https://example.com
headhunter -H 'X-Forwarded-For: 127.0.0.1' -H 'X-Custom: 1' https://example.com
```

---

## Output &amp; exports

| Flag | Meaning |
|------|---------|
| `-o PATH`, `--output PATH` | Write the report to a file; format inferred from `.json` / `.html` / `.md`. |
| `--format {json,html,md}` | Force the export format regardless of extension. |
| `--summary` | Print the JSON report to **stdout** (human messages go to stderr) — ideal for piping in CI. |

```bash
headhunter -A -o report.html https://example.com     # styled HTML page
headhunter -A -o report.json https://example.com     # machine-readable
headhunter -A -o report.md   https://example.com     # Markdown
headhunter -A --summary https://example.com | jq .headers.grade
```

The HTML export is a self-contained page (light/dark aware) you can open
in a browser or attach to a report.

---

## Mass scanning

> **Authorised hosts only.** Expanding a CIDR fans out real HTTP requests
> to every address. Only scan hosts you own or have written permission to
> test.

`-mass` treats the target as a batch instead of a single URL:

- a **file** of hosts (one per line),
- a **CIDR** range (e.g. `203.0.113.0/28`, capped at 1024 hosts),
- or an inline **comma/space list** of `host[:port]`.

| Flag | Meaning |
|------|---------|
| `-mass`, `--mass` | Batch mode. |
| `--concurrency N` | Max hosts scanned at once (default: 10). |
| `--rate RPS` | Cap request starts to RPS/second (`0` = unlimited). |
| `--port PORT` | Default port for bare hosts/CIDR (default: 443). |
| `--scheme {https,http}` | Default scheme when the port doesn't imply one (default: https). |

```bash
headhunter -mass "example.com, github.com, cloudflare.com"
headhunter -mass hosts.txt --concurrency 20 --rate 10
headhunter -mass 203.0.113.0/28 --port 8443
headhunter -mass hosts.txt -o batch.json          # export the whole batch
```

Each host collapses to one row: HTTP status, grade, score, and high /
medium / low issue counts.

---

## Wayback Machine

```bash
headhunter --wayback https://example.com
```

Queries the Internet Archive for historical snapshots of the host and:

1. grades a handful of past captures into a **grade-over-time timeline**,
2. **diffs** consecutive snapshots to show which security headers were
   added or dropped, and when,
3. lists **archived endpoints** worth re-scanning live.

It's opt-in (not part of `-A`) because it calls a third-party service.
Archived headers are rewritten by the Archive at crawl time, so treat the
timeline as indicative, not authoritative. If the Archive is unreachable
or has no captures, the report just says so.

---

## Cookie database

The built-in cookie fingerprint table (~100 common cookies) always works
offline. For much broader coverage, download the community
[Open Cookie Database](https://github.com/jkwakman/Open-Cookie-Database)
(~2,300 entries):

```bash
headhunter update-db
```

It's cached under `headhunter/data/` (git-ignored) and used as a fallback
when the built-in table has no match. The tool runs fine without it.

---

## Policy files (CI)

Define a baseline in JSON and fail the build when a site falls short:

```json
{
  "min_grade": "B",
  "require_headers": ["Strict-Transport-Security", "Content-Security-Policy"],
  "max_header_issue": "high",
  "max_cookie_issue": "high",
  "max_cors_issue": "high",
  "max_redirect_issue": "high"
}
```

```bash
headhunter -A --policy baseline.json https://example.com
```

Every key is optional. `max_*_issue` means "no issue at or above this
level is allowed" (`none` forbids nothing; `high` forbids only high; `low`
forbids low/medium/high). With `--policy`, the exit code is
policy-driven: **0 = pass, 2 = fail** — so it drops straight into CI.

```bash
# .github/workflows/headers.yml (sketch)
- run: |
    pip install .
    headhunter -A --policy baseline.json --summary https://example.com > report.json
```

---

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Clean — no serious findings (or policy passed). |
| `1` | Advisory warnings (e.g. grade C/D, a medium issue). |
| `2` | Serious finding, request error, or policy failure. |

---

## Examples

```bash
# Full report on one site
headhunter -A https://example.com

# Headers + cookies, as an HTML file
headhunter -header -cookie -o report.html https://example.com

# Just check CORS with a browser user-agent
headhunter -cors --user-agent chrome https://api.example.com

# Decode any encoded header/cookie values
headhunter -decode https://example.com

# See how a site's headers changed over the years
headhunter --wayback https://example.com

# Grade a list of hosts, rate-limited, export JSON
headhunter -mass hosts.txt --concurrency 20 --rate 10 -o batch.json

# CI gate: require grade B and HSTS + CSP
headhunter -A --policy baseline.json https://example.com

# Pipe JSON into jq
headhunter -A --summary https://example.com | jq '.cookies.findings[].name'
```

---

## Project layout

```
headhunter/
  types.py          shared type aliases + the generic Issue record
  theme.py          banner, colour palette, layout constants
  http.py           the single shared request (UA presets, custom headers)
  checks/
    headers.py        A–F grading + the RULES table
    headers_deep.py   info leaks, deprecated headers, weak values
    cookies.py        parse / fingerprint / audit cookies
    cookiedb.py       optional Open Cookie Database loader
    cors.py           CORS probing
    redirects.py      redirect-chain analysis
    wayback.py        Wayback Machine integration
  mass.py           concurrent multi-host scanning
  decode.py         base64 / JWT / hex / url auto-decoding
  render.py         all rich terminal output
  export.py         JSON / HTML / Markdown writers
  policy.py         policy-file testing
  cli.py            argument parsing + main()
```

---

## Scope &amp; responsible use

HEADHUNTER sends real HTTP requests to the hosts you name — and, in mass
mode, to every address in a range. **Only scan systems you own or have
explicit written permission to test.** You are responsible for how you
use it.

It inspects only the server's response; it does not execute JavaScript,
crawl the site, or attempt exploitation.

---

## Credits

HEADHUNTER began from the `http-headers-scanner` foundations exercise in
[CarterPerez-dev/Cybersecurity-Projects](https://github.com/CarterPerez-dev/Cybersecurity-Projects)
and grew into a standalone toolkit. Cookie fingerprints can be augmented
with the [Open Cookie Database](https://github.com/jkwakman/Open-Cookie-Database)
(Apache-2.0). Built with [httpx](https://www.python-httpx.org/) and
[rich](https://rich.readthedocs.io/).

## License

MIT — see [LICENSE](LICENSE).

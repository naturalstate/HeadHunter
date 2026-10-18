# HEADHUNTER

An HTTP header & cookie recon toolkit for the terminal. Point it at a URL
and it grades the security headers A–F, audits the cookies, analyses the
CORS and redirect behaviour, decodes encoded values, and exports the whole
thing to JSON / HTML / Markdown — or fails your CI build against a policy.

> Built on the `http-headers-scanner` foundations project from
> [CarterPerez-dev/Cybersecurity-Projects](https://github.com/CarterPerez-dev/Cybersecurity-Projects).

```
python3 http_security_headers_scanner.py -A https://example.com
```

## Install

```bash
python3 -m venv .venv && source .venv/bin/activate
python3 -m pip install -r requirements.txt
```

## Usage

```
python3 http_security_headers_scanner.py [checks] [options] URL
```

### Checks (combine freely; default is headers only)

| Flag | What it does |
|------|--------------|
| `-A`, `--all` | Run every check. |
| `-header` | Grade the six core security headers, then run the deeper analysis. |
| `-cookie` | Identify and audit every cookie the site sets. |
| `-cors` | Probe the CORS policy with crafted `Origin` headers (extra requests). |
| `-redirect` | Analyse the redirect chain (downgrades, cookies on HTTP hops). |
| `-decode` | Auto-decode base64 / JWT / hex / url-encoded header & cookie values. |

### What each check finds

- **Headers** — presence + validity of HSTS, CSP, X-Content-Type-Options,
  X-Frame-Options, Referrer-Policy, Permissions-Policy, graded A–F. The
  deeper pass then flags information-disclosure headers (`Server`,
  `X-Powered-By`, version leaks), deprecated/dangerous headers (HPKP,
  Expect-CT, enabled `X-XSS-Protection`), and weak values inside present
  headers (`'unsafe-inline'` CSP, wildcard sources, short/zero HSTS,
  missing directives), plus empty values and cacheable-response-sets-cookie.
- **Cookies** — fingerprints each cookie (CDN / WAF / load balancer /
  framework / analytics / consent), audits `Secure` / `HttpOnly` /
  `SameSite` / `__Host-`/`__Secure-` prefixes / `Domain` scope / lifetime
  (severity tuned by cookie type), and inspects values (decodes F5 BIG-IP
  internal IP:port, flags unsigned JWTs).
- **CORS** — reflects arbitrary / `null` / suffix-bait origins and flags
  policies that echo them back, especially with `Allow-Credentials: true`.
- **Redirects** — HTTPS→HTTP downgrades, cookies set on plain-HTTP hops,
  and http:// entry points that upgrade without HSTS.

### Mass scanning

Scan many hosts in one run and get a compact one-row-per-host summary
(grade + high/medium/low issue counts). The target argument becomes a
batch spec: a **file** of hosts (one per line, `#` comments allowed), a
**CIDR** range, or an inline comma/space list of `host[:port]`.

```bash
python3 http_security_headers_scanner.py --mass targets.txt --concurrency 20 --rate 10
python3 http_security_headers_scanner.py --mass 192.0.2.0/28 --port 8443 --scheme https
python3 http_security_headers_scanner.py --mass "a.com, b.com:8443" --summary -o batch.json
```

| Flag | Meaning |
|------|---------|
| `-mass`, `--mass` | Treat the target as a batch (file / CIDR / list). |
| `--concurrency N` | Max hosts scanned at once (default 10). |
| `--rate RPS` | Cap request starts to RPS/second (0 = unlimited). |
| `--port PORT` | Default port for bare hosts / CIDR (default 443). |
| `--scheme {https,http}` | Default scheme when the port doesn't imply one. |

`--summary` and `-o` produce a batch document (JSON / HTML / Markdown).
A CIDR expanding past 1024 hosts is refused — narrow it on purpose.
**Only ever point mass mode at hosts you are authorised to test.**

### Request options

| Flag | Meaning |
|------|---------|
| `--timeout N` | Seconds before giving up (default 10). |
| `--user-agent NAME` | A preset (`chrome`, `firefox`, `safari`, `iphone`, `googlebot`, `curl`) or a literal UA string. |
| `-H 'Name: value'` | Add a custom request header (repeatable) — e.g. host-header or forwarded-IP testing. |

### Output options

| Flag | Meaning |
|------|---------|
| `-o PATH` | Write the report to a file; format inferred from `.json` / `.html` / `.md`. |
| `--format {json,html,md}` | Force the export format. |
| `--summary` | Print the JSON report to stdout (for CI), human output to stderr. |
| `--policy FILE` | Check the result against a JSON policy; exit 0 = pass, 2 = fail. |

### Cookie database

The built-in fingerprint table always works offline. For broader coverage,
download the community [Open Cookie Database](https://github.com/jkwakman/Open-Cookie-Database):

```bash
python3 http_security_headers_scanner.py update-db
```

It is cached under `headhunter/data/` and consulted as a fallback when the
built-in table has no match.

## Exit codes

`0` clean · `1` advisory warnings · `2` serious finding or request error.
With `--policy`, the code is policy-driven (`0` pass / `2` fail).

## Policy files (CI)

```json
{
  "min_grade": "B",
  "require_headers": ["Strict-Transport-Security", "Content-Security-Policy"],
  "max_cookie_issue": "high",
  "max_cors_issue": "high"
}
```

```bash
python3 http_security_headers_scanner.py -A --policy baseline.json https://example.com
```

## Project layout

```
headhunter/
  types.py        shared type aliases + the generic Issue record
  theme.py        banner, colour palette, layout constants
  http.py         the single shared request (UA presets, custom headers)
  checks/
    headers.py        A–F grading + the RULES table
    headers_deep.py   info leaks, deprecated headers, weak values
    cookies.py        parse / fingerprint / audit cookies
    cookiedb.py       optional Open Cookie Database loader
    cors.py           CORS probing
    redirects.py      redirect-chain analysis
  decode.py       base64 / JWT / hex / url auto-decoding
  mass.py         concurrent multi-host scanning (file / CIDR / list)
  render.py       all rich terminal output
  export.py       JSON / HTML / Markdown writers
  policy.py       policy-file testing
  cli.py          argument parsing + main()
```

## Scope / limits

Only the server's response is inspected — cookies and headers created later
by JavaScript are not visible. This is a point-in-time recon tool, not a
crawler or an active exploitation framework. Only scan hosts you are
authorised to test.

# WebCheck Report

A small command-line tool that assesses a website and produces a
professional assessment report. It performs a limited set of passive checks
against a single URL you own or are authorized to test, then writes an HTML,
JSON, or PDF report with evidence, impact, remediation, and known limitations.

The tool is deliberately conservative: it requests one page and a few public
well-known files (`robots.txt`, `sitemap.xml`, favicon), never exploits,
never brute-forces, and never scans ports or crawls.

## What it checks

- **Availability** — DNS records, HTTP status, redirect chain, final URL,
  response size, and timing.
- **HTTPS and TLS** — HTTPS availability, HTTP→HTTPS upgrade, certificate
  validity/hostname/chain, protocol metadata (verification is never disabled).
- **Security headers** — eight policies (CSP, HSTS, X-Content-Type-Options,
  X-Frame-Options, Referrer-Policy, Permissions-Policy, COOP, CORP), each
  evaluated for policy quality, not mere presence.
- **Cookies** — Secure, HttpOnly, SameSite attributes only; cookie values are
  never read, stored, or displayed.
- **Website configuration** — title, meta description, language, viewport,
  canonical URL, heading structure, robots.txt, sitemap, server disclosure,
  mixed content.
- **Performance observations** — DNS/connect/TLS/HTTP timings, content size,
  compression and cache headers. Measured values are marked as such.

## Features

- One command: validate → authorize → assess → evaluate → save → summarize.
- Reports in HTML (default), JSON (versioned schema), and PDF.
- Strict URL and network policy: private, loopback, link-local, and
  metadata-service addresses are blocked unless you explicitly pass
  `--allow-local` for loopback targets.
- Redirects are re-validated at every hop; connections are pinned so DNS
  rebinding cannot bypass the policy.
- Exit codes: `0` assessment saved and target available, `1` target
  unavailable, assessment incomplete (for example an HTTP error status), or
  report not written, `2` invalid URL, arguments, or policy denial.
- No database, no server, no dashboard — just the CLI.

## Installation

Requires Python >=3.12.4 and <3.15 (see `pyproject.toml`). Developed and
verified on CPython 3.14 (Linux); CI is configured to run the suite on
3.12, 3.13, and 3.14.

With pip:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e .
```

With [uv](https://docs.astral.sh/uv/) (runtime dependencies only):

```bash
uv sync --frozen --no-default-groups
```

Developers who need the lint, type, security, and test tooling use
`uv sync --frozen` instead (installs the `dev` and `test` groups).

## Usage

```bash
# Assess a site and write ./reports/example.com-report.html
webcheck scan https://example.com

# Choose a format and output path
webcheck scan https://example.com --format json --output report.json
webcheck scan https://example.com --format pdf  --output report.pdf

# Inspect the options
webcheck --help
webcheck --version
python -m webcheck --help
```

The summary is printed to stdout; progress messages go to stderr. The report
is written to `./reports/<host>-report.<ext>` by default and existing files
at the chosen path are replaced.

## Assessing a local server

Loopback targets (`localhost`, `127.0.0.1`, `::1`, including custom ports)
require an explicit opt-in:

```bash
webcheck scan http://127.0.0.1:8000 --allow-local
```

`--allow-local` only relaxes the policy for loopback addresses of the
machine running the tool. Private LAN addresses (for example
`192.168.1.1` or `10.0.0.1`) and cloud metadata endpoints (for example
`169.254.169.254`) stay blocked even with the flag.

## Reports

| Format | Default path | Notes |
| --- | --- | --- |
| `html` (default) | `./reports/<host>-report.html` | Self-contained, no external assets |
| `json` | `./reports/<host>-report.json` | Versioned schema (`webcheck-report/1.0`) |
| `pdf` | `./reports/<host>-report.pdf` | Same content as HTML |

Every report includes findings with severity, confidence, evidence, impact,
and remediation, plus measurements, score context, and limitations. Scores
are never fabricated: a missing check yields no score, not a default one.

## Authorization and limits

Only assess websites you own or have explicit permission to test. The tool
is passive and low-impact: no exploitation, brute force, credential attacks,
directory discovery, port scanning, form submissions, or unrequested
crawling. It sends at most a handful of requests per assessment under strict
time, size, and redirect limits. Sensitive data (cookies, credentials,
authorization headers) is never stored or displayed. See `SECURITY.md` for
the full policy.

## Development

```bash
sh scripts/verify.sh   # tests + coverage + lint + types + audits + CLI smoke
```

## License

[MIT](LICENSE)

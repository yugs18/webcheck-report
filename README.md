# WebCheck Report

A small command-line tool that assesses a website and produces an
assessment report. It performs a limited set of passive checks against one
URL you own or are authorized to test, follows a bounded policy-approved
redirect chain, and may request a few standard same-origin files. It writes
an HTML, JSON, PDF, or SARIF 2.1.0 report with evidence, impact, remediation,
and known limitations.

The tool is deliberately conservative: it does not exploit, brute-force,
scan ports, submit forms, or crawl pages.

## What it checks

- **Availability** — DNS evidence, HTTP status, redirect chain, final URL,
  sampled HTML byte count, and phase timings.
- **HTTPS and TLS** — HTTPS availability, HTTP→HTTPS upgrade, certificate
  validity/hostname/chain, protocol metadata (verification is never disabled).
- **Security headers** — quality heuristics for CSP, HSTS,
  X-Content-Type-Options, X-Frame-Options, Referrer-Policy, and
  Permissions-Policy; informational observations for COOP, CORP, and COEP.
  Server banners and CORS headers are also reported when present.
- **Cookies** — Secure, HttpOnly, and SameSite attributes are parsed in memory;
  cookie values are omitted from report output.
- **Website configuration** — title, meta description, language, viewport,
  canonical URL, heading structure, robots.txt, sitemap, favicon, server
  disclosure, and mixed content.
- **Performance observations** — DNS/connect/TLS/HTTP timings, sampled bytes,
  compression and cache headers. Values are observations from this scan.

## Features

- One command: validate the target → assess → evaluate → save → summarize.
- Reports in HTML (default), JSON (versioned schema), PDF, and SARIF 2.1.0.
  See the [report contracts](docs/JSON_SCHEMA.md).
- Strict URL and network policy: private, loopback, link-local, and
  metadata-service addresses are blocked unless you explicitly pass
  `--allow-local` for loopback targets.
- Redirects are re-validated at every hop; connections are pinned so DNS
  rebinding cannot bypass the policy.
- Requests and assessment hops use bounded absolute deadlines. Response
  headers are limited to 32 KiB; HTML analysis samples at most 128 KiB.
- Exit codes: `0` assessment saved and target available, `1` target
  unavailable, assessment incomplete (for example an HTTP error status), or
  report not written, `2` invalid URL, arguments, or policy denial.
- No database, no server, no dashboard — just the CLI.

## Installation

The declared Python range is >=3.12.4 and <3.15 (see `pyproject.toml`). CI
targets CPython 3.12, 3.13, and 3.14 on Ubuntu. This preparation was verified
on CPython 3.14.4 on Linux x86_64; remote CI results for the full matrix were
not available here. Windows and macOS have not been verified.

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
webcheck scan https://example.com --format sarif --output report.sarif

# Set an overall assessment budget (CLI accepts 5–120 seconds)
webcheck scan https://example.com --timeout 30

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
| `sarif` | `./reports/<host>-report.sarif` | OASIS SARIF 2.1.0 for SARIF viewers and CI integrations |

Every report includes findings with severity, confidence, evidence, impact,
and remediation, plus measurements and limitations. The score is out of 95
and is null unless Availability passes. `coverage` is the scanner's bounded
HTML coverage measure, not a percentage of all security controls. See the
[scoring methodology](docs/SCORING.md).

SARIF uses stable rule IDs derived from finding titles and maps Critical/High
to `error`, Medium to `warning`, and Low/Informational to `note`. It records
the assessed URL as `analysisTarget`; it does not invent source-code file or
line locations for a remote website. See [SARIF details and GitHub Code
Scanning limitations](docs/JSON_SCHEMA.md#sarif-210-output).

## Authorization and limits

Only assess websites you own or have explicit permission to test. The tool
is passive and low-impact: no exploitation, brute force, credential attacks,
directory discovery, port scanning, form submissions, or unrequested
crawling. It sends at most five main-request hops and up to three same-origin
auxiliary GET requests under time, header-size, HTML-sample, and redirect
limits. URL credentials are rejected and the CLI has no authorization-header
option. `Set-Cookie` values are handled in memory for attribute parsing but
are not included in report output. See `SECURITY.md` for the full policy.

## Known dependency advisory

ReportLab brings Pillow 13.0.0 into the locked environment. The [GitHub
Advisory Database lists versions through 13.0.0 as affected by
CVE-2026-137940](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9) and lists
no patched release as of 2026-12-25. WebCheck does not process untrusted
images or use the affected `ImageMath` operations, but dependency audit tools
still report the vulnerable package and the strict audit gate remains
failing. Keep this finding visible and reassess when a patched release is
available.

## Development

See the [contribution guide](CONTRIBUTING.md) for supported Python versions,
setup, tests, lint, formatting, type, and security-check commands.

```bash
sh scripts/verify.sh   # complete local verification gate
```

Project references include [architecture](docs/ARCHITECTURE.md),
[scoring](docs/SCORING.md), [JSON schema details](docs/JSON_SCHEMA.md), the
[machine-readable JSON Schema](schemas/webcheck-report-1.0.schema.json), the
[SARIF 2.1.0 schema copy](schemas/sarif-schema-2.1.0.json), the
[contribution guide](CONTRIBUTING.md), and the [changelog](CHANGELOG.md).

## License

[MIT](LICENSE)

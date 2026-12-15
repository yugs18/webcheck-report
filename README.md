# WebCheck Report

Passive, single-page website assessment for targets you own or are explicitly authorized to assess. One engine serves three faces: the `webcheck` CLI, the Django dashboard, and a worker protocol used by the hosted scanner. Reports carry a documented score, per-finding severities, and honest evidence. Primary runtime: **CPython 3.14** (3.12–3.14 tested in CI).

> Not a security certification. Header heuristics and static HTML analysis only — no crawling, no browser, no exploit tests. See [docs/SECURITY.md](docs/SECURITY.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## 1. Features

- **Availability** with per-phase timing breakdown (DNS, connect, TLS, request, read).
- **TLS/certificate validation** (chain, hostname, expiry) on verified connections only.
- **Security headers** classified as correct, weak, missing, or not applicable — missing is not auto-flagged as a vulnerability.
- **Cookie attributes** (HttpOnly, Secure, SameSite) reported without ever echoing cookie values.
- **HTML configuration**: title, meta description, language, viewport, canonical, robots, headings, favicon, mixed-content references.
- **Safe extra observations**: robots.txt, sitemap, CSP/CORS/COOP/CORP/COEP, server disclosure — informational unless evidence supports more.
- **Performance** with honest measured-vs-estimated labeling; nothing is invented.
- **Scoring** 0–95 with documented rules; Informational rows never deduct.
- **Exports**: text, JSON (versioned schema `2.1`), PDF, CSV (spreadsheet-injection guarded), standalone HTML — all produced by one shared engine.
- **Explicit local-target mode**: loopback scans only behind `--allow-local` / a visible dashboard checkbox (see §8).

## 2. Architecture

```
URL ── validation (grammar, scheme, credentials, fragments)
    ── authorization (--allow-local gate; TXT verification for public hosts)
    ── DNS (bounded lookup; public policy: only public unicast addresses;
           local policy: loopback-only answers accepted)
    ── connection (pinned IP socket, no proxy, GET/HEAD only)
    ── HTTP/TLS (size/time/redirect caps, certificate verification)
    ── analysis (headers, HTML head, indicators, auxiliary GETs on same origin)
    ── scoring (severity-weighted, Informational excluded)
    ── report (shared renderer → text/JSON/PDF/CSV/HTML)
    ── storage (dashboard: SQLite locally / PostgreSQL in production; jobs queued
              and executed by an isolated worker over a Unix socket)
```

Key modules: `webcheck/` (engine, CLI, local-target policy, renderers), `agency/` (Django app: views, models, jobs, templates), `tests/` + `agency/test_local.py` (suites), `scripts/` (setup, verify, DB helpers), `docs/` (operations documentation). Redirect hops are re-validated against the target policy on **every** hop; local scans additionally require the exact same origin (scheme, host, port) for every redirect.

## 3. Requirements

- Linux (production and full test suite). macOS/WSL2 can run the dashboard and CLI; worker isolation and integration tests are Linux-oriented — see [docs/PYTHON_COMPATIBILITY.md](docs/PYTHON_COMPATIBILITY.md).
- Python **3.12.4+ / 3.13 / 3.14** (3.14.11 known good), [uv](https://docs.astral.sh/uv/) ≥ 0.13, GNU Make (optional).
- PostgreSQL only for hosted/production mode; local mode uses SQLite.
- System CA roots and working DNS for real scans.

## 4. Installation

```bash
git clone https://github.com/yugs18/webcheck-report
cd webcheck-report
uv python install 3.14        # or 3.12 / 3.13
uv sync --frozen              # exact lockfile, includes dev+test tools
```

The console entry point `webcheck` is installed into `.venv/bin/webcheck` (equivalent to `uv run --frozen python -m webcheck …`).

## 5. Quick start (local dashboard)

```bash
umask 077
export WEBCHECK_LOCAL=1
uv run --frozen python scripts/setup.py    # creates .dev-key (gitignored) + admin user
make dev                                   # dashboard on http://127.0.0.1:8000/login/
# second terminal:
make worker                                # scanworker (local mode scans loopback freely)
```

Or with the bundled entry point (starts the dashboard on `127.0.0.1:8765` and enables local mode automatically when no secret is configured):

```bash
uv run --frozen webcheck serve --host 127.0.0.1 --port 8765
```

Never run the dashboard on a public bind in development mode; `webcheck serve` prints a warning if you try. Never commit or publish `agency.sqlite3` or `.dev-key`.

## 6. CLI reference

```text
webcheck scan URL [--format text|json|pdf|csv|html] [--output PATH] [--allow-local]
webcheck serve [--host 127.0.0.1] [--port 8765]
webcheck URL [--output PATH] [--except-status CODE] [--allow-local]   (legacy single check)
webcheck --help | --version
```

Examples:

```bash
# Public site you are authorized to assess
uv run --frozen webcheck scan https://example.com --format pdf --output reports/

# Your own dev server on loopback — requires the explicit flag
uv run --frozen webcheck scan http://127.0.0.1:3000/ --allow-local --format json --output reports/
```

Exit codes: **0** — assessment completed and the page was available; **1** — availability failed, a child process failed, or a report could not be written; **2** — usage error (invalid URL, missing `--allow-local`, bad port). `--output` refuses to overwrite existing evidence (`FileExistsError` → exit 1). Default output lands in `reports/scan-<UTC>.<ext>` (directory is created; `reports/` is gitignored).

The legacy `python -m webcheck URL` contract is preserved: a rejected loopback URL still writes a JSON report whose error names `--allow-local`, and exits 1 (not 2) — see `tests/test_scan_cli.py`.

## 7. Local-target policy (loopback)

The engine's default policy **rejects every loopback destination**. Assessing `127.0.0.1`, `localhost`, or `::1` requires an explicit, visible opt-in:

- CLI: `--allow-local` on `webcheck scan` (and on the legacy command).
- Dashboard: a **“Allow loopback dev server target”** checkbox, rendered only when `WEBCHECK_LOCAL=1`. A forged `local=1` parameter in hosted mode is refused with HTTP 404.

What the opt-in does — and does not — allow:

| Allowed with opt-in | Never allowed |
|---|---|
| `127.0.0.0/8`, `::1`, `localhost` (all A/AAAA answers must be loopback, else the scan fails closed) | Private LAN ranges, link-local, multicast, reserved, unspecified, `0.0.0.0`, IPv4-mapped `::ffff:` forms, cloud metadata (`169.254.169.254`), NAT64/6to4/Teredo |
| Any explicit port on loopback | Credential or cookie forwarding, non-GET/HEAD methods, proxy use |
| Same-origin redirects only (scheme+host+port must not change) | Cross-host or cross-port redirect walks (SSRF via redirect) |
| Auxiliary GETs (robots/sitemap/favicon) on that same origin | Implying that a *remote* server can reach *your* localhost — scans always run on the machine where the CLI/dashboard runs |

DNS-rebinding domains fail closed: a name that resolves to any non-loopback answer is rejected before a connection is made, and every redirect hop re-runs full validation. The dashboard binds `127.0.0.1` by default and is a different port from any target it scans.

## 8. Web dashboard

1. Log in (local mode: account from `scripts/setup.py`; hosted: agency accounts).
2. **Websites → Add website**: enter the URL. In local mode, tick the loopback checkbox for dev-server targets; public hosts still require TXT verification (`Verify site` → publish the code → verify).
3. **Run assessment** — the job is queued; `scanworker` (or the hosted runner over its Unix socket) executes it. Progress and state appear on the site row.
4. Open the site to read findings grouped by severity with evidence, remediation, and confidence; download **PDF / HTML / JSON / CSV** exports of the same report the CLI produces.
5. **History** keeps past jobs per site for comparison.

Accessibility/responsiveness: plain Django templates, no frontend framework, semantic markup, keyboard-reachable controls. Background scans never run inside the HTTP request.

## 9. Reports and scoring

- Every report carries a UTC timestamp, engine version, report schema version (`2.1`), target URL, final URL, redirect chain, score, per-state summary, and explicit **limitations** text.
- Each finding has: `id`, `name`, `category`, `severity` (Critical/High/Medium/Low/Informational), `confidence` (high/medium), `state` (pass/warning/fail/info), `explanation`, `evidence`, `remediation`, and references to the check's meaning.
- “Not checked / no evidence” is always distinguished from “checked and weak”: an auxiliary probe that fails becomes a visible Informational row, never a silent omission.
- Score = 95 − weighted deductions (Critical 60, High 35, Medium 15, Low 4; Informational 0), floored at 0. Availability failures leave the report unrated (`score: null`).
- Exports never contain credentials, tokens, or cookie values; evidence strings are truncated and sanitized (generic error text in failure mode).

## 10. Configuration

| Variable | Purpose |
|---|---|
| `WEBCHECK_LOCAL=1` | Local mode: SQLite, `.dev-key` secret file, loopback targets, dev cookie flags |
| `WEBCHECK_SECRET` | ≥50 chars; overrides the key file (required in production) |
| `WEBCHECK_DB` | SQLite path override (default `agency.sqlite3`) |
| `PGDATABASE`, `PGHOST`, `PGUSER`, `PGPASSWORD`, `PGPORT` | PostgreSQL (required outside local mode) |
| `WEBCHECK_HOST` | Required hostname (hosted mode; no wildcard) |
| `WEBCHECK_RUNNER` | Unix socket path of the isolated scan runner (hosted mode) |
| `WEBCHECK_SIGNUP=1` / `WEBCHECK_SHARING=1` | Local-mode self-registration / client share links (need SMTP in hosted mode) |
| `SMTP_*` | Outbound mail (password-reset, invitations) |

Production mode refuses to start without PostgreSQL, an explicit hostname, and a runner socket. See [.env.example](.env.example) and [docs/CONFIGURATION.md](docs/CONFIGURATION.md).

## 11. Testing and quality gates

```bash
make test        # unittest discover + Django suite (local mode)
make lint        # ruff + mypy
make security    # scripts/verify.sh — full gate
```

`scripts/verify.sh` (what CI's `quality` job runs): test suites with coverage (floor **80%**, currently ≈90%), `ruff check`, `mypy`, `bandit -ll`, `detect-secrets` vs `scripts/check_credentials.py`, `pip-audit --strict` over the frozen dependency set, `makemigrations --check` drift detection, and `manage.py check --deploy`.

CI (`.github/workflows/ci.yml`): tests on Python **3.12 / 3.13 / 3.14** plus the full quality gate on 3.14; actions are SHA-pinned. Tests use only local mock servers and loopback fixtures — no public sites are contacted.

## 12. Security model (summary)

- Authorized targets only; TXT verification for public hosts; billing/quota gates before queueing.
- SSRF defenses: DNS pinning (connect to the resolved IP), no proxy, GET/HEAD only, bounded redirects with per-hop revalidation, private/reserved/metadata address rejection, loopback blocked by default (§7).
- Dashboard: CSRF, session cookie hardening, password validators, IDOR checks on every object lookup, path-traversal refusal, upload limits, generic error text, security headers via `Policy` middleware.
- Worker isolation: child process with CPU/memory rlimits, Unix-socket protocol, no ambient secrets.
- Secrets: `.dev-key` and `agency.sqlite3` are gitignored and must never be committed (they are not part of this tree). Report output is credential-free.
- Not claimed: perfect security, intrusion testing, or safety against a hostile target beyond the documented caps.

## 13. Deployment

Development: `make dev` + `make worker` (SQLite, loopback). Production: PostgreSQL, gunicorn behind Caddy, isolated runner — see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md), [docs/DOCKER.md](docs/DOCKER.md) (Dockerfile + Compose + Caddyfile are provided), [docs/WORKER_ISOLATION.md](docs/WORKER_ISOLATION.md), and the [release checklist](docs/RELEASE_CHECKLIST.md). Backups: `make backup` / `make restore` ([docs/BACKUP_RESTORE.md](docs/BACKUP_RESTORE.md)).

## 14. Repository layout

```
webcheck/          engine: assessment, HTTP/TLS client, local-target policy, CLI, renderers
agency/            Django app: views, models, jobs, templates, management commands
tests/             engine/CLI/report test suites (offline mocks + loopback fixtures)
scripts/           setup.py, verify.sh, db.sh, check_credentials.py
docs/              operations & security documentation (architecture, threat model, …)
developer-notes/   personal working notes — gitignored, not part of the release
.github/workflows/ CI (tests matrix + quality gate)
```

Personal working notes live in `developer-notes/` (gitignored). Tracked documentation is under `docs/`.

## 15. License and limitations

MIT — see [LICENSE](LICENSE). Report templates, scoring, and remediation text are part of the licensed software.

Known limitations: single-page scope, no JavaScript execution, no crawler, first 128 KiB of HTML only, performance numbers measured on the scanner's network path, local-target mode is for development servers on the scanning machine only (see [docs/SCORING.md](docs/SCORING.md), [docs/SECURITY.md](docs/SECURITY.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)). Use results as engineering guidance, not as a certification or compliance evidence.

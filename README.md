# WebCheck Report • V2 development build

Passive single-page reporting for authorized public websites. Django, PostgreSQL in production mode, SQLite for local work. **Primary runtime CPython 3.14**. Not cleared for customer deployment; see [release checklist](docs/RELEASE_CHECKLIST.md).

## Local start (Linux / WSL2)

Install [uv](https://docs.astral.sh/uv/getting-started/installation/) and Make. Start from this V2 checkout, not an older remote tree. Use a private directory and a clean shell without production variables. Never use a database downloaded from a public repository.

```bash
umask 077
make setup                # prompts for agency username and password on first run
make dev                  # terminal 1
# in the same project, terminal 2:
make worker
```

Open http://127.0.0.1:8000/login/ . Add a public URL, click **Verify site**, generate a TXT code, publish it and verify. Then run an assessment, open **Reports**, compare or download. No remote assessment of localhost. For your own local app save its page source as HTML and run `uv run --frozen python -m webcheck.local page.html` on your computer. Nothing is uploaded. [No-Make instructions](docs/LOCAL_DEVELOPMENT.md).

For local self-registration and client links, opt in with `WEBCHECK_SIGNUP=1 WEBCHECK_SHARING=1 make dev`. Read confirmation mail in **private/mail** on your development machine; never publish the directory. Invitations are for new users. One workspace per account. New jobs preserve branding at submission. Each accepted job consumes one monthly credit, including failures and cancellations.

## Standalone authorized use

```bash
read -r -p 'Your authorized public URL: ' SITE
uv run --frozen python -m webcheck "$SITE" --output reports/private.json
uv run --frozen python -m webcheck.review "$SITE" --output "reports/client-$(date -u +%Y%m%dT%H%M%SZ)"
```

The first command is a private one-hop diagnostic, not the hosted scanner. Exit 2 for invalid syntax, 1 for operational or write failures, 0 for a response unless `--except-status` specifies which 4xx/5xx to allow. The second writes a new PDF/JSON pair and exits 1 when availability failed; an available non-HTML page can be unrated. Both require your own authorization.

## Operations

`make test`, `make lint`, `make security` (Git checkout). See [testing](docs/TESTING.md), [Python compatibility](docs/PYTHON_COMPATIBILITY.md), [V2 audit](docs/V2_BASELINE_AUDIT.md), [architecture](docs/ARCHITECTURE.md), [security](docs/SECURITY.md), [configuration](docs/CONFIGURATION.md), [deployment](docs/DEPLOYMENT.md), [progress](docs/IMPLEMENTATION_STATUS.md) and [changes](CHANGELOG.md). No license selected; do not assume redistribution rights.

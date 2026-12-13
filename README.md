# WebCheck Report

A diagnostic CLI and operator-provisioned agency workspace for **authorized public sites**. Development build, not a public scanning service. No exploit testing, browser automation or payment processing. Read the [deployment gates](docs/DEPLOYMENT.md) before connecting customer systems.

## Linux quick start

From a checkout with current Python 3.13 and system CA roots:

```bash
umask 077
python3.13 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
export WEBCHECK_LOCAL=1
export WEBCHECK_SECRET="$(python -c 'import secrets;print(secrets.token_urlsafe(64))')"
python manage.py migrate
python manage.py createagency studio
python manage.py runserver 127.0.0.1:8000
```

Visit http://127.0.0.1:8000/login/ and add a public URL. Only after verifying authorization for that exact hostname, in another shell in the same checkout:

```bash
. .venv/bin/activate
umask 077
export WEBCHECK_LOCAL=1
export WEBCHECK_SECRET="$(python -c 'import secrets;print(secrets.token_urlsafe(64))')"
read -r -p 'Authorized public URL: ' SITE
python manage.py permit studio "$SITE"
python manage.py scanworker
```

Local one-off keys expire with the shell. The worker does not sign web sessions; use persistent managed secrets for deployments. Refresh the dashboard after **Run scan**. Open Results or download JSON/PDF. Report branding applies at download, including to old jobs. A queued job consumes a monthly credit, including failures. Deleting a website also deletes its reports but does not restore credits or revoke permission. Use `python manage.py permit studio "$SITE" --revoke` to prevent future work; already running requests can finish. Do not use secret paths. Query strings, fragments and nonstandard ports are not accepted for full reviews.

## Standalone commands

```bash
# Set SITE as above. The CLI operator is responsible for authorization.
python -m webcheck "$SITE" --output reports/diagnostic.json
python -m webcheck "$SITE" --except-status 404 --except-status 429
python -m webcheck.review "$SITE" --output "reports/client-$(date -u +%Y%m%dT%H%M%SZ)"
```

The original stdlib command performs one GET without a body read or redirects, with a 10-second supervisor. Exit 2 means invalid syntax, 1 operational/write failure, 0 an HTTP response. With `--except-status`, unlisted 4xx/5xx also exit 1. Its JSON retains `generated_at` and `result` (URL, status_code, headers, elapsed_seconds, error). This is a **private technical log**, not a client report; it may contain URL queries or sensitive custom headers.

The review command uses the same supervised assessment as the dashboard; use a fresh prefix for `.json` and `.pdf`. Exit 1 includes unrated results. Each review starts from the requested scheme; submit HTTP and HTTPS separately to compare. A redirect to a different hostname, even `www`, stops the review. Report status indicates observations, not a guarantee of safety.

## Verification and design

```bash
python -m pip install -r requirements-dev.txt
bash scripts/verify.sh
```

[Audit](docs/PROJECT_AUDIT.md) · [Architecture and scoring](docs/ARCHITECTURE.md) · [Threat model](docs/THREAT_MODEL.md) · [Security](docs/SECURITY.md) · [Tests](docs/TESTING.md) · [Deployment](docs/DEPLOYMENT.md) · [Roadmap](docs/ROADMAP.md) · [Changes](CHANGELOG.md).

No license selected. Do not assume permission to redistribute.

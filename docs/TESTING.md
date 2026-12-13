# Reproduce test gates

Use a clean private Git checkout and isolated test databases. Never point tests at customer settings or a pre-existing test database. Use Python 3.14.11, Linux.

```bash
uv sync --frozen --group browser
. .venv/bin/activate
bash scripts/verify.sh
# Separate test cluster with peer authentication and database creation rights:
export PGHOST=/var/run/postgresql PGDATABASE=webcheck_ci WEBCHECK_LOCAL=1
export WEBCHECK_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(64))')"
createdb webcheck_ci
python manage.py migrate --noinput
bash scripts/verify.sh
python -m playwright install chromium --only-shell
python manage.py test agency.browser
```

Use `python -m unittest discover -s tests` for the scanner and `python manage.py test agency` for Django. Plain `manage.py test` does not replace the scanner command. Postgres run exercises real concurrent quota/claim requests; SQLite checks IMMEDIATE policy. Both use disposable Django databases. Browser suite creates its own test users, substitutes DNS TXT and a local HTTPS route, explicitly trusts the fixture CA and clears target cooldown between two test jobs. It exercises the Django queue and assessment logic in-process; separate tests cover subprocess, Unix relay and termination. No external target tested. Never reuse public fixture keys. Renew them and fixture fingerprints before October 24, 2027.

Statement coverage across application packages; migrations, WSGI glue and test modules including browser harness excluded. No branch measurement or subprocess tracing. CI floor 80%, goal 90%. Ruff configured rule families and mypy with missing third-party stubs ignored. Bandit Medium+ gate, detect-secrets offline tracked tree with pinned test keys, pip-audit on installed environment (needs internet). CI pins Actions, tests 3.14 first plus 3.12/13; remote runs unverified. ZIP users can run tests independently, but verification script needs tracked Git files.

# Reproducing verification

Use a clean Linux Git checkout (secret scanning enumerates tracked files), Python 3.13 and an isolated test environment, never a live database.

```bash
python3.13 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt -r requirements-dev.txt
bash scripts/verify.sh
```

The script generates an ephemeral Django key, checks migration drift and deployment settings, runs `python -m unittest discover -s tests -v` and `python manage.py test agency -v 2` under combined statement coverage, then Ruff, mypy, Bandit, detect-secrets and pip-audit. Tests use only controlled data, mock resolvers, isolated SQLite and loopback TLS. Installation and the PyPI advisory lookup require network. Individual Django commands require the environment in README. CI targets current patch releases of Python 3.12, 3.13 and 3.14. A ZIP without `.git` can run tests but is not a substitute for the tracked-file check.

Coverage floor 80%; excludes migrations, Django tests and WSGI. The child is exercised by subprocess tests but its lines are not traced in parent coverage. Mypy checks untyped function bodies, ignoring missing library stubs; not full Django model typing. Bandit fails Medium and higher; low warnings reviewed manually. pip-audit checks the explicit Linux runtime set without re-resolving; development tools and OS packages are outside that result. detect-secrets is offline, current tracked tree only; accept only the two SHA256-pinned test keys. pypdf independently reads output and checks literal text. Existing unittest infrastructure is retained rather than adding another runner.

`test_assessment` covers the review and a routed loopback HTTPS child, not live public egress. `agency.tests` covers session, isolation, limits, upload, job transitions and exports. Original test assertions retained. `PUBLIC_HTTP` in test_http_client used port 443 for a port-80 HTTP request; correcting the fixture to 80 restores the late-response test after enforcing tuple consistency. Original imports tidied by Ruff. Refresh local TLS fixtures and hashes before expiry.

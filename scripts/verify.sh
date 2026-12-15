#!/usr/bin/env bash
set -euo pipefail
export WEBCHECK_LOCAL=1
WEBCHECK_SECRET=$(python -c 'import secrets; print(secrets.token_urlsafe(64))')
export WEBCHECK_SECRET
python --version
python -m pip check
python manage.py makemigrations --check --dry-run
WEBCHECK_LOCAL=0 PGDATABASE=${PGDATABASE:-check} WEBCHECK_RUNNER=/run/review.sock WEBCHECK_HOST=example.test python manage.py check --deploy
coverage erase
coverage run -m unittest discover -s tests -v
coverage run --append manage.py test agency -v 2
coverage report -m --precision=2 --fail-under=80
ruff check webcheck agency tests manage.py scripts
mypy webcheck agency manage.py scripts
bandit -r webcheck agency manage.py scripts -ll
# Offline matching only. Scan tracked files; require a checkout, not a release ZIP.
git rev-parse --is-inside-work-tree >/dev/null
detect-secrets scan --no-verify | python scripts/check_credentials.py
cache=$(mktemp -d)
trap 'rm -rf "$cache"' EXIT
# Audit the frozen dependency set from PyPI. --no-emit-project excludes the
# local package itself (it is not published); every pinned dependency is
# checked with --strict so audit failures fail the build.
pip-audit --strict --cache-dir "$cache" \
  -r <(uv export --frozen --no-emit-project --no-hashes)

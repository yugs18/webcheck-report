# Linux operating guide

Use the [README](../README.md) for local setup. No public deployment is approved. For **isolated staging** prepare a nonroot account with read-only application source, a private local state directory outside the source tree, supported CPython 3.13, updated OpenSSL/CA roots and a nominated resolver. Do not use NFS for SQLite/flock. Back up the DB before migrations. Use a secret manager for a persistent random WEBCHECK_SECRET (at least 50 characters); never commit or log it. Set WEBCHECK_HOST to the exact externally served DNS name without scheme or port.

```bash
umask 077
unset WEBCHECK_LOCAL
: "${WEBCHECK_SECRET:?inject via service manager}" "${WEBCHECK_HOST:?set staging host}"
export WEBCHECK_DB=/var/lib/webcheck/agency.sqlite3
python3.13 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip check
python manage.py check --deploy
python manage.py migrate --noinput
python manage.py createagency studio
# Separate managed processes with the environment above, from the app root:
gunicorn --workers 2 --timeout 30 --bind 127.0.0.1:8000 agency.wsgi:application
# Separate service, only once the isolation and egress gates below are satisfied:
python manage.py scanworker
```

Configure a local TLS reverse proxy as the only route to Gunicorn. Reject unexpected hosts, overwrite forwarded scheme headers (set X-Forwarded-Proto to https on TLS), preserve Host, enforce request-size and time limits, never trust arbitrary forwarding headers, and keep Gunicorn's forwarded trust restricted to the proxy. Require HTTPS (including sign-in), no CORS or shared caching. Test redirects, CSRF, strict secure cookies, logout and cross-owner denial through that edge. Set service restart and cgroup limits. Protect SQLite, sidecars, logs, backups and lock directory from other users. Schedule `python manage.py clearsessions` and a reviewed retention policy; back up via SQLite's online backup API and test restoration offline. On rollback stop web/worker, restore the matching backup and code, then recheck migrations.

**Before customer work:** implement the OS/runner separation in SECURITY.md. Enforce and test [egress restrictions](security/SECURITY_DEPLOYMENT.md) with IPv4 and IPv6 and an authorized staging target. Record results outside this repository. Only then use `python manage.py permit studio "$SITE"` after verifying ownership. `python manage.py scanworker --once` dispatches at most one queued job; do not run alongside another worker. Jobs stuck running are marked interrupted at startup. Use `python manage.py changepassword studio` for operator-assisted reset. Do not pass passwords on the command line.

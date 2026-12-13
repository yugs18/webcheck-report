# Configuration reference

Django reads process environment only. `.env` is read by Compose for substitution, not automatically by Python. Never commit it, paste resolved configuration publicly, or use local settings on a remote host.

|Variable|Scope and policy|
|---|---|
|WEBCHECK_LOCAL|Only `1` enables local SQLite/loopback hosts/insecure HTTP cookies/file email. Unset elsewhere. DEBUG stays off.|
|WEBCHECK_SECRET|Required secret, persistent random 50+ characters. Local setup uses .dev-key if not provided.|
|WEBCHECK_HOST|Required outside local: one external TLS DNS name, no port or wildcard.|
|WEBCHECK_DB|Optional local SQLite path; default agency.sqlite3. Never place in static roots.|
|PGDATABASE|Required outside local; selects PostgreSQL even locally. Compose sets webcheck.|
|PGHOST, PGPORT, PGUSER, PGPASSWORD|DB host/socket, 5432 default, DB login and secret password. Compose requires password. Use libpq TLS verification for remote DBs.|
|PGADMIN_PASSWORD|Required independent Compose initialization secret, DB only.|
|WEBCHECK_RUNNER|Required nonlocal Unix socket path /ipc/review.sock.|
|WEBCHECK_TRUST_EDGE|1 only behind private proxy that overwrites scheme. Compose sets this.|
|WEBCHECK_FILTERED_NETWORK|Required release override: operator-provisioned external scanner network.|
|WEBCHECK_SIGNUP, WEBCHECK_SHARING|Optional independent 1 switches, default off. Invitations still require operator/owner.|
|SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, SMTP_FROM|Optional hosting parameters, STARTTLS/587. Supply for registration, invites, resets and notifications. Password sensitive. Local file backend unless Django testing.|
|WC_EVIDENCE|Optional browser test output folder. Use a private disposable directory.|
|ARCHIVE, RESTORE_DB|Only for restore: trusted dump path, new restore_ name.|

Production configuration must be supplied to both web and dispatcher. Do not put application secrets into scanner service. Rotate secrets with coordinated restarts and invalidate outstanding sessions, access codes and pending challenges as needed.

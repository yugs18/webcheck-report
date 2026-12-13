# Troubleshooting

- `read -r -p 'URL: ' SITE` waits for input. Put the URL in the answer, not the prompt. Hosted worker will not scan localhost. See LOCAL_DEVELOPMENT.md.
- Steady `scanworker` with no output usually means idle. `--once` exits after one pass. Check `/ready/`, correct DB, approval and lease. If restarted, a stale running job is interrupted after 60 seconds. Submit a new review deliberately; no automatic replay.
- A blocked redirect or missing HTML does not establish downtime. Confirm canonical hostname and serve identity HTML. Compare HTTP and HTTPS separately. Never disable certificate validation.
- A 403 suggests CSRF/session or origin mismatch. Verify TLS, host and proxy. A 404 can also mean denied scope. A 429 means retry later. Keep logs private, correlate job IDs rather than URLs.
- Email not received: inspect local private/mail or provider and sender verification. Use the original browser to confirm signup. Password reset requires an active account with a usable email. Public signup disabled by default.

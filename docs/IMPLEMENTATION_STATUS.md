# V2 scope and continuation checklist

|Area|Status|Evidence or next action|
|---|---|---|
|3.14 baseline, uv lock, setup, Django, CLI|Implemented and tested|3.14.11; no-input bootstrap, tests, isolated Gunicorn. Secondary matrix requires remote CI.|
|PostgreSQL and recovery|Implemented and tested|Concurrent quota and claims, fixture transfer and fresh restore. Repeat against staging volumes.|
|Queue|Partially implemented|Admission locks, usage, cooldown, snapshots, 10 queued per agency, global serial lease, heartbeat, queued cancellation. Add process cancellation, aggregate depth cap, retries/dead-letter controls, more concurrency cases and shutdown drills.|
|Runtime separation|Implemented but not fully verified|Unix relay tests and Compose config. Build images and validate sandbox plus deployment-specific firewall before any pilot.|
|Developer workflow|Implemented and tested|Offline HTML only. Dashboard import deferred to avoid mixing evidence.|
|Portal|Partially implemented|Responsive navigation, search, latest score, reports, polling and controls. Add richer charts, status filters, high-priority aggregates, inactive-tab polling and more accessible page-specific errors.|
|Accounts|Partially implemented|Provision, opt-in signup/email confirmation, invitation flow, password views, owner deletion/export, roles. Add MFA, existing-account invitations, ownership transfer, signup recovery and profile editor.|
|TXT authorization|Implemented and tested|Exact agency/host, expiry, regeneration/revocation, test resolver. No live DNS verification, automated change-of-owner checks or permanent audit trail.|
|Assessment/scoring|Partially implemented|Versioned 95-point grade, two evidence groups, timings, TLS and document observations. Category weights, detailed browser interpretation and richer quality recommendations deferred.|
|Reports|Partially implemented|Historical brand snapshot, web comparisons, two PDFs, JSON, CSV. Add multilingual fonts, richer client fields, category charts and PDF comparisons.|
|Alerts/scheduling|Partially implemented|UTC frequencies, integrated worker, opt-in completion notices tested via local outbox. Need real SMTP, timezones, retries, thresholds and delivery status.|
|Sharing|Partially implemented|Opt-in fragment links, digest, fixed 48h expiry, PDF toggle, counts and revocation. Add custom expiry and password option.|
|Commerce|Partially implemented|Manual plan assignment, trial, suspension, quotas and ledger. No gateway, subscription reconciliation, feature-specific tier limits or invoices.|
|Privacy and ops|Partially implemented|Cleanup preview, owner deletion/export, logs and health. Add inactive-account handling, legal pages, structured private metrics and error monitoring.|
|CI and release|Implemented but not fully verified|Local gates; remote CI, real production infrastructure, public assessment and load testing outstanding.|

Order: remediate remote exposure → build and inspect images → prove isolated staging paths → test SMTP/operations and account controls → independent review → limited pilot → expand product features. See RELEASE_CHECKLIST.md. No provider credentials required for local tests.

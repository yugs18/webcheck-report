# Release gates • development only

Passed locally: 3.14 wheel install, migration checks, SQLite and PostgreSQL tests, authorization/SSRF regression, fixture TLS, CLI, report exports, queue tests, local Gunicorn, isolated migration/restore, Compose syntax. See accompanying evidence and [status](IMPLEMENTATION_STATUS.md).

1. High: investigate previously committed remote SQLite exposure; revoke sessions, reset credentials and remove artifacts under a reviewed remediation plan. No customer data in this release.
2. High: run clean Docker builds, image scan, actual scanner sandbox, cgroups, volume permissions, DNS, external dual-stack egress ACL and ingress TLS staging tests. Keep signup and sharing off pending review.
3. High: verify trustworthy proxy boundary, key storage, public domain/sender and independent security review before customers.
4. Medium: run remote CI, load, concurrency and failure drills, backup restoration of representative sanitized data, legal review, operational monitoring and retention. W005/W021 remain optional HSTS decisions pending validation of all subdomains.
5. Low: replace test certificates before expiry and review PDF character coverage. No production launch based on unit tests alone.

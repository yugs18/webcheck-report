# Changelog

Changes to WebCheck Report are recorded here.

## [1.0.0] - Unreleased

First stable release baseline.

- Provide a single-target command-line assessment with bounded checks for
  availability, DNS, redirects, HTTPS/TLS, security headers, cookies, and
  selected HTML configuration.
- Enforce URL and destination policy, validate redirect destinations, pin
  network connections to approved addresses, verify TLS certificates, and
  bound requests, response headers, HTML samples, and assessment time.
- Generate self-contained HTML, versioned JSON, PDF, and SARIF 2.1.0 reports.
  Validate the JSON and SARIF output contracts against their checked-in
  schemas and write reports through atomic replacement.
- Include local HTTP/TLS regression tests, property-based tests, CLI smoke
  checks, and a Linux CI matrix targeting Python 3.12, 3.13, and 3.14.
- Keep the Pillow dependency advisory visible: the locked transitive
  dependency is affected by CVE-2026-137940, and the upstream advisory lists
  no patched release as of 2026-12-25.

This entry records the prepared package baseline. No distribution has been
published from this workspace.

# Security Policy

## Reporting a vulnerability

Please report security issues in WebCheck Report privately via GitHub
security advisories on the repository, or by contacting the maintainers
through their GitHub profile. Do not open a public issue for vulnerabilities.

## Supported versions

Only the latest revision on the default branch receives security fixes.

## Security model

WebCheck Report is a passive assessment CLI. Its guarantees are:

- **Authorization first.** Assess only sites you own or are explicitly
  authorized to test. The tool prints this expectation in `--help` and in
  every report's limitations.
- **Target policy.** Public addresses are required by default. Loopback
  targets need the explicit `--allow-local` flag. Private (RFC 1918),
  link-local, and cloud metadata addresses are blocked even with the flag.
  Every redirect hop is re-validated, connections are pinned to the approved
  peer, and DNS rebinding cannot bypass the check.
- **No intrusive activity.** No exploitation, brute force, credential or
  form attacks, directory discovery, port scanning, or crawling beyond the
  single requested URL plus well-known auxiliary files.
- **TLS never disabled.** Certificate verification is always on; there is
  no flag to turn it off.
- **Data minimization.** Cookie values, credentials, and authorization
  headers are never stored or displayed; evidence is reduced to names,
  attributes, and sizes. Reports contain only assessment data.
- **Bounded requests.** Time budget, response-size cap, redirect limit,
  and safe HTML parsing apply to every response.
- **No unsafe shell.** User input never reaches a shell; only stdlib
  parsing and a small pinned dependency set (dnspython, idna, reportlab)
  are used.

## Environment variables

| Variable | Effect |
| --- | --- |
| `WEBCHECK_HTTP_PROXY` | Outbound HTTP(S) proxy for assessments |
| `WEBCHECK_NO_PROXY` | Comma-separated hosts excluded from the proxy |
| `http_proxy` / `https_proxy` / `all_proxy` / `no_proxy` | Standard fallbacks; documented as security-sensitive because they can influence where traffic goes |

## Known limitations

A clean report is not a certification. Coverage is one URL, one vantage
point, one moment. See the "Assessment limitations" section of any generated
report for the exact wording.

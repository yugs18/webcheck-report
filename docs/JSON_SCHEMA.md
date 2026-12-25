# JSON report schema

JSON output is UTF-8, indented JSON with a trailing newline. Its version
identifier is `webcheck-report/1.0`. The machine-readable schema is
[`schemas/webcheck-report-1.0.schema.json`](../schemas/webcheck-report-1.0.schema.json)
and uses JSON Schema Draft 2020-12.

The writer serializes the scanner report and adds a `tool` object containing
the package name and installed version. The top-level fields below are
required in serialized reports. Most objects allow additional properties so
additive fields can be introduced compatibly; `summary` has exactly the four
state counters shown.

## Top-level fields

| Field | Type | Nullable | Meaning |
| --- | --- | --- | --- |
| `schema` | string, constant | no | `webcheck-report/1.0`. |
| `tool` | object | no | `name` is `WebCheck Report`; `version` is the installed package version or `0+unknown` for an uninstalled source tree. |
| `url` | string | no | Normalized initial target URL. |
| `utc` | date-time string | no | Report start time in UTC, serialized with an explicit UTC offset. |
| `final` | string | no | URL of the last main-request hop recorded. |
| `mode` | `public` or `loopback` | no | Destination policy used for the initial target. |
| `coverage` | integer: `0`, `50`, or `100` | no | Scanner's bounded HTML coverage value. See [SCORING.md](SCORING.md). |
| `complete` | boolean | no | True only when the HTML-head availability condition was met and the sample was not truncated. |
| `observations` | object of non-negative integer counts | no | Static HTML indicators such as `h1`, `images`, `missing_alt`, `icons`, and `http_sources`. Keys appear only when observed. |
| `dns` | object | no | DNS summary described below. `seconds` may be null when no timing was recorded. |
| `chain` | array of objects | no | Main request and redirect history; each item has a nullable `status`. |
| `score` | integer from 0 through 95, or null | yes | Severity-weighted score, or unrated when Availability did not pass. |
| `findings` | array of finding objects | no | Check results and explanatory text. |
| `summary` | object of four non-negative integers | no | Counts of findings by `pass`, `fail`, `warning`, and `info` state. |
| `limitations` | string | no | Scope notes included by the scanner for this assessment. |

## Nested objects

### DNS summary and records

`dns` requires `mode`, `seconds`, `record_counts`, and `records`.
`mode` is `public` or `loopback`; `seconds` is a non-negative number or
`null`. `record_counts` maps record type names to non-negative integers.
Each `records` item requires:

| Field | Type | Meaning |
| --- | --- | --- |
| `type` | `A`, `AAAA`, or `CNAME` | Observed DNS record type. |
| `name` | string | Record owner name. |
| `ttl` | non-negative integer | Reported TTL in seconds. |
| `value` | string | Address or CNAME target. |

Loopback resolution reports no public DNS records, so its `records` array and
`record_counts` object are empty.

### Redirect-chain entries

Every chain item requires `url`, `status`, `seconds`, and `dns`. `status` is
an HTTP status integer from 200 through 599, or `null` if the request did not
produce a valid response. `seconds` is a non-negative request duration and
`dns` is an array of the DNS records collected for that hop.

The following measurement fields are optional because a request can fail
before each phase is reached: `dns_mode`, `dns_seconds`, `tcp_seconds`,
`tls_seconds`, `request_to_headers_seconds`, `sample_seconds`, `sample_bytes`,
`truncated`, `tls`, and `response`. `sample_bytes` is between 0 and 131072.
`tls` appears only after a verified HTTPS handshake and contains `verified`
(`true`), `issuer`, `valid_from`, `protocol`, `expires`, and `days`.
`response` contains selected string metadata such as content type, content
length, encoding, and cache control; it does not contain the sampled HTML.

### Findings

Every finding has these required string fields:

| Field | Values / meaning |
| --- | --- |
| `id` | Stable lower-case identity, with a suffix for per-hop TLS findings. |
| `title` | Human-readable check name. |
| `category` | Report section such as `Availability`, `TLS`, `Headers`, or `HTML`. |
| `severity` | `Critical`, `High`, `Medium`, `Low`, or `Informational`. |
| `state` | `pass`, `fail`, `warning`, or `info`. |
| `confidence` | `high`, `medium`, or `low`. |
| `description` | What the check concerns. |
| `evidence` | Evidence text. `make_finding()` caps the initial text at 240 characters; per-hop verified-TLS findings append the hop URL and can be longer. |
| `impact` | Potential impact when the condition is unhealthy; may be empty. |
| `remediation` | Suggested action; may be empty. |

Severity and state are separate. For example, an informational observation can
have state `info`, and the score deduction is based on severity rather than
state. Cookie values and the HTML body are not serialized as finding evidence.

## Example

This example is a valid shape for an assessment that could not resolve its
target. The score is null because Availability did not pass.

```json
{
  "schema": "webcheck-report/1.0",
  "tool": {
    "name": "WebCheck Report",
    "version": "1.0.0"
  },
  "url": "https://example.test/",
  "utc": "2026-12-24T12:34:56+00:00",
  "final": "https://example.test/",
  "mode": "public",
  "coverage": 0,
  "complete": false,
  "observations": {},
  "dns": {
    "mode": "public",
    "seconds": 0.014,
    "record_counts": {},
    "records": []
  },
  "chain": [
    {
      "url": "https://example.test/",
      "status": null,
      "seconds": 0.014,
      "dns": [],
      "dns_seconds": 0.014
    }
  ],
  "score": null,
  "findings": [
    {
      "id": "availability",
      "title": "Availability",
      "category": "Availability",
      "severity": "Medium",
      "state": "fail",
      "confidence": "high",
      "description": "A response from one location is not a measure of long-term uptime.",
      "evidence": "DNS resolution or policy failure",
      "impact": "Visitors cannot load the page while this condition persists; the scan location may also be blocked, so confirm from monitoring.",
      "remediation": "Check DNS, certificates, redirect policy and server logs. A blocked scan does not establish downtime."
    }
  ],
  "summary": {
    "pass": 0,
    "fail": 1,
    "warning": 0,
    "info": 0
  },
  "limitations": "Authorized single URL, observed scheme and same-host redirects only. Header heuristics and first 128 KiB of static UTF-8 HTML; no browser, crawl or exploit tests. Not a security certification."
}
```

## Compatibility and validation

The schema validates document shape, types, and enumerated values. It does not
assert that `summary` totals equal the finding count or recompute `score` from
`findings`; those relationships are produced by the scanner's implementation.
Schema tests create success and failure reports through `assess()`, serialize
them with the JSON renderer's `document()` function, and validate them against
the schema definition.

## SARIF 2.1.0 output

Use `webcheck scan https://example.com --format sarif --output report.sarif`.
Without `--output`, the CLI writes
`reports/<host>-report.sarif`. The output is a SARIF 2.1.0 log with one run.
Its `$schema` points to the OASIS 2.1.0 Errata 01 schema, vendored at
[`schemas/sarif-schema-2.1.0.json`](../schemas/sarif-schema-2.1.0.json). The
vendored file's SHA-256 is
`c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e`; tests
verify that digest before validating output. The test-only `jsonschema`
validator is resolved by the committed `uv.lock` and uses the schema's
Draft-04 dialect.

### Tool and rules

`runs[0].tool.driver` contains the name `WebCheck Report`, the installed
project version, the project information URI, and the rule descriptors. A
rule ID is `webcheck/<slug>-<digest>`: the slug is the lowercase ASCII
alphanumeric form of the finding title, and the digest is the first 12
hexadecimal characters of SHA-256 over the original UTF-8 title. This keeps
IDs stable across scans and separates titles that normalize to the same slug.
Per-hop finding ID suffixes do not create separate rules, so multiple
`Verified TLS` results share one descriptor. Rule descriptors are unique and
sorted by rule ID; results reference them with both `ruleId` and `ruleIndex`.

### Result mapping

Each WebCheck finding becomes one SARIF result. The `level` mapping is based
on the existing WebCheck severity, without changing scoring:

| WebCheck severity | SARIF `level` |
| --- | --- |
| Critical | `error` |
| High | `error` |
| Medium | `warning` |
| Low | `note` |
| Informational | `note` |

WebCheck state is represented separately as SARIF `kind`: `pass` → `pass`,
`fail` → `fail`, `warning` → `review`, and `info` → `informational`. The
result message is the finding evidence, falling back to its description and
then title. Rule metadata carries the title and description; remediation is
stored as rule help. The result's `properties.webcheck` preserves the finding
ID, category, original severity, state, confidence, description, evidence,
impact, and remediation when those fields are present. Missing optional text
fields are omitted. The scan URL appears as `analysisTarget`.

### GitHub Code Scanning

The file is valid SARIF for standards-aware viewers and CI systems. To try a
GitHub upload, generate the file in a workflow, grant the upload job
`security-events: write` (and `contents: read` if it checks out the repository),
then pass the report path as `sarif_file` to GitHub's
[`upload-sarif` action](https://github.com/github/codeql-action/tree/main/upload-sarif).
Pin that action to a reviewed full commit SHA. Follow GitHub's current
[SARIF upload instructions](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file).
Private and internal repositories also need GitHub Code Security enabled.

WebCheck assesses a remote website and does not identify a source file or
line in the checked-out repository. It therefore emits `analysisTarget` but
no `locations`. GitHub documents that a source location is required for a
Code Scanning result to display as an alert, so this export does not provide
file-anchored Code Scanning alerts or line-level navigation. Use a SARIF
viewer or an integration that accepts locationless remote-assessment results
for the complete output.

# Architecture

WebCheck Report is a command-line assessment tool. Its design keeps URL and
destination policy in one network module, runs checks over a single bounded
response, and passes a plain report dictionary to the output renderers.

## Module map

| Module | Responsibility |
| --- | --- |
| `webcheck/cli.py` | Parses `scan` options, validates the requested target, calls the scanner, writes the selected report, and prints a summary. |
| `webcheck/network.py` | URL grammar and destination policy, DNS resolution, pinned TCP/TLS connections, HTTP response parsing, deadline enforcement, and bounded HTML sampling. |
| `webcheck/scanner.py` | Orchestrates the main request, redirects, findings, same-origin auxiliary probes, coverage, and report assembly. |
| `webcheck/models.py` | Finding fields and taxonomy, report schema identifier, severity deductions, scoring, and safe error text. |
| `webcheck/checks/availability.py` | Availability, plaintext transport, and measured performance findings. |
| `webcheck/checks/tls.py` | Verified certificate and HTTP-to-HTTPS upgrade findings. |
| `webcheck/checks/headers.py` | Quality heuristics for six governed headers and observations for COOP, CORP, COEP, server banners, and CORS. |
| `webcheck/checks/cookies.py` | Parses each `Set-Cookie` header and reports attribute results without putting cookie values in findings. |
| `webcheck/checks/html.py` | Parses the sampled HTML without a browser and creates metadata, heading, and mixed-content findings. |
| `webcheck/checks/dns.py` | Builds the report's DNS summary from resolver evidence. |
| `webcheck/reports/` | Renders the report as standalone HTML, versioned JSON, PDF, or SARIF 2.1.0; writes outputs via a same-directory temporary file and replacement. |
| `webcheck/reports/sarif.py` | Maps findings to stable SARIF rule descriptors and results while preserving severity, state, and report context. |
| `webcheck/__main__.py` | Makes `python -m webcheck` use the same CLI entry point. |

## Architecture diagram

```mermaid
flowchart LR
    Operator --> CLI["cli.py: arguments and policy gate"]
    CLI --> Scanner["scanner.py: assessment orchestration"]
    Scanner --> Network["network.py: policy, DNS, pinned HTTP(S)"]
    Network --> Target["Authorized target"]
    Network --> Probe["Probe: response evidence and sample"]
    Scanner --> Checks["checks/: findings"]
    Probe --> Checks
    Checks --> Models["models.py: findings and score"]
    Models --> Scanner
    Scanner --> ReportData["Report dictionary"]
    ReportData --> Renderers["reports/: HTML, JSON, PDF, SARIF 2.1.0"]
    Renderers --> File["Atomic report file"]
    CLI --> Summary["Terminal summary and exit code"]
```

## Data flow

```mermaid
flowchart TD
    Input["URL and CLI options"] --> Validate["Validate URL grammar and target policy"]
    Validate --> Deadline["Start assessment deadline"]
    Deadline --> Resolve["Resolve hostname under public or loopback policy"]
    Resolve --> Pin["Choose an approved address and pin the socket"]
    Pin --> Request["GET request over HTTP or verified TLS"]
    Request --> Response["Status and bounded response headers"]
    Response --> Redirect{"Allowed redirect?"}
    Redirect -->|yes| Revalidate["Revalidate redirect target"]
    Revalidate --> Resolve
    Redirect -->|no or final response| Inspect["Validate headers; sample eligible HTML"]
    Inspect --> Check["Run applicable checks and auxiliary probes"]
    Check --> Findings["Findings, observations, score and limitations"]
    Findings --> Serialize["Render HTML, JSON, PDF, or SARIF 2.1.0"]
    Serialize --> Output["Write report and print summary"]
```

## Assessment lifecycle

1. The CLI accepts `webcheck scan URL` plus a format, output path, optional
   `--allow-local`, and an overall timeout (20 seconds by default). It rejects
   invalid URL syntax, policy violations, and CLI timeouts outside 5–120
   seconds before scanning.
2. `assess()` validates its timeout, normalizes the initial URL through
   `target()`, and sets one monotonic deadline for the assessment. The Python
   API accepts positive finite timeouts through 300 seconds; the CLI applies
   its narrower 5–120 second range.
3. For each main request, the scanner creates a `Probe` carrying the public or
   loopback policy and calls `check_url()` with at most eight seconds and no
   more than the remaining assessment time.
4. The network layer resolves and validates the destination, connects directly
   to one approved address tuple, sends one GET request, and returns response
   status and headers. It does not follow redirects.
5. The scanner handles only 301, 302, 303, 307, and 308 as redirect hops. Each
   destination is normalized and revalidated. Public redirects must retain the
   initial hostname; HTTPS-to-HTTP downgrades and cross-host redirects are
   blocked. Local redirects must remain on the exact initial origin. The
   chain is limited to five requests and all hops share the original deadline.
6. On a final 2xx response, the scanner runs the page, header, cookie,
   transport, and performance checks that have usable evidence. It probes
   `/robots.txt`, `/sitemap.xml`, and `/favicon.ico` on the same origin when
   enough time remains; these auxiliary requests do not follow redirects.
7. The scanner assembles the report dictionary. The selected renderer
   serializes that same data. The CLI prints a human summary and returns its
   status code.

Non-2xx responses and request failures still produce an availability finding
and request history. Page, cookie, and security-header findings are skipped
when the main response did not succeed. A TLS finding is added for each
verified HTTPS hop.

## Network and security boundaries

`target()` applies structural URL rules before I/O. Public targets use
standard HTTP(S) ports and reject unsafe or local addresses. Loopback is
available only through explicit `--allow-local`; that mode accepts `localhost`,
`127.0.0.0/8`, and `::1`, validates that every resolved `localhost` address is
loopback, and enforces exact-origin redirects. Private LAN, link-local, and
metadata-service destinations are not opened by the local option.

Scanner requests use `Probe.resolve()`. For public hostnames it uses
dnspython to collect A, AAAA, and CNAME evidence without resolver-cache reuse,
rejects unsafe address answers, and converts approved results to connection
tuples. Loopback hostnames use a bounded system resolver and reject any
non-loopback answer. Address literals do not require DNS. `check_url()` also
has a public resolution path for direct callers without a `Probe`.

`PinnedHTTPConnection` and `PinnedHTTPSConnection` connect to the selected
address tuple directly; the request does not consult environment proxy
settings. HTTPS uses the default certificate-verifying context and the
original hostname for SNI and certificate-name checks. TCP connect, TLS
negotiation, HTTP writes, response-header reads, and sampled body reads all
consume the same per-request deadline. The scanner passes each hop only the
remaining assessment budget. Header parsing has a 32 KiB limit, and eligible
HTML sampling reads at most `LIMIT + 1` bytes where `LIMIT` is 128 KiB.

The main response body is sampled only for HTTP 200 HTML responses with
identity content encoding. Other bodies are not read for page analysis. HTML
is parsed with `HTMLParser`; no browser is launched and discovered URLs are
not crawled. Findings contain bounded evidence strings, not the HTML body.
Cookie header values are handled in memory for attribute parsing, but cookie
values are not included in report output.

DNS and transport exceptions are normalized by the network layer. Scanner
errors pass through `safe_error()` before they are included in report text, so
raw exception messages and local details are not copied verbatim. Policy
failures encountered after the assessment starts are summarized in the
Availability finding. Initial URL or policy rejection in the CLI returns an
argument/policy error and sends no request.

## Checks and report generation

The checks return `Finding` objects via `make_finding()`. The shared model
provides their category, description, impact, and severity defaults. Header
quality heuristics can report weak, missing, or misconfigured values. COOP,
CORP, COEP, server disclosure, and CORS are evidence observations and are
informational. The HTML checks cover title, description, language, viewport,
canonical URL, robots directives, heading structure, and plain-HTTP resource
references on HTTPS pages.

The score is computed from all findings only when the Availability finding is
`pass`. Its exact deductions and the meaning of coverage are documented in
[SCORING.md](SCORING.md). The JSON document is versioned as
`webcheck-report/1.0`; field details are in [JSON_SCHEMA.md](JSON_SCHEMA.md)
and the machine-readable definition is
[`schemas/webcheck-report-1.0.schema.json`](../schemas/webcheck-report-1.0.schema.json).

HTML output is a self-contained escaped document; PDF output contains literal
text; JSON output adds the tool name and package version. SARIF output has one
run, stable title-derived rule descriptors, per-finding severity and state,
and the scanned URL as its `analysisTarget`. It preserves finding context in
SARIF message, rule, and WebCheck property-bag fields. It does not assign
remote website findings to fabricated repository source locations.

All four formats are rendered before writing and replaced atomically, so a
failed replacement does not truncate a previous report. SARIF rule identity,
severity mapping, schema provenance, and GitHub Code Scanning limits are
documented in [JSON_SCHEMA.md](JSON_SCHEMA.md).

## Trust assumptions and limitations

The operator is responsible for authorization. The tool assesses one URL and
its policy-approved redirect chain from one machine and one point in time. It
does not establish long-term uptime, inspect browser behavior, test
authentication, submit forms, exploit vulnerabilities, brute-force, scan
ports, or crawl the site. Header and HTML checks are heuristics and the report
is not a security certification. See [SECURITY.md](../SECURITY.md) for the
project's security policy.

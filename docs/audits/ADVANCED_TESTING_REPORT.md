# Advanced Testing & Reliability Audit

**Execution date:** 2026-12-25 UTC

**Branch:** `feat/sarif-2.1.0` (already a separate local feature branch; no push or merge performed)

**Base checkout:** `963c62bcb56b0e2b5cf7f797e4c977f1b02393f1`

**Runtime:** CPython 3.14.4 on Linux

## Summary

Added bounded Hypothesis coverage for URL normalization, address helpers, HTTP response/header handling, cookies, HTML parsing, and report serialization. All generated tests are deterministic (`derandomize=True`), capped by example and input-size limits, and make no network calls. The existing unittest discovery command automatically runs them in the existing Python 3.12/3.13/3.14 CI matrix.

The baseline on this feature branch was **184 passing tests**. The final suite has **199 passing tests**, with **0 failures, 0 errors, and 0 skips**. Final coverage is **92%** (80% project threshold). No new functional defect was found by the property/fuzz cases. One formatting failure already present in `webcheck/reports/html.py` was corrected.

The requested passive live checks completed for five targets. `https://badssl.com/` timed out before WebCheck completed TLS negotiation; it is recorded as **INCONCLUSIVE** and was not retried. TLS invalid-certificate cases were covered by the local certificate fixtures in the test suite; no unlisted BadSSL subdomains were contacted.

## Testing Methodology

- Reviewed existing URL, DNS, HTTP, redirect, cookie, HTML, JSON, HTML/PDF/SARIF, CLI and local TLS tests before adding coverage.
- Used Hypothesis strategies over bounded text, byte strings, IP address objects, URL component combinations, header pairs, cookie attributes and finding lists.
- Property settings use `max_examples=48` (16 for report rendering), `deadline=None`, and `derandomize=True`. Individual inputs are capped (up to 40,000 bytes for header-reader boundary checks; 2,048 characters for HTML; 80 findings for generated report collections).
- All property tests exercise pure functions or in-memory `HTTPResponse` objects. They do not open sockets or make external requests.
- The ordinary `unittest discover -s tests` command runs the properties along with all existing tests. CI retains its existing 3.12/3.13/3.14 matrix and coverage threshold; no extra job was added.
- Live tests used the actual CLI, one scan per listed URL, `--timeout 15`, and JSON as the captured assessment. HTML, PDF and SARIF were rendered locally from that same JSON result, avoiding additional requests to the public targets.

## New Test Categories

Added `tests/test_properties.py` with 14 deterministic property/fuzz methods covering:

1. Arbitrary text passed through `validate_url()` and `target()` without unexpected exceptions; accepted normalized URLs must be idempotent.
2. HTTP/HTTPS/unsupported schemes, Unicode/IDNA names, IPv4/IPv6 literals, ports, malformed authorities, and generated path characters.
3. IPv4/IPv6 public and loopback policy helpers, plus arbitrary hostname normalization.
4. Header-reader byte limits with arbitrary bytes, including inputs larger than the 32 KiB header budget.
5. Raw and structured HTTP response/header parsing, including duplicate fields, unusual whitespace, invalid status values, content-length/transfer-encoding combinations and malformed bytes.
6. Cookie value redaction, attribute ordering, missing/duplicate attributes, and invalid SameSite values.
7. HTML indicator parsing against arbitrary bounded text.
8. Security-header quality classifiers against arbitrary bounded values.
9. Unicode/special text and empty/large finding collections through JSON, HTML, PDF and SARIF renderers, with JSON/SARIF parse round trips and deterministic output checks.

Existing tests already cover DNS A/AAAA/CNAME/TTL/multiple-answer behavior, mixed unsafe addresses, DNS rebinding, socket pinning, redirect constraints, certificate validation, report replacement, and scanner timeouts. The new tests build on that coverage rather than reproducing every example test.

## Automated Testing Results

| Check | Result |
| --- | --- |
| Baseline suite before advanced tests | 184 passed, 0 failed, 0 errors, 0 skipped (11.200 s) |
| Property-only suite | 14 passed (0.445 s) |
| Repeated localhost scan regression | 1 passed (three scans against one controlled server) |
| Final full suite with coverage | 199 passed, 0 failed, 0 errors, 0 skipped (15.497 s) |
| Final statement coverage | 92% (1,572 statements; 1,444 covered) |
| Coverage threshold | Passed; configured threshold is 80% |
| Ruff lint | Passed |
| Ruff format check | Passed; 27 files already formatted |
| Mypy | Passed; 19 source files, no issues |
| Bandit | Passed |
| Secret scan | Passed; no unexpected matches |
| Locked test environment sync | Passed; Hypothesis installed as test-group dependency |
| Strict pip-audit | **Known failure:** Pillow 13.0.0 / CVE-2026-137940; upstream advisory lists no patched version |

Coverage is 92% on the final tree. A baseline coverage run was not captured before adding these tests, so a numeric coverage delta is not claimed. The suite count increased by 15 tests: 14 property methods and one repeated-scan regression.

## Defects Discovered and Fixed

No parser or report correctness defect was discovered by the new Hypothesis runs. No failing generated input needed to be saved as a new regression fixture. The fixed `derandomize=True` settings make generated examples reproducible; any future failing example should be promoted to a specific regression case.

| ID | Severity | Component | Evidence / reproduction | Impact | Status |
| --- | --- | --- | --- | --- | --- |
| ADV-001 | Low | `webcheck/reports/html.py` formatting | Repository-wide `ruff format --target-version py312 --check` reported one generator expression needing formatting. | The repository’s format gate would fail despite no runtime defect. | **Fixed:** one-line formatter change; full format check passes. |

No production behavior changes were needed for property test findings. Existing deadline, cookie parsing and atomic-report-write fixes on this feature branch remained intact and their regression coverage passed.

## Reliability and Performance Observations

- The property suite ran in roughly 0.4 seconds; total suite time was 15.497 seconds in the final covered run.
- Fuzz inputs are bounded and local. The 40 KiB header case is deliberately larger than the parser’s 32 KiB cap, not an unbounded stress test.
- Existing tests exercise cleanup after network and persistence failures, including atomic temporary-file cleanup, plus repeated report replacement. The final suite passed these cases.
- No performance regression was observed from the properties. No benchmark claim is made; the tests are correctness checks, not a throughput benchmark.
- Live request count was limited to one assessment per exact target URL. WebCheck’s normal same-origin robots/sitemap/favicon probes ran where the main response succeeded and the assessment budget allowed. The `httpbin.org` root and its separately requested redirect endpoint are distinct listed targets.

## Live Website Testing Results

All live assessments below were run on **2026-12-25 UTC** with the actual CLI and a 15-second assessment timeout. HTTP status and redirect chains are from the saved WebCheck response data. DNS counts are records captured by WebCheck during each assessment, not a claim of a complete or persistent DNS inventory. TLS refers only to WebCheck’s verified handshake on the observed chain.

| Target | DNS | Connection | TLS | HTTP / redirects | Reports | Result |
| --- | --- | --- | --- | --- | --- | --- |
| [example.com](https://example.com/) | A: 2, AAAA: 2 | Connected | Verified, TLS 1.3 | 200; final URL unchanged | JSON, HTML, PDF and SARIF valid | **PASS** |
| [httpbin.org](https://httpbin.org/) | A: 3, AAAA: 3 | Connected | Verified, TLS 1.3 | 200; final URL unchanged | JSON, HTML, PDF and SARIF valid | **PASS** |
| [badssl.com](https://badssl.com/) | A: 1 | No completed response before budget expired | No completed TLS result | No HTTP status; `Time budget exceeded` | JSON, HTML, PDF and SARIF valid, reporting the incomplete scan | **INCONCLUSIVE** |
| [httpbin.org/redirect/2](https://httpbin.org/redirect/2) | A: 3, AAAA: 3 | Connected | Verified, TLS 1.3 on all three hops | 302 → 302 → 200; final URL `https://httpbin.org/get` | JSON, HTML, PDF and SARIF valid | **PASS** |
| [demo.owasp-juice.shop](https://demo.owasp-juice.shop/) | A: 1, AAAA: 1 | Connected | Verified, TLS 1.3 | 200; final URL unchanged | JSON, HTML, PDF and SARIF valid | **PASS** |
| [www.cloudflare.com](https://www.cloudflare.com/) | A: 2, AAAA: 2 | Connected | Verified, TLS 1.3 | 200; final URL unchanged | JSON, HTML, PDF and SARIF valid | **PASS** |

Example observed finding evidence: Cloudflare returned a passing HSTS observation and a weak CSP heuristic; the cookie finding summarized five cookies and their observed attribute counts. `example.com` returned missing-header findings. These are configuration observations from one response, not proof of a vulnerability. The httpbin redirect report recorded all three statuses and the final URL. The `badssl.com` result contains no TLS finding because the handshake did not complete; it is not recorded as a certificate failure.

### Exact CLI Commands

Each command was executed once; output JSON was saved under `/tmp/webcheck-live/`.

```text
.venv/bin/python -m webcheck scan https://example.com --format json --timeout 15 --output /tmp/webcheck-live/example.com.json
.venv/bin/python -m webcheck scan https://httpbin.org --format json --timeout 15 --output /tmp/webcheck-live/httpbin-root.json
.venv/bin/python -m webcheck scan https://badssl.com --format json --timeout 15 --output /tmp/webcheck-live/badssl.json
.venv/bin/python -m webcheck scan https://httpbin.org/redirect/2 --format json --timeout 15 --output /tmp/webcheck-live/httpbin-redirect.json
.venv/bin/python -m webcheck scan https://demo.owasp-juice.shop --format json --timeout 15 --output /tmp/webcheck-live/juice-shop.json
.venv/bin/python -m webcheck scan https://www.cloudflare.com --format json --timeout 15 --output /tmp/webcheck-live/cloudflare.json
```

HTML, PDF and SARIF files were generated from each saved JSON report with the report renderers, without further target requests. JSON documents validated against `schemas/webcheck-report-1.0.schema.json`; SARIF documents validated against the vendored SARIF 2.1.0 schema; HTML was parsed locally; PDFs opened successfully with `pypdf` (1–5 pages depending on finding count).

### TLS Failure Cases

The live `badssl.com` root did not complete a handshake. No other BadSSL URL was requested because those subdomains were not among the exact authorized targets. Expired, wrong-host and untrusted certificate behavior was exercised by the controlled local test fixtures in `tests/test_network.py`; those cases passed in the full suite.

## Remaining Testing Gaps

- No property/fuzz strategy can prove parser correctness for every input; current campaigns are bounded and deterministic.
- No live certificate-failure subdomain was tested; local synthetic certificate tests are the controlled evidence.
- `badssl.com` root was inconclusive at the configured timeout and was not retried.
- Only Python 3.14.4 was run locally. The existing CI matrix includes Python 3.12 and 3.13, but no remote Actions run was initiated from this audit.
- The strict dependency audit remains red for Pillow 13.0.0 / CVE-2026-137940. The described vulnerable ImageMath operation is not used by WebCheck, and the upstream advisory currently lists no patched release. Recheck once upstream publishes one.
- No exhaustive malformed-PDF parser fuzzing or long-running multi-process load test was performed; these are outside the current small CLI’s bounded test scope.

## CI Integration

Hypothesis is declared as `hypothesis>=6.100,<7` in the **test-only** dependency group and locked at 6.179.0 in `uv.lock`; runtime dependencies are unchanged. The current CI matrix and `scripts/verify.sh` both use unittest discovery over `tests`, so `tests/test_properties.py` is included in coverage and CI without a separate fuzz job or broader CI timeout.

## Files Modified

### Changes made for this advanced testing task

- `pyproject.toml` — add Hypothesis to the test dependency group only.
- `uv.lock` — lock Hypothesis and its dependency.
- `tests/test_properties.py` — add 14 bounded property/fuzz methods.
- `tests/test_localhost.py` — add a repeated full assessment regression using one controlled local HTTP server.
- `webcheck/reports/html.py` — apply the one-line formatting correction required by the repository gate.
- `ADVANCED_TESTING_REPORT.md` — this report.

### Files already modified or untracked when this task began

These changes were preserved; they are not attributed to this task:

- Modified: `.github/workflows/ci.yml`, `.gitignore`, `README.md`, `SECURITY.md`, `pyproject.toml`, `scripts/check_credentials.py`, `scripts/verify.sh`, `tests/fixtures/README.md`, `tests/test_network.py`, `tests/test_reports.py`, `tests/test_scanner.py`, `uv.lock`, `webcheck/checks/cookies.py`, `webcheck/cli.py`, `webcheck/network.py`, `webcheck/reports/__init__.py`, `webcheck/scanner.py`.
- Untracked: `CONTRIBUTING.md`, `FINAL_PROJECT_AUDIT.md`, `SARIF_IMPLEMENTATION_REPORT.md`, `docs/ARCHITECTURE.md`, `docs/JSON_SCHEMA.md`, `docs/SCORING.md`, `schemas/sarif-schema-2.1.0.json`, `schemas/webcheck-report-1.0.schema.json`, `tests/test_sarif.py`, `webcheck/reports/sarif.py`.

The overlapping files `pyproject.toml` and `uv.lock` already had branch changes before this task; this task only added the test-only Hypothesis requirement and its lock resolution.

## Final Verdict

The advanced property suite is bounded, deterministic, network-free and integrated into the existing test matrix. The final local suite and quality checks pass, and the five successful live assessments produced schema-valid reports in all four supported formats. One live target (`badssl.com`) is inconclusive, not a failure. The known Pillow advisory remains an external dependency issue with no upstream patched release currently listed. No changes were pushed or merged.

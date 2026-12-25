# Final Project Audit — WebCheck Report

**Audit date:** 2026-12-24

**Checkout:** `main` at `963c62b` (`origin/main` tracking ref)

**Python tested:** CPython 3.14.4

**Verdict:** The CLI and its current test suite are working in the audited environment. The project is not fully clear for broad production use: the strict dependency audit reports an unresolved Pillow advisory, and this audit did not run the GitHub Actions matrix or scan an external public target.

## 1. Executive Summary

WebCheck is a passive, single-URL website assessment CLI. It has a clear scope and substantial safety controls: destination allowlisting, loopback opt-in, DNS validation, pinned sockets, verified TLS, bounded redirects, sampled HTML, and escaped HTML report output. It writes HTML, JSON, or PDF findings and provides local-server tests.

The initial working tree already contained uncommitted changes to the network deadline implementation, cookie parsing, and associated tests. I preserved and tested those changes. The full baseline suite passed with 163 tests. I then fixed two additional confirmed issues (invalid direct API timeouts and non-atomic HTML/PDF writes), added regression tests, and reran the suite: **165 passed, 0 failed, 0 errored, 0 skipped**, with **91% total statement coverage**.

Ruff lint and format checks, mypy, Bandit, and the repository’s secret gate passed. `pip-audit` reported one vulnerability in Pillow 13.0.0, a dependency of ReportLab. Upstream currently lists no patched Pillow version. The vulnerable ImageMath operation is not used by this application, which reduces practical reachability, but the dependency audit remains red.

## 2. Project Overview

- **Purpose:** Assess one authorized web URL and produce a portable report.
- **Interface:** Python CLI (`webcheck scan`) and module entry point (`python -m webcheck`).
- **Runtime:** Python `>=3.12.4,<3.15`; this audit ran Python 3.14.4.
- **Runtime dependencies:** dnspython, idna, ReportLab; Pillow is brought in by ReportLab.
- **State:** No database, service process, or required environment configuration.
- **Network behavior:** Direct HTTP(S), explicit address policy, no ambient proxy use, revalidated same-host redirects, and same-origin auxiliary probes.
- **Outputs:** Standalone HTML, versioned JSON, and PDF.

## 3. Audit Scope and Methodology

Reviewed all tracked project code, tests, fixtures, docs, lock/configuration files, CI workflow, and scripts. Reviewed recent commit summaries and the current dirty worktree. Compared the checkout with its local `origin/main` tracking ref and inspected the public repository page.

Ran the documented locked sync, CLI entry points, full unit/integration suite, coverage, Ruff, mypy, Bandit, secret scanning, and strict dependency audit. Tests use local HTTP/TLS servers and mocks; no external target was scanned. The public repository was not fetched or changed. No project changes were made before the baseline suite completed.

The first test attempt under default restrictions could not bind local sockets. Re-running the same tests with permission for their controlled `127.0.0.1` integration servers succeeded. The repository’s own `uv run` invocation initially hit a read-only cache/network issue; the documented `uv sync --frozen` completed using a writable temporary cache.

## 4. Environment and Execution Results

| Check | Result | Evidence / limitation |
| --- | --- | --- |
| Locked environment sync | **Pass** | `uv sync --frozen --python .venv/bin/python` built and installed the project. |
| CLI startup | **Pass** | `python -m webcheck --version` printed `webcheck 3.0.0.dev1`; `--help` printed usage. |
| Real CLI scan and report formats | **Pass** | Local HTTP integration tests exercised HTML, JSON, PDF, output paths, exit codes, and failure handling. |
| Full test suite, baseline | **Pass** | 163 tests, 0 failures/errors/skips. |
| Full test suite, after audit additions | **Pass** | 165 tests, 0 failures/errors/skips, 12.635 seconds. |
| Coverage | **Pass** | 91% overall; project gate is 80%. `webcheck/__main__.py` remains unexercised by coverage. |
| Ruff lint | **Pass** | `ruff check webcheck tests scripts`. |
| Ruff format | **Pass** | `ruff format --target-version py312 --check webcheck tests scripts`. |
| Mypy | **Pass** | 18 source files, no issues. |
| Bandit | **Pass** | `bandit -r webcheck scripts -ll -q`. |
| Secret gate | **Pass** | Pinned test fixture fingerprints matched; no unexpected matches. |
| Strict dependency audit | **Finding** | Pillow 13.0.0 flagged for CVE-2026-137940; upstream advisory currently lists no patched version. |
| CI Python matrix | **Not run** | CI config covers 3.12, 3.13, 3.14; this environment only ran 3.14.4. |
| External public target | **Not tested** | Avoided scanning a third-party target; network-layer public DNS logic was tested with controlled fixtures/mocks. |

## 5. Complete Feature Inventory

| Feature | Status | Verification |
| --- | --- | --- |
| CLI help, version, argument parsing and exit codes | Verified working | CLI tests and direct startup. |
| URL grammar, port, path, fragment and credential restrictions | Verified working | Boundary and rejection tests. |
| Public IPv4/IPv6 address policy | Verified working in controlled tests | Address classes and representation edge cases. No outside target. |
| Explicit loopback opt-in | Verified working | Real local HTTP tests and policy tests. |
| DNS A, AAAA, CNAME evidence and TTL reporting | Verified in tests | Resolver responses are controlled/mocked. |
| DNS cache disabled for evidence resolver | Verified in tests | Resolver cache assertion. |
| Mixed/unsafe DNS answer rejection | Verified in tests | Private answer and rebinding cases fail closed. |
| Bounded system DNS lookup | Verified by code/tests | Fixed worker-slot cap; system resolver itself cannot be forcibly cancelled. |
| Pinned HTTP and HTTPS connections | Verified in tests | Address tuple passed to socket connect; TLS hostname verification retained. |
| TLS certificate trust, expiry and hostname checks | Verified working locally | Synthetic certificates cover trusted, expired, wrong-host and untrusted cases. |
| Redirect policy and hop limit | Verified working | Same-host, downgrade and local-origin restrictions tested. |
| Slow-drip deadline enforcement | Verified working in current tree | Header/body drip tests and redirect-chain budget test. |
| Response/header size limits and HTML sampling | Verified in tests | Malformed headers, invalid length and oversized response cases. |
| Availability, transport, timing and DNS report data | Verified working | Scanner and report tests. |
| Security header heuristics | Verified working as heuristics | Quality-state tests. These are not full browser-effective CSP analysis. |
| Cookie attributes and value redaction | Verified working in current tree | Attribute-looking value tests, malformed attributes, multiple cookie headers, report redaction. |
| HTML metadata, headings and mixed-content references | Verified working | Parser/check tests; no browser rendering. |
| robots.txt, sitemap and favicon auxiliary checks | Verified in scanner tests | Same-origin behavior; requests are bounded and optional. |
| HTML / JSON / PDF generation | Verified working | Parser/content and CLI integration tests. |
| Report persistence | Verified after audit fix | Atomic write behavior and failure preservation tests. |
| Progress/summary output | Verified working | CLI contract tests. |

## 6. Functional Testing Results

The tests cover successful and invalid CLI input, local scan behavior, HTTP statuses, redirects, DNS evidence, TTLs, multiple answers, certificate validation, malformed responses, output formats, report overwrite behavior, and redaction. The current tree also contains focused regressions for deadline enforcement and cookie parsing.

**Verified working:** Local HTTP scan and report generation; TLS acceptance/rejection behavior with test certificates; address policy and pinning logic; cookie and HTML findings; schema and output generation.

**Verified broken before audit fixes:** Direct `assess(..., timeout=0)` could previously skip the request loop and index an empty chain; HTML/PDF writes could truncate an old report if a write failed after opening it.

**Not tested:** A scan against an external public host, cross-platform behavior outside Linux, or the full supported Python matrix.

## 7. Automated Testing Results

| Run | Tests | Passed | Failed | Errors | Skipped |
| --- | ---: | ---: | ---: | ---: | ---: |
| Baseline current worktree | 163 | 163 | 0 | 0 | 0 |
| Final worktree | 165 | 165 | 0 | 0 | 0 |

Coverage is **91% overall**, exceeding the configured 80% threshold. The suite includes real local HTTP/TLS integration cases, so it is not only mock-based. DNS records are mocked to make answers deterministic and avoid public scanning. Remaining coverage gaps include the module entry point and some defensive/error branches.

## 8. Security Audit Findings

| ID | Severity | Component | Description and evidence | Impact / conditions | Remediation | Status |
| --- | --- | --- | --- | --- | --- | --- |
| SEC-001 | Medium | `webcheck/network.py` | The earlier response path set an inactivity timeout once; a slow-drip response could exceed the configured wall-clock budget. The current `_DeadlineReader` and deadline socket facade recompute remaining time during reads. Regression tests cover slow headers, body and redirects. | A target that sends data slowly but regularly could tie up an automated caller. | Keep absolute-deadline behavior and slow-drip regression coverage. | **Fixed in pre-existing worktree changes; verified by final suite.** |
| SEC-002 | Medium | `webcheck/checks/cookies.py`, `webcheck/network.py`, `webcheck/scanner.py` | Earlier cookie checks treated `httponly` and `samesite=...` substrings anywhere in a Set-Cookie value as attributes. Current code parses cookie fields and evaluates each Set-Cookie header independently. Tests cover attribute-like text in names/values and malformed fields. | A server could otherwise get a false “protected” result for cookie attributes. | Keep field-aware parsing, malformed states and value redaction tests. | **Fixed in pre-existing worktree changes; verified by final suite.** |
| SEC-003 | Low | `pyproject.toml` / ReportLab dependency | Strict `pip-audit` reports Pillow 13.0.0 (transitive via ReportLab) for [CVE-2026-137940](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9). The upstream advisory says affected `<=13.0.0` and lists **no patched version**. | The advisory requires image data and use of Pillow ImageMath integer division/modulo. This project does not process uploaded/remote images or call ImageMath, so the described path is not reachable through the current CLI/report code. It remains a vulnerable locked dependency and a failed dependency gate. | Update when a patched version is published and available through the project package index; rerun `pip-audit` and tests. Do not claim resolved now. | **Open; no upstream patched release listed.** |
| SEC-004 | Informational | `.github/workflows/ci.yml` | CI installs `uv` by piping a versioned remote shell script into `sh`; GitHub Actions themselves are pinned by commit. | A compromised installer endpoint or distribution path could affect CI. No compromise is evidenced. | Verify the installer checksum or adopt a pinned action that installs `uv`. | **Open hardening suggestion.** |

No confirmed SSRF bypass, TLS-verification disablement, HTML report injection, or secret leakage was found in the reviewed paths. The project’s public DNS policy and pinned connections materially reduce DNS-rebinding/TOCTOU risk. These conclusions are limited to code review and controlled local tests, not a third-party penetration test.

## 9. Code Quality Assessment

The modules generally have clear responsibilities: checks return findings, the scanner orchestrates, and renderers serialize reports. Type annotations are used broadly. Error sanitization, test fixtures and a single network boundary are useful design choices.

`webcheck/network.py` remains the main maintenance hotspot: it combines URL policy, DNS, socket management, HTTP parsing, deadline machinery and response sampling. It is security-sensitive and well tested, but future changes would benefit from separating those responsibilities while retaining an explicit shared policy boundary. The score model is simple and deterministic, though its severity deductions deserve user-facing documentation. No logging subsystem or environment-based configuration exists; neither is necessary for the current CLI scope.

## 10. Bugs Discovered

| ID | Severity | Description | Reproduction | Fix status |
| --- | --- | --- | --- | --- |
| BUG-001 | Medium | Slow-drip headers/body could outlive the assessment budget. | Serve response bytes at intervals shorter than the socket inactivity timeout; current regression tests reproduce this pattern. | **Fixed before this audit’s edits; verified.** |
| BUG-002 | Medium | Cookie attribute substring checks could treat cookie text as security attributes. | Return a cookie name/value containing `httponly` or `samesite=lax` without actual attributes. | **Fixed before this audit’s edits; verified.** |
| BUG-003 | Low | Direct API calls with timeout zero could later raise `IndexError` from an empty redirect chain. | `assess("https://example.test/", timeout=0)`. | **Fixed during this audit; regression test added.** |
| BUG-004 | Low | HTML/PDF report writes were direct, risking truncation of existing output after a partial write failure. | Simulate failure during destination write. | **Fixed during this audit; failure-preservation tests added.** |

## 11. Bugs Fixed

- `assess()` now uses the network timeout validator before target work, so invalid direct API timeouts fail with `ValueError` instead of an empty-chain crash.
- `reports.write()` now writes to a same-directory temporary file and replaces the destination only after a successful write. Failed replacement cleans up the temporary file and preserves the old report.
- Added regression tests for both changes.
- Existing worktree changes to the HTTP deadline reader and cookie parser were retained and verified, not rewritten in this audit.

## 12. Security Issues Discovered

The only dependency advisory found was SEC-003, the Pillow CVE described above. The strict audit command exited nonzero for this issue. The upstream advisory currently lists no patched Pillow release; an attempted lock upgrade could not resolve the requested patched version from the configured index. No speculative dependency pin was left behind.

## 13. Security Issues Fixed

SEC-001 and SEC-002 were already represented by uncommitted code and regression-test changes when this audit began. The final test suite verified those changes. SEC-003 remains open because there is no published patched version in the advisory at audit time. SEC-004 is supply-chain hardening, not a confirmed exploit.

## 14. Remaining Issues

1. **Pillow advisory:** Keep the dependency audit finding visible; update when a patched release is available and resolvable.
2. **Test matrix:** Only Python 3.14.4 ran locally. The configured 3.12/3.13/3.14 GitHub Actions matrix was not executed from this audit.
3. **External scan behavior:** Public DNS and network behavior were tested with controlled resolver answers. No external public site was scanned.
4. **CI installer integrity:** Add integrity verification for the downloaded `uv` installer.
5. **Architecture concentration:** `network.py` is large and security-sensitive; consider incremental decomposition if its responsibilities expand.

## 15. Test Coverage Gaps

- `webcheck/__main__.py` has 0% coverage; the CLI module entry point was manually invoked and CLI subprocess tests cover its behavior, but not every entry-point line.
- No Python 3.12/3.13 local runs were available.
- DNS behavior uses deterministic mocks rather than an authoritative test DNS server; this is good for repeatability but cannot validate resolver behavior across operating systems.
- No benchmark or long-running resource test exists. Current single-target scope and caps make these lower priority.
- No fuzz/property-based URL or HTTP parser tests exist. Existing boundary cases are broad, but property testing could strengthen parsing confidence.

## 16. Performance and Reliability Assessment

The assessment has explicit bounds for URLs, response headers/body, redirect count, DNS resolver worker count and overall scan time. The deadline regression now exercises incremental slow responses. Report generation is in-memory and small for the report’s bounded evidence.

No meaningful performance bottleneck was measured. The only relevant unresolved package risk is Pillow’s advisory; current report generation does not use the affected image arithmetic path. Broader concurrency, caching or a service architecture would add complexity without demonstrated value for the existing CLI.

## 17. Changes Made During This Audit

### Audit-authored code/test changes

- `webcheck/scanner.py`: validate direct API timeout values.
- `tests/test_scanner.py`: add direct timeout regression test.
- `webcheck/reports/__init__.py`: atomic writes for all report formats.
- `tests/test_reports.py`: test that failed HTML/PDF replacement preserves the previous report and removes the temporary file.
- Ruff formatting was applied to files already dirty at audit start; these formatting-only edits do not change behavior.
- `FINAL_PROJECT_AUDIT.md`: this report.

### Pre-existing dirty files preserved

At audit start, `tests/fixtures/README.md`, `tests/test_network.py`, `tests/test_scanner.py`, `webcheck/checks/cookies.py`, and `webcheck/network.py` already had uncommitted changes. Those included the deadline and cookie fixes and their tests. They were preserved and tested. No dependency or lockfile update was retained because the advisory has no patched version.

## 18. Final Verification Results

- Locked environment sync: passed.
- CLI startup and help/version: passed.
- Full suite after changes: 165 passed, 0 failed, 0 errors, 0 skipped.
- Coverage: 91%, threshold 80% passed.
- Ruff lint and format: passed.
- Mypy: passed.
- Bandit: passed.
- Secret scan: passed.
- Strict dependency audit: **failed with one Pillow advisory**.
- No source changes occurred after the final passing tests except generation of this Markdown report.

## 19. Production Readiness Assessment

**Limited CLI use:** Reasonable for an operator assessing a site they own or are authorized to test, given the successful local test suite and explicit safety controls.

**Broad unattended production use:** Not yet fully cleared. The strict dependency audit is red for Pillow and needs reassessment when upstream publishes a patch. The audit also did not run the Python version matrix or scan an external deployment. This is a conservative readiness assessment, not a claim that the application is insecure or broken in ordinary use.

## 20. Recommended Future Improvements

| Priority | Improvement | Files / area | Complexity | Acceptance criteria |
| --- | --- | --- | --- | --- |
| P1 | Resolve the Pillow advisory when upstream publishes a patch. | `pyproject.toml`, `uv.lock` | Small | Locked Pillow is outside affected range; strict audit passes; full suite and PDF tests pass. |
| P2 | Verify the `uv` installer or use a pinned install action. | `.github/workflows/ci.yml` | Small | CI fails closed if downloaded installer integrity does not match the reviewed value. |
| P2 | Run the full CI matrix on 3.12, 3.13 and 3.14 for changes to this audit. | GitHub Actions | Small | All matrix jobs and quality job pass on the pushed revision. |
| P2 | Document JSON schema fields and score deductions. | `README.md` or schema docs | Small | Users can interpret severity, score and each JSON top-level field without reading source. |
| P3 | Split network transport, resolver policy and HTTP response parsing if the module grows. | `webcheck/network.py`, tests | Medium | Each module has one clear responsibility and all network-policy regression tests remain green. |
| P3 | Consider SARIF export for CI consumers. | `webcheck/reports/`, tests, CLI | Medium | SARIF validates and maps stable rule IDs/severity without changing existing output formats. |

## Audit Summary Table

| Category | Result |
| --- | --- |
| Verified tests | 165 passed; 0 failed; 0 errors; 0 skipped |
| Coverage | 91% |
| Confirmed code defects fixed | 4 total (2 pre-existing worktree fixes verified; 2 fixed during this audit) |
| Open dependency advisories | 1 (Pillow CVE-2026-137940; no patched version listed upstream) |
| Confirmed SSRF/TLS bypass | None found in reviewed paths or controlled tests |
| External public target scan | Not performed |
| Final verdict | Working CLI with strong local evidence; retain the dependency advisory and matrix gaps before broad production adoption |

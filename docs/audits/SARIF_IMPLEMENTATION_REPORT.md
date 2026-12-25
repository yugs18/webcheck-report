# SARIF 2.1.0 Implementation Report

## Implementation

WebCheck now accepts `--format sarif` and writes a deterministic SARIF 2.1.0
log through the report writer. Each WebCheck finding produces one SARIF result.
Rule IDs combine a normalized title slug with the first 12 hexadecimal
characters of the title's SHA-256 digest. Rules are deduplicated and sorted;
results refer to their rule with both `ruleId` and `ruleIndex`.

Severity maps to SARIF level as follows: Critical and High to `error`, Medium
to `warning`, and Low and Informational to `note`. WebCheck state is retained
separately as SARIF `kind`. Result messages prefer evidence, then description,
then title. The result properties preserve available finding data, while rule
descriptions and remediation guidance are placed in the rule descriptor.
Missing optional text is omitted. Invalid severity, state, or target URI is
rejected before serialization.

The assessed website URL is emitted as `analysisTarget`. WebCheck does not
identify source files or line numbers in the local repository, so the output
does not invent SARIF `locations`. GitHub Code Scanning can ingest SARIF, but
its alert display requires source locations; this export is therefore suited
to general SARIF viewers and integrations that accept remote assessment
results, rather than file-anchored alerts.

## Schema validation

The vendored schema is the OASIS SARIF 2.1.0 Errata 01 schema. Its SHA-256 is:

```text
c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e
```

The test-only `jsonschema` dependency is declared in the test group and locked
to version 4.26.0 in `uv.lock`. Tests check the schema's Draft-04 definition,
verify the pinned digest, and validate both a representative scanner-generated
report and constructed edge cases against the official schema.

## Verification

Checks run locally with Python 3.14.4:

- SARIF tests: **16 passed**.
- Complete unit and integration suite: **184 passed**.
- Coverage: **91%**, above the configured 80% floor.
- Ruff lint: **passed**.
- Ruff formatting for `webcheck/reports/sarif.py` and `tests/test_sarif.py`:
  **passed**.
- Mypy: **passed** for 19 source files.
- Bandit using the repository's `-ll` gate: **passed**.
- Credential scan: **passed**; pinned TLS fixtures and synthetic test
  literals were recognized, with no unexpected matches.
- Lockfile consistency check: **passed**.
- `git diff --check`: **passed**.
- SARIF schema validation: **passed** in the SARIF tests.

The complete `scripts/verify.sh` run reached Ruff formatting and stopped
because the repository-wide formatter reports the existing expression at
`webcheck/reports/html.py:218` as unformatted. The SARIF files themselves pass
the configured formatter. No unrelated HTML renderer change was made.

The strict dependency audit ran and reported the existing advisory for
Pillow 13.0.0, `CVE-2026-137940`. It reports no fix version. The advisory was
not suppressed and no dependency version was changed to guess at a fix.

Because the full verification script stops at formatting, its later CLI smoke
section did not run in that invocation. The complete test suite, including
SARIF CLI destination/default-extension tests and existing report-format
tests, passed. GitHub Actions was not run as part of this local implementation.

## Files updated for SARIF

- `.gitignore` — allows the new renderer beneath the existing generated
  `reports/` ignore rule to appear in the change set.
- `webcheck/reports/sarif.py` — deterministic SARIF renderer and validation
  of report inputs.
- `webcheck/reports/__init__.py` — registers SARIF as a report format.
- `webcheck/cli.py` — adds SARIF to the CLI format usage text.
- `tests/test_sarif.py` — schema, mapping, determinism, error handling, writer,
  and CLI coverage.
- `schemas/sarif-schema-2.1.0.json` — vendored OASIS schema.
- `pyproject.toml` and `uv.lock` — locked test-only schema validator.
- `scripts/verify.sh` — SARIF CLI smoke check.
- `README.md`, `docs/ARCHITECTURE.md`, `docs/JSON_SCHEMA.md`, and
  `CONTRIBUTING.md` — usage, mapping, architecture, schema validation, and
  contribution guidance.

The work is on local branch `feat/sarif-2.1.0-export`; it has not been pushed
or merged.

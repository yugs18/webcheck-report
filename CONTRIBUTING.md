# Contributing

Thanks for helping improve WebCheck Report. Changes should preserve the
single-URL assessment scope, network safety rules, output compatibility, and
the tool's data-minimization guarantees.

## Development environment

WebCheck supports Python `>=3.12.4,<3.15`. CI currently runs Python 3.12,
3.13, and 3.14. Use a supported interpreter and the checked-in `uv.lock` for
reproducible development dependencies.

Install [uv](https://docs.astral.sh/uv/) and sync the locked project, including
its `dev` and `test` dependency groups:

```bash
uv sync --frozen
```

The runtime-only environment can be installed with:

```bash
uv sync --frozen --no-default-groups
```

With pip, the application and its runtime dependencies can be installed in an
active virtual environment with `pip install -e .`. The lint, type, and test
tools are declared as uv dependency groups, so use the uv sync command above
for the full contributor workflow.

## Tests and quality checks

Run the full unit and local integration suite:

```bash
uv run python -m unittest discover -s tests
```

The tests use mocks and local loopback HTTP/TLS servers. Do not make tests
depend on a public target or nondeterministic public DNS answers. Add focused
regressions for changed behavior, especially for network policy, redirect
handling, deadlines, report redaction, and serialization.

Run Ruff lint and formatting checks:

```bash
uv run ruff check webcheck tests scripts
uv run ruff format --target-version py312 --check webcheck tests scripts
```

To apply Ruff formatting before checking it:

```bash
uv run ruff format --target-version py312 webcheck tests scripts
```

Run type and security checks:

```bash
uv run mypy webcheck scripts
uv run bandit -r webcheck scripts -ll -q
uv run detect-secrets scan --no-verify | uv run python scripts/check_credentials.py
```

The repository's full gate is:

```bash
sh scripts/verify.sh
```

It runs tests and coverage (80% minimum), Ruff lint/format, mypy, Bandit,
credential scanning, a strict `pip-audit`, and CLI smoke tests. The strict
dependency audit may currently report the open Pillow advisory recorded in
the [historical project audit](docs/audits/FINAL_PROJECT_AUDIT.md); do not
suppress or describe that gate as passing if the advisory remains unresolved.
Review any audit output and update the lockfile only when an appropriate
patched release is available.

## Project structure

```text
webcheck/                  CLI, scanner, network policy, and data model
webcheck/checks/           Availability, DNS, TLS, headers, cookies, and HTML checks
webcheck/reports/          HTML, JSON, PDF, and SARIF renderers and persistence
schemas/                   WebCheck JSON and official SARIF schemas
docs/                      Architecture, scoring, and JSON contract documentation
tests/                     Unit, schema, and local HTTP/TLS integration tests
scripts/                   Verification and credential-check helpers
```

See [ARCHITECTURE.md](docs/ARCHITECTURE.md) for the request lifecycle and
module responsibilities. See [JSON_SCHEMA.md](docs/JSON_SCHEMA.md) before
changing report fields, and [SCORING.md](docs/SCORING.md) before changing
severity or score behavior.

## Coding and compatibility conventions

- Keep Python code compatible with the supported versions and the Ruff and
  mypy settings in `pyproject.toml`.
- Keep network operations behind `webcheck/network.py`. Preserve URL
  validation, public/loopback destination policy, address pinning, certificate
  verification, deadlines, and response limits.
- Prefer standard-library functionality when it fits the existing design; do
  not add a runtime dependency without a concrete need.
- Keep finding construction in the check modules and shared finding/scoring
  rules in `webcheck/models.py`.
- Keep reports free of raw cookie values, response bodies, credentials, and
  unsanitized exception details.
- Do not change the JSON schema identifier or serialized field meanings
  without updating the machine-readable schema, documentation, and tests.
  Additive fields should remain compatible with schema version 1.0; a breaking
  shape change needs an explicit versioning decision.
- Keep SARIF rule IDs stable and validate SARIF changes against the vendored
  OASIS schema with the locked `jsonschema` test dependency.
- Keep writes and report renderers safe for existing user files. Preserve the
  current atomic replacement behavior.

## Tests for changes

Every behavior change should have tests for its expected result and relevant
failure or boundary cases. For new report fields, validate the generated JSON
or SARIF document against its schema. For network changes, use deterministic
mocks or short-lived local servers and verify cleanup. For security fixes, include an
adversarial input that demonstrates the original failure and a control case
that still succeeds.

Run the focused test while iterating, then run the complete suite and the
relevant quality checks before opening a pull request. Update user-facing
documentation when CLI options, report output, scoring, or security scope
changes.

## Pull requests

Include:

- The user-visible behavior or defect being addressed.
- The implementation approach and any compatibility implications.
- Tests and checks run, with actual results.
- Documentation or schema updates when output or behavior changes.
- Any security assumptions, dependency changes, or known limitations.

Keep pull requests focused and do not include generated reports, local
credentials, private keys, or unrelated worktree changes.

## Reporting vulnerabilities

Do not report vulnerabilities in a public issue. Follow the private reporting
instructions in [`SECURITY.md`](SECURITY.md): use a GitHub security advisory
for the repository or contact the maintainers through their GitHub profile.

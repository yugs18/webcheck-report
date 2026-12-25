# Branch Consolidation Report

## Scope and protection

Branch consolidation was reviewed on 2026-12-25. The worktree was clean
before this report was created. Before fetching, the commit IDs for every
local branch were recorded, with recovery refs created under
`refs/codex-safety/consolidation-pre-fetch/`. `git fetch origin` completed
without changing the remote; it reported no new remote commits.

At audit time, no reset, cleanup, history rewrite, branch deletion, or push
had been performed.

## Branch inventory

| Branch/ref | Commit | Relationship to `main` | Finding |
| --- | --- | --- | --- |
| `main` | `c05b26b89dac231c9758afa0ff3023c638e99857` | Current authoritative local branch; one commit ahead of `origin/main` | Contains the WebCheck v1.0.0 release work. |
| `codex/webcheck-v1.0.0-prepush-audit` | `c05b26b89dac231c9758afa0ff3023c638e99857` | Same commit as `main` | Fully merged; no branch-only commits or tree differences remain. |
| `feat/sarif-2.1.0-export` | `963c62bcb56b0e2b5cf7f797e4c977f1b02393f1` | Ancestor of `main` | Fully merged; no unique commits remain outside `main`. |
| `origin/main` | `963c62bcb56b0e2b5cf7f797e4c977f1b02393f1` | One commit behind local `main` | Remote-tracking ref; no remote update was available to merge. |

The branch tip `c05b26b` was the one commit missing from `origin/main` before
local consolidation. It contains the release implementation and test work
and is now the `main` tip. The SARIF branch contains no work absent from
`main`. The local release branch and SARIF branch are both reported by
`git branch --merged main`; `git branch --no-merged main` is empty.

## Consolidation and preserved work

The pre-push audit branch was fast-forwarded into `main` in the preceding
local merge operation. During this inventory, it already pointed to the
`main` tip, so no further merge was needed. The SARIF branch is an ancestor
of that commit. No branch introduced conflicting changes, duplicate-only
commits, or obsolete work requiring rejection. No conflict resolutions were
needed.

The consolidated commit preserves the 34-file v1.0.0 change set, including:

- HTML, JSON, PDF, and SARIF 2.1.0 report generation and schemas.
- Network safety, URL/redirect policy, cookie handling, and atomic reporting
  changes.
- Unit, integration, SARIF-schema, and bounded Hypothesis tests.
- CI configuration, lockfile, security gates, documentation, and historical
  audit snapshots.

## Validation results

Validation was rerun on consolidated `main`:

| Check | Result |
| --- | --- |
| Full unit and integration suite | **Pass:** 199 tests, 0 failures/errors. |
| Coverage | **Pass:** 92%, above the 80% threshold. |
| Ruff lint and formatting | **Pass:** 27 files formatted. |
| Mypy | **Pass:** 19 source files, no issues. |
| Bandit | **Pass.** |
| Secret scanning | **Pass:** pinned test fixtures and synthetic literals matched; no unexpected matches. |
| JSON and SARIF schema checks | **Pass:** exercised by the full suite; focused SARIF suite also passed (16 tests). |
| HTML, JSON, PDF, and SARIF reporting | **Pass:** full suite and focused report suite (21 tests). |
| Lock consistency | **Pass:** `uv lock --check`. |
| Package build | **Pass:** source distribution and universal wheel for 1.0.0. |
| CLI | **Pass:** `webcheck --version`, `webcheck --help`, and `python -m webcheck --help`; CLI reports version 1.0.0. |
| Strict dependency audit | **Fail / blocker:** Pillow 13.0.0, CVE-2026-137940; audit data lists no fix version. The gate was not weakened or suppressed. |
| Python CI matrix | **Not run remotely:** local verification does not establish Python 3.12/3.13 CI results. |

The complete `scripts/verify.sh` run stopped at the strict dependency audit,
after tests, coverage, lint, type checking, Bandit, and secret scanning had
passed. CLI and build checks were then run separately. Thus the branch is
consolidated, but the full security gate is not green and release readiness
is not claimed.

## Branch cleanup proposal

These local branches are fully merged and appear safe to delete after review:

- `codex/webcheck-v1.0.0-prepush-audit` (same tip as `main`).
- `feat/sarif-2.1.0-export` (ancestor of `main`).

Neither branch was deleted. The only remote branch is `origin/main`; at
fetch time it was behind local `main` by one commit. No remote branch
deletion is proposed.

## Final state

- Consolidated release commit: `c05b26b89dac231c9758afa0ff3023c638e99857`.
- At fetch time, `origin/main` was
  `963c62bcb56b0e2b5cf7f797e4c977f1b02393f1`; no newer remote commits were
  found.
- This report is a documentation-only addition to `main`.
- Safety refs remain under `refs/codex-safety/consolidation-pre-fetch/`.
- No force-push, history rewrite, or branch deletion occurred.

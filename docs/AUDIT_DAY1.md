# KazyxGuard — Day 1 technical audit

**Scope:** repository branch `docs/initial-roadmap`, policy engine, JSON policy loader, tests, and GitHub Actions workflow.

## Executive summary

The repository is an early prototype, not a production-ready Zero Trust enforcement platform. The initial core is small and understandable: it evaluates exact subject/action/resource tuples and denies requests without a matching rule. The CI pipeline successfully installs the package and runs the existing unit tests, but Ruff initially failed because imports in `core.py` were not sorted.

## Findings and actions

| ID | Finding | Severity | Action |
|---|---|---|---|
| AUD-01 | GitHub Actions unit tests passed (25 tests), but the lint step failed on Ruff rule I001 in `src/kazyxguard/core.py`. | Medium | Sorted standard-library imports. Awaiting a new CI run to confirm the fix. |
| AUD-02 | The JSON policy loader accepted duplicate JSON object keys according to Python's default JSON parsing behavior. Different parsers can interpret duplicate keys differently, which is undesirable for security policy configuration. | High | Added duplicate-key rejection at every JSON object level and regression tests. |
| AUD-03 | The loader checked file size with `stat()` before reading the file, allowing a size-change race between the check and the read. | Medium | Read bytes once, enforce the byte limit on the actual input, then decode UTF-8 and parse JSON. |
| AUD-04 | The package metadata emitted a setuptools deprecation warning for the table form of `project.license`. | Low | Recorded for a follow-up metadata cleanup; it did not cause the observed CI failure. |
| AUD-05 | The core evaluator makes authorization decisions but does not authenticate subjects, constrain filesystem access, isolate processes, or enforce operating-system permissions by itself. | High | Documented as a scope limitation. A protected tool adapter and integration tests remain necessary before describing this as enforcement. |

## Existing controls confirmed by source review

- Exact-match policy evaluation.
- Explicit deny and default-deny behavior.
- Conflicting allow/deny rules for the same tuple are rejected.
- Policy documents require a version and strict, known fields.
- Policy input has a one-megabyte limit.
- Audit events contain decision metadata rather than arbitrary request payloads.
- GitHub Actions installs the package, runs pytest, and runs Ruff.

## Changes made during Day 1

- Corrected import ordering in `src/kazyxguard/core.py`.
- Hardened `src/kazyxguard/policy_io.py` to reject duplicate JSON keys and check the size of the bytes actually read.
- Added regression tests for duplicate keys at the root and rule level, and for the size limit.
- Added this audit record.

## Verification status

At the time of the initial audit, GitHub Actions reported **25 tests passed** and **Ruff failed on I001**. The corrections have since been committed to the working branch. A successful post-change CI run has not yet been confirmed in this document; the workflow must be checked before declaring the branch green.

## Known limitations and next priorities

1. Confirm CI is green after the changes.
2. Add a controlled filesystem tool that authorizes before reading and constrains resolved paths to a configured root.
3. Test path traversal, symbolic links, refusal-before-side-effect, and error handling.
4. Keep policy-file permissions and the source of subject identity outside the evaluator's trust boundary explicit.
5. Update package metadata to use a current SPDX license declaration when compatible with the project's build requirements.

## Security statement

This audit is a source review and CI-log review, not a formal security assessment. No claim of production readiness, complete Zero Trust enforcement, or resistance to all filesystem race conditions is made.

# Day 3 — Enforcement and policy-input hardening

Date: 2026-12-27

## Objective

Turn the policy evaluator into a demonstrable local enforcement path and make the security demo part of continuous integration.

## Changes made on `docs/initial-roadmap`

- Added `ProtectedFileService`, a local read-only policy enforcement point (PEP).
- The PEP canonicalizes requested paths beneath a fixed root, rejects absolute paths and `..` traversal, resolves symlinks, asks the policy engine for a decision, and reads only after an allow decision.
- Changed denied-path handling so a denied request for a missing resource receives a policy denial instead of revealing whether the resource exists.
- Added tests for allowed reads, explicit deny, default deny, missing-resource denial, traversal, symlink escape, and audit events.
- Added an executable demonstration using synthetic public and secret files.
- Added invalid UTF-8 and non-object JSON policy tests.
- Updated CI to run the demo in addition to pytest and Ruff.
- Fixed Ruff findings in the demo and test code.

## Validation status

The most recent completed workflow before the final Day 3 commits had 40 tests passing, but Ruff failed on two style issues. Those were corrected. The current final commit must still be checked in GitHub Actions before claiming the branch is green.

## Run locally

```bash
python -m pip install -e ".[dev]"
python examples/demo_protected_files.py
python -m pytest
python -m ruff check .
```

## Expected demonstration

- `docs/public.txt`: allowed and content returned.
- `secrets/credentials.txt`: explicit denial; content not returned.
- `docs/not-listed.txt`: default denial.
- Invalid traversal or a symlink resolving outside the protected root: rejected.
- Authorization decisions produce structured audit events without file contents.

## Security limitations

- The caller supplies the subject; the PEP does not authenticate it.
- Path resolution and file opening are separate operations, so this implementation does not eliminate all filesystem TOCTOU races. It is an educational prototype, not a hardened sandbox.
- Audit events currently contain decision data but no timestamp or durable storage.
- The demo uses synthetic data and does not provide network-wide or operating-system-wide enforcement.

## Next milestone

Day 4 should add a minimal authenticated API or another trusted identity boundary before exposing the PEP to a client. Do not let a remote caller choose an arbitrary subject string and treat it as authenticated. Keep the PEP tests and CI green before adding MCP integration.

# Day 4 — Authenticated API boundary

Date: 2026-12-31

## Objective

Expose the existing policy-enforced file service through a small HTTP interface without letting the remote caller select its own security identity.

## Implemented on `docs/initial-roadmap`

- Added `src/kazyxguard/api.py` with a FastAPI application factory and a read-only `GET /v1/files/{resource_path}` endpoint.
- Bearer tokens are mapped to subject identifiers by trusted server-side configuration. The request cannot override the subject with a query parameter or request field.
- Missing and invalid tokens return HTTP 401. A valid identity denied by policy receives HTTP 403. Invalid or unavailable paths return a generic HTTP 400 response.
- Uses constant-time token comparison for configured ASCII bearer tokens.
- Added API integration tests for health, missing/invalid credentials, allowed reads, explicit denial, and attempted subject spoofing.
- Added `examples/run_api.py`, which listens on `127.0.0.1:8000`, requires a random token of at least 32 characters, maps it to the demo identity, and emits JSON audit events without file contents.
- Declared FastAPI and Uvicorn runtime dependencies and HTTPX for API tests.
- Updated README, architecture, roadmap, and threat model to describe the actual implementation and distinguish it from future modules.
- Added `docs/API_CONTRACT.md` with endpoint semantics, status codes, identity mapping, audit behavior, and operational limitations.
- Fixed two Day 3 demo issues: Ruff import grouping and printing “ALLOW” before the read had actually succeeded.

## How to run

```bash
python -m pip install -e ".[dev]"
export KAZYXGUARD_API_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
printf 'Copy this token into terminal 2: %s\n' "$KAZYXGUARD_API_TOKEN"
python examples/run_api.py
```

In a second terminal, export the copied token and call:

```bash
export KAZYXGUARD_API_TOKEN='PASTE_TOKEN_FROM_TERMINAL_1'
curl -H "Authorization: Bearer $KAZYXGUARD_API_TOKEN" http://127.0.0.1:8000/v1/files/docs/public.txt
curl -i -H "Authorization: Bearer $KAZYXGUARD_API_TOKEN" http://127.0.0.1:8000/v1/files/secrets/credentials.txt
```

Expected: the public fixture is returned; the secrets fixture is denied by policy. The server writes minimal JSON decision events to its console.

## Validation

GitHub Actions is the source of truth for branch-level validation. The first Day 4 workflow exposed one invalid test assumption: HTTP clients reject non-ASCII header values before sending them. That test was removed because it did not exercise the application. The subsequent GitHub Actions run [52986949839](https://github.com/cyberouzou/kazyxguard/actions/runs/52986949839) completed successfully: **49 tests passed, the protected-file demo passed, and Ruff passed**. Later commits only changed documentation; their workflows were queued when this report was updated.

## Security limitations

- The demo uses a single bearer token mapped to a fixed subject. It is not a user directory, OAuth/OIDC integration, or production identity provider.
- The API binds to loopback only. Do not expose it directly to a network.
- TLS termination, token rotation/revocation, rate limiting, persistent audit storage, and operational hardening remain future work.
- The file PEP still has a filesystem TOCTOU limitation and is not an OS sandbox.
- This slice protects only reads through this application. It does not enforce access against processes that bypass KazyxGuard.
- Audit records are emitted to process output; they are not yet tamper-evident or durably stored.

## Next milestone

Day 5 should make policy and audit behavior reproducible at the application boundary: add API-level tests for path traversal and missing resources, define a stable JSON error contract, and make audit events timestamped and testable. After that, add a controlled tool-execution adapter before attempting broad MCP or AI integrations.

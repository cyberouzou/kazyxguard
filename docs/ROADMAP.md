# KazyxGuard — Roadmap

**Reference branch:** `main`  
**Status:** experimental security prototype; not production-ready.

This roadmap distinguishes implemented controls from research goals. A capability is considered implemented only when code, tests, and reproducible evidence support the claim.

## Current baseline

The current repository contains:

- a deterministic policy decision point (PDP) with exact subject/action/resource matching, explicit deny, and default-deny;
- strict JSON policy loading, including duplicate-key rejection and input-size limits;
- a read-only protected-file policy enforcement point (PEP);
- descriptor-relative file opening on supported POSIX systems, rejecting symlink components and non-regular files, with a 1 MiB default read limit;
- a local FastAPI adapter that maps bearer tokens to server-side subjects, requires tokens of at least 32 ASCII characters, and sets no-cache and anti-sniffing response headers;
- a controlled Python tool executor that authorizes explicitly registered handlers before invocation and fails closed if the pre-execution audit write fails;
- unit/integration tests, runnable demonstrations, GitHub Actions, Ruff, architecture documentation, and a threat model.

The API demonstration is intended for loopback use. It does not provide TLS, token rotation/revocation, an external identity provider, rate limiting, durable audit storage, or a process/OS sandbox. File access is protected only when it passes through the PEP. The file service requires an audit sink and performs the decision audit before opening a file. The sink itself must be reliable and fail closed.

## Architecture and decision flow

```text
Caller / API adapter
  └─ establish trusted subject from server-side authentication mapping
      └─ PEP (file or registered tool)
          ├─ validate request and canonical resource identifier
          ├─ PDP / Core: exact policy decision, default deny
          ├─ audit decision before protected side effect, when sink configured
          └─ execute only the authorized, bounded operation
```

Security-sensitive decisions must not depend on an LLM's assertion that an action is safe. AI components may propose an action; the trusted enforcement layer independently authorizes it. Retrieved documents, prompts, model output, and tool results are untrusted data.

## Priority 0 — Release hygiene and verification

- Keep `main` as the reference branch and require green CI before declaring a change verified.
- Test on the supported Python versions; maintain a reproducible dependency strategy and review security advisories.
- Keep secrets, credentials, real user data, virtual environments, and generated campaign output out of Git.
- Ensure all examples run from a clean checkout and keep documentation consistent with actual commands.
- Record each security change with regression tests and an explicit statement of residual risk.

## Priority 1 — Core and enforcement

- Keep policy parsing strict and deterministic.
- Expand tests for malformed identities, policy edge cases, audit failures, and filesystem races.
- Make audit requirements explicit per operation; where audit is mandatory, failure must prevent the side effect.
- Define policy versioning, controlled reload, and administrator ownership/permissions before adding dynamic policy updates.
- Keep the file root and all parent directories administrator-controlled; the application must not run with broader filesystem privileges than necessary.

## Priority 2 — Production-grade identity and API boundary

Before any non-local deployment:
- replace the demonstration token map with a reviewed identity integration and explicit token lifecycle (issue, rotate, revoke);
- use TLS at a trusted ingress, rate limiting, request-size limits, timeouts, and deployment secrets management;
- separate liveness from readiness and avoid exposing sensitive diagnostics;
- add a production configuration model with safe defaults and startup validation;
- test authentication bypass, malformed authorization headers, abuse limits, and error handling.

Do not expose the current demo API directly to an untrusted network.

## Priority 3 — Durable audit and operations

- Implement an append-only or otherwise tamper-evident audit backend with access control, retention, integrity verification, and documented failure policy.
- Define event schemas, correlation IDs, clock handling, and privacy/retention rules.
- Add health/readiness checks, structured operational logs, metrics, and alerting without recording credentials, prompts, private keys, or protected content.
- Test storage outage, disk-full behaviour, rotation, and recovery.

## Priority 4 — AI Shield and MCP

- Implement an actual MCP client/server adapter; the current controlled tool executor is not MCP transport support.
- Bind authenticated principals to tool permissions outside model-controlled content.
- Authorize every tool invocation independently; never derive permissions from prompt text, retrieved content, or model output.
- Validate schemas and enforce per-tool timeouts, resource limits, output limits, and cancellation.
- Build isolated regression scenarios for indirect prompt injection, confused-deputy behaviour, tool shadowing, and privilege escalation.
- Treat tool outputs as untrusted and prevent downstream components from interpreting them as trusted instructions.

## Priority 5 — Sentinel / security evaluation

- Build reproducible, isolated defensive test scenarios with expected outcomes.
- Measure prevention, detection, false positives/negatives, latency, and resource overhead separately.
- Store sanitized evidence, versions, configuration hashes, and commands needed to reproduce results.
- Avoid claiming attack prevention based only on detection or on a small set of synthetic tests.

## Priority 6 — Cryptography and privacy research

- Start with established libraries, threat models, and standards-aligned interfaces.
- Explore post-quantum cryptography and crypto-agility in a separate module with explicit algorithm and interoperability tests.
- Explore homomorphic encryption as an isolated research module with performance and accuracy measurements.
- Never invent cryptographic primitives or describe these research goals as implemented protections until the code and evaluation exist.

## Release acceptance criteria

A release candidate requires, at minimum:

1. All tests, demos, lint checks, and supported-runtime CI jobs pass.
2. Default-deny and explicit-deny behaviour are demonstrated by tests.
3. Invalid credentials and invalid policy documents fail closed.
4. Protected operations are not executed if authorization or required pre-execution audit fails.
5. Filesystem boundary tests cover traversal, symlinks, non-regular files, and oversized input.
6. Setup instructions work from a clean environment.
7. Threat model, architecture, API contract, and known limitations match the implementation.
8. No claim of production readiness is made without a separate deployment review and security assessment.

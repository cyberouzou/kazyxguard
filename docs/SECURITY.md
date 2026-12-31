# Security policy

## Scope and status

KazyxGuard is an experimental defensive-security and research project. It is not a production security boundary and must not be used as the sole control protecting sensitive systems.

Implemented components are limited to the Python policy engine, strict JSON policy loader, protected-file PEP, local bearer-token API adapter, and controlled Python tool-execution PEP. MCP transport integration, OS sandboxing, durable tamper-evident audit storage, production identity lifecycle, and cryptographic research modules are not claimed to be implemented.

## Supported development baseline

The package requires Python 3.11 or newer. GitHub Actions currently validates the project on Python 3.12. Security-sensitive changes must pass unit/integration tests, both demonstration scripts, and Ruff before being considered validated.

## Reporting a suspected vulnerability

For a private report, contact the repository owner through the contact mechanism listed on the GitHub profile or use GitHub's private vulnerability reporting feature if enabled. Do not publish exploit details, credentials, personal data, or sensitive logs in a public issue. There is no published response-time guarantee or formal coordinated-disclosure SLA.

Include, where safe:
- affected commit and environment;
- reproducible steps using an isolated test fixture;
- expected versus observed security behaviour;
- impact and prerequisites;
- a minimal proof of concept without real secrets or third-party targets.

## Authorized testing

- Test only local fixtures or systems for which you have explicit authorization.
- Never put real credentials, private keys, production data, or full prompts into issues, commits, or audit examples.
- Do not expose the demo API directly to an untrusted network.
- Treat passing tests as evidence for covered scenarios, not proof that all attacks are prevented.
- Preserve fail-closed behaviour; do not remove a security check merely to make a test pass.

## Security limitations

- PEPs govern only operations that pass through them. They do not replace Unix permissions, process isolation, network controls, or host hardening.
- The file PEP uses descriptor-relative opens and no-follow flags on supported POSIX systems and rejects symlinks. The configured root and its parent directories must still be controlled by a trusted administrator.
- The file service requires a pre-operation audit sink and fails closed if the sink raises. The example output is not durable or tamper-evident; production needs reliable, access-controlled storage.
- The API token map is a local demonstration identity binding, not a full identity provider. The demo has no TLS termination, token rotation/revocation, or rate limiting.
- The controlled tool executor does not implement MCP transport, sandbox handlers, or neutralize prompt injection.
- No production-readiness or formal security-assessment claim is made.

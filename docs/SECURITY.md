# Security policy

## Scope and status

KazyxGuard is an experimental defensive-security and research project. It is not
a production security boundary and must not be used as the sole control protecting
sensitive systems. The current implemented controls are limited to the Python
policy engine, the protected-file PEP, the local bearer-token API adapter, and
the controlled tool-execution PEP. MCP transport integration, OS sandboxing,
durable audit storage, production identity lifecycle, and cryptographic research
modules are not claimed to be implemented.

## Supported development baseline

The CI workflow currently tests Python 3.12. The package metadata requires Python
3.11 or newer. Security-sensitive changes must pass pytest, the demonstration
scripts, and Ruff before being considered validated.

## Reporting a suspected vulnerability

For a private report, contact the repository owner through the contact mechanism
listed on the GitHub profile or use GitHub's private vulnerability reporting
feature if it is enabled for this repository. Do not publish exploit details,
credentials, personal data, or sensitive logs in a public issue. This project has
no published response-time guarantee or formal coordinated-disclosure SLA.

Include, where safe:
- affected commit or branch and environment;
- reproducible steps using an isolated test fixture;
- expected versus observed security behaviour;
- impact and any prerequisites;
- a minimal proof of concept without real secrets or third-party targets.

## Authorized testing

- Test only local fixtures or systems for which you have explicit authorization.
- Never put real credentials, private keys, production data, or full prompts into
  issues, commits, or audit examples.
- Do not expose the demo API directly to an untrusted network.
- Treat a passing test suite as evidence for covered scenarios, not proof that
  all attacks are prevented.
- Preserve the fail-closed behaviour; do not remove a security check merely to
  make a test pass.

## Security limitations

The current application-level PEPs govern only operations that pass through them.
They do not replace Unix permissions, process isolation, network controls, or
host hardening. The file PEP has a documented TOCTOU limitation. The API's
in-process bearer-token mapping is a demonstration identity binding, not a full
identity provider. Audit sinks are not automatically durable or tamper-evident.
The tool PEP does not itself implement MCP or neutralize prompt injection.

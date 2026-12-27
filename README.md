# KazyxGuard

**An Open-Source Zero Trust Security Platform for AI Systems, Infrastructure, and Privacy-Preserving Computing**

KazyxGuard is an experimental, modular cybersecurity platform designed to enforce Zero Trust security principles across Linux systems, networks, AI agents, and sensitive data workflows.

Its goal is to make security controls measurable, auditable, and reproducible by combining policy-based access control, AI agent security, adversarial testing, threat detection, cryptographic agility, and privacy-preserving computation.

## Project Goals

- **Zero Trust Architecture:** Enforce explicit authorization, least privilege, resource-level access controls, and continuous security validation.
- **AI Agent and RAG Security:** Detect and mitigate indirect prompt injection, unauthorized tool execution, privilege abuse, and unsafe interactions with retrieved content and Model Context Protocol (MCP) servers.
- **Detection Engineering and Purple Teaming:** Build reproducible attack scenarios, evaluate defensive controls, measure detection effectiveness, and identify security regressions.
- **Post-Quantum Cryptography and Crypto-Agility:** Explore post-quantum cryptographic standards, signed security policies, integrity verification, and cryptographic algorithm migration.
- **Privacy-Preserving Computation:** Experiment with homomorphic encryption and privacy-preserving data analysis, measuring computational overhead and accuracy.

## Core Architecture

KazyxGuard is organized around four complementary components:

1. **KazyxGuard Core** — Policy enforcement, identity-aware authorization, least privilege, and security decision logging.
2. **KazyxGuard AI Shield** — Security controls for AI agents, RAG pipelines, and MCP tool execution.
3. **KazyxGuard Sentinel** — Attack simulation, detection engineering, security telemetry, and automated evaluation.
4. **KazyxGuard Crypto** — Cryptographic integrity, algorithm agility, post-quantum cryptography experiments, and verifiable security evidence.

## Design Principles

- Zero Trust by default.
- Explicit authorization for sensitive actions.
- Separation between AI-generated decisions and security enforcement.
- Defense in depth and least privilege.
- Reproducible security testing and measurable results.
- Cryptographic integrity and algorithm agility.
- Privacy by design.
- Modular architecture and open-source development.

## Technology Stack

The initial implementation focuses on Python, FastAPI, Linux, automated security testing, structured audit logs, and lightweight local services. Additional components will be introduced incrementally as the architecture matures.

## Current Scope

KazyxGuard is an experimental research and engineering project. Initial development focuses on a functional Zero Trust policy engine, controlled AI security scenarios, automated tests, and verifiable audit records.

Post-quantum cryptography and homomorphic encryption will be introduced as dedicated experimental modules.

## Security Evaluation

The platform aims to evaluate security controls using measurable indicators, including attack prevention rate, detection rate, false positives, false negatives, execution latency, and cryptographic integrity verification.

Results will be documented alongside test scenarios, software versions, configurations, and reproducible evidence.

## Project Status

Early development. Architecture, implementation, and security evaluations are evolving.

## Disclaimer

KazyxGuard is intended for defensive security research, authorized testing, and educational purposes. Experimental results do not constitute a guarantee of production-grade security.


## Run the Zero Trust file-access demo

The first end-to-end slice contains a policy decision engine and a file-access enforcement point. The demo shows explicit allow, explicit deny, default deny, path traversal rejection, and audit events.

```bash
python -m pip install -e ".[dev]"
python examples/demo_protected_files.py
pytest -q
ruff check .
```

See [the demo guide](docs/DEMO_ZERO_TRUST.md) for expected results and security limitations. This is a local prototype, not a production Zero Trust deployment; the caller-provided subject is not authenticated yet.

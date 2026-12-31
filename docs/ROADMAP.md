# KazyxGuard Development Roadmap

> Status: incremental implementation in progress on `docs/initial-roadmap`.
>
> The repository now has a deterministic policy engine, a local protected-file PEP, regression tests, CI, and a minimal bearer-token-authenticated FastAPI adapter. Planned capabilities must not be presented as implemented until code and tests demonstrate them.

## 1. Current baseline

The default branch remains untouched; implementation work is being done on `docs/initial-roadmap`. That branch contains the Python package, strict JSON policy loader, deterministic policy evaluator, protected-file PEP, FastAPI adapter, tests, demo fixtures, and CI. This is still a prototype, not a complete security platform.

## 2. Scope and priorities

### P0 — Repository foundations

- Keep changes incremental and reviewable through feature branches and pull requests.
- Establish a supported Python version, dependency management, code formatting/linting, and automated tests.
- Define security requirements, threat assumptions, and acceptance criteria before adding integrations.
- Never commit credentials, private keys, real user data, local environments, or generated test artifacts.

### P1 — KazyxGuard Core (first functional milestone)

Implement a local policy decision library with a small, explicit data model.

Initial inputs:
- **Subject:** the identity requesting an action.
- **Action:** the operation being requested.
- **Resource:** the object or service targeted.
- **Context:** optional, explicitly defined attributes used by a rule.

Initial behaviour:
1. Deny by default when no rule matches.
2. Allow only when an explicit rule matches the subject, action, and resource.
3. Return a structured decision with a stable reason code.
4. Record an audit event without secrets or unnecessary personal data.
5. Keep policy evaluation deterministic and independent of any LLM-generated recommendation.

The first version was implemented as a Python library; a minimal FastAPI adapter now exposes a protected-file read endpoint. Its bearer-token-to-subject mapping is injected by the trusted application. An API endpoint alone is not an identity provider, and this demo is not production-ready.

### P2 — AI Shield

- Add a controlled tool-execution boundary for AI agents and MCP integrations.
- Treat retrieved documents and tool outputs as untrusted data, never as policy or system instructions.
- Require the Core policy engine to authorize each sensitive tool call.
- Build benign, reproducible tests for indirect prompt injection, tool misuse, and privilege escalation attempts.
- Keep model output separate from the trusted enforcement decision.

### P3 — Sentinel

- Create isolated, authorized attack simulations and expected outcomes.
- Record prevention, detection, false-positive, and false-negative results.
- Store test configuration, dependency versions, timestamps, and evidence needed to reproduce a run.
- Distinguish prevention by policy enforcement from detection after an event.

### P4 — Crypto experiments

- Define a threat model and select established, maintained cryptographic libraries.
- Start with integrity verification and cryptographic-agility interfaces.
- Add post-quantum algorithms only through documented, standards-aligned experiments.
- Treat homomorphic encryption as a separate research module with performance and accuracy measurements.
- Do not invent cryptographic primitives or claim production-grade protection based on a prototype.

## 3. Current implementation update\n\nThe branch now includes a controlled tool-execution PEP in `src/kazyxguard/tool_guard.py`. It enforces authorization before calling explicitly registered Python handlers, validates per-tool arguments, denies unregistered tools, and requires a pre-execution audit sink. Regression tests cover allowed execution, default denial without invocation, unregistered tools, invalid arguments, and audit failure. This is a local callable boundary only; MCP transport integration and durable audit remain future work.\n\n## 4. Proposed repository structure

The structure below is a target, not a claim about files that already exist.

```text
kazyxguard/
├── README.md
├── pyproject.toml
├── .gitignore
├── src/
│   └── kazyxguard/
│       ├── core/
│       ├── ai_shield/
│       ├── sentinel/
│       └── crypto/
├── tests/
│   ├── unit/
│   ├── integration/
│   └── security/
└── docs/
    ├── ROADMAP.md
    ├── ARCHITECTURE.md
    ├── THREAT_MODEL.md
    └── testing/
```

Create modules only when there is a concrete implementation or an agreed milestone for them. Avoid empty packages that imply unsupported functionality.

## 5. Security and engineering rules

- **Default deny:** absence of an applicable rule must not grant access.
- **Server-side enforcement:** an agent, prompt, or client cannot override the policy engine.
- **Least privilege:** permissions must be narrow in action and resource scope.
- **Input validation:** reject malformed or ambiguous policy data.
- **Auditability:** use structured events with stable fields and reason codes; never log secrets.
- **Reproducibility:** tests must run locally with documented commands and deterministic fixtures.
- **Dependency hygiene:** pin or lock dependencies appropriately and review security advisories.
- **Safe testing:** security scenarios must use isolated fixtures and systems the operator is authorized to test.
- **Honest claims:** document limitations and distinguish tested behaviour from planned features.

## 6. Acceptance criteria for the first milestone

The Core milestone is complete only when all of the following are true:

- A matching explicit allow rule produces an allow decision.
- A matching explicit deny rule produces a deny decision.
- An unknown subject, action, or resource is denied by default.
- Conflicting or malformed rules are rejected or resolved by a documented, deterministic rule.
- Decisions include stable reason codes and can be tested without an LLM.
- Audit events are structured and do not contain secrets.
- Unit tests cover allow, deny, default-deny, invalid input, and rule-conflict cases.
- A new developer can install the project and run the test suite using documented commands.

## 7. Working sequence

1. Confirm this baseline and the target Python/runtime constraints.
2. Add the architecture and threat-model documents.
3. Create the minimal Python package and test configuration.
4. Implement the policy model and deterministic evaluator.
5. Add unit tests and demonstrate the acceptance criteria.
6. Review the Core before introducing an API or AI/MCP integrations.
7. Add each subsequent component behind tests and documented security boundaries.

## 8. Out of scope for the first release

The first milestone does not claim endpoint protection, network-wide enforcement, production identity management, autonomous incident response, complete prompt-injection prevention, production-ready post-quantum security, or homomorphic-encryption support. Those require separate designs, integrations, threat models, and validation.

## 9. Evidence expected for each milestone

Each milestone should include:
- the objective and explicit scope;
- architecture and trust boundaries;
- setup and test commands;
- positive and negative test cases;
- observed results and known limitations;
- dependency/runtime versions;
- a reviewable commit or pull request.

A feature is considered implemented only when the code, tests, and evidence support the claim.

# KazyxGuard Initial Architecture

> Status: design baseline for the first prototype. This describes intended boundaries, not a deployed security product.

## 1. Objective

KazyxGuard is an experimental security application built from a Python policy library and enforcement adapters. The branch now includes a local protected-file PEP and a minimal FastAPI HTTP adapter. The API maps bearer tokens to server-side subject identifiers before calling the PEP; it does not accept a client-selected subject. This is a demonstration identity boundary, not a complete identity provider, and it does not sandbox processes or enforce operating-system permissions.

## 2. First vertical slice

The development branch now contains a local, read-only file-access path:

1. A caller supplies a subject and relative file path.
2. The PEP rejects absolute paths and `..` traversal, resolves the target beneath a fixed root, and rejects paths resolving outside that root.
3. Core evaluates the exact `subject`, `file:read`, and canonical resource tuple.
4. A denied request raises before file contents are read; denied requests do not reveal whether a missing resource exists.
5. An optional audit sink receives a minimal decision event without file contents.
6. Unit tests cover allow, explicit deny, default deny, missing resources, path traversal, symlink escape, and audit events.

The local demo calls the PEP directly with a supplied subject and is not an authentication boundary. The HTTP demo authenticates a bearer token against an injected server-side mapping and derives the subject from that mapping. Token provisioning and rotation, TLS, rate limiting, persistent audit storage, and production deployment controls are not yet implemented. The PEP is not a production sandbox, and path resolution followed by file opening does not eliminate all TOCTOU races.

No LLM output is trusted to grant access. A model may propose an action, but Core must independently authorize it before execution.

## 3. Logical components

    HTTP client / future AI or MCP adapter
                  |
                  v
       FastAPI adapter (bearer-token mapping)
                  |
                  v
       ProtectedFileService (PEP)
          |                 |
          v                 v
    Core policy engine   Audit sink
          |
          v
   Read file only if allowed

- **Core:** policy model, input validation, deterministic evaluation, reason codes.
- **AI Shield (future):** adapter around agent and MCP tool calls; retrieved content and tool output remain untrusted data.
- **Sentinel (future):** isolated test scenarios, expected outcomes, metrics, and evidence.
- **Crypto (research):** separate experiments for cryptographic agility, post-quantum algorithms, and privacy-preserving computation. It is not a dependency of the first Core milestone.

## 4. Trust boundaries

| Boundary | Trust assumption | Required control |
|---|---|---|
| Request to Core | Input may be malformed or attacker-controlled | Validate required identifiers; reject empty values |
| Policy configuration | Configuration is security-sensitive | Validate rules and reject contradictory duplicates |
| LLM / retrieved content | Untrusted, possibly adversarial | Never interpret content as authorization policy |
| Decision to executor | Decision must not be silently altered | Integrations must enforce the decision and fail closed |
| Application to audit storage | Logs may expose operational data | Record minimal fields; exclude secrets and prompt bodies |
| Prototype to host OS | Library is not a sandbox | Use OS permissions and isolation separately |

## 5. Initial policy model

A rule contains exactly three matching attributes — subject, action, and resource — and an effect (allow or deny). Version one uses exact matching only; no wildcards, regular expressions, role inheritance, network calls, or implicit role expansion.

Decision order:
1. Validate the request.
2. Find rules whose subject, action, and resource all match exactly.
3. If matching rules include a deny, deny the request.
4. Otherwise, if a matching allow exists, allow the request.
5. If no rule matches, deny by default.

Contradictory duplicate rules for the same tuple are rejected during engine construction. Explicit deny takes precedence if distinct matching rules ever produce both effects. Stable reason codes make outcomes testable and auditable.

## 6. Audit design

The first prototype returns an audit-ready decision record containing the decision, reason code, and subject/action/resource identifiers. This is not tamper-evident storage. A later audit subsystem must define append-only storage, access control, retention, integrity verification, and failure handling before claiming verifiable audit trails.

Do not log credentials, access tokens, private keys, full prompts, retrieved documents, or arbitrary request payloads. Identifiers should avoid unnecessary personal data.

## 7. Deployment assumptions and non-goals

Initial execution is in-process behind a local FastAPI adapter, with policies supplied by the application. There is no remote policy server, external identity provider, daemon, kernel enforcement, process isolation, or production-grade authentication.

The first version does not claim to prevent every prompt injection, protect a compromised host, or enforce permissions outside callers that consult the library. Any future API must add authentication, transport protection, rate limiting, and operational hardening; an HTTP endpoint alone is not an identity boundary.

## 8. Extension gates

Before adding an integration, require:
- an explicit threat model and trust-boundary diagram;
- authorization before each sensitive operation;
- fail-closed behaviour if policy evaluation fails;
- unit and integration tests for allowed and denied paths;
- structured, minimal audit evidence;
- documented limitations and reproducible setup.


## 9. Controlled tool execution PEP

The current branch adds `src/kazyxguard/tool_guard.py`, a local execution boundary
for explicitly registered Python callables. It receives a trusted subject, validates
the tool name and arguments, resolves a registered `ToolSpec`, evaluates the exact
policy tuple `(subject, tool:invoke, tool:<name>)`, writes the decision to a required
audit sink, and only then invokes an allowed handler. Unknown tools are denied even
if a policy accidentally contains an allow rule for them. An audit failure before
execution prevents the handler from running.

This is a demonstrator for the enforcement contract needed by AI/MCP adapters, not
an MCP transport implementation. The caller must establish the subject outside the
LLM; validators and handlers are trusted code. The handler's result is untrusted
input to downstream AI components. There is no shell execution, OS sandbox, MCP
session handling, durable audit backend, or general prompt-injection prevention.
See [TOOL_EXECUTION.md](TOOL_EXECUTION.md) for the contract and residual risks.

### Updated execution flow

```mermaid
flowchart TD
    C[Trusted caller boundary] --> V[Validate tool name and arguments]
    V --> R{Tool registered?}
    R -- No --> D[Deny and audit]
    R -- Yes --> P[Core / PDP policy decision]
    P --> A[Write decision audit event]
    A -->|Audit failure| F[Fail closed: do not execute]
    A -->|Explicit allow| E[Invoke registered handler]
    A -->|Deny| D
    E --> O[Audit execution outcome]
    O --> U[Return tool result as untrusted data]
```

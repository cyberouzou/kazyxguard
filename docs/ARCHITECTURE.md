# KazyxGuard Architecture

**Status:** implemented experimental baseline on `main`; not a production security product.

## Purpose

KazyxGuard is a modular Python security service that demonstrates a Zero Trust authorization path for a narrow set of operations. It is not a network-wide policy enforcement system, endpoint protection agent, OS sandbox, or complete AI security gateway.

## Current execution path

```mermaid
flowchart TD
    C[Caller / HTTP client] --> I[API identity mapping]
    I --> F[File PEP]
    C2[Trusted application caller] --> T[Registered-tool PEP]
    F --> P[Core policy decision point]
    T --> P
    P --> D{Explicit allow?}
    D -- No --> N[Deny]
    D -- Yes --> A[Pre-operation audit if configured]
    A --> E[Bounded protected operation]
    E --> R[Return result as untrusted data]
```

### Core / policy decision point

- Rules match exact `subject`, `action`, and `resource` tuples.
- Explicit deny is enforced; no matching rule means default deny.
- Policy documents are strictly validated and duplicate JSON keys are rejected.
- The evaluator is deterministic and independent of any LLM recommendation.
- The engine does not authenticate subjects or enforce host permissions on its own.

### File policy enforcement point

- Rejects absolute paths, backslashes, empty path components, `.`, and `..`.
- Evaluates policy before touching the requested target, reducing resource-existence disclosure for denied requests.
- On supported POSIX systems, traverses from a directory descriptor using `O_NOFOLLOW` and directory-relative opens. Symlink components and non-regular files are rejected.
- Reads at most 1 MiB by default; the limit is configurable.
- The root directory and its parent directories must be controlled by a trusted administrator.
- A callable audit sink is mandatory and receives the decision before the file is opened. If the sink fails, the file operation is not attempted. Production deployments must still provide durable, access-controlled storage.

### HTTP API adapter

- Maps a configured bearer token to a server-side subject; callers cannot select their own identity.
- Requires configured ASCII tokens of at least 32 characters. Generate tokens using a cryptographically secure random generator.
- Uses constant-time token comparison for candidate matches.
- Sets `Cache-Control: no-store`, `Pragma: no-cache`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`.
- The example runner binds to `127.0.0.1`; this is not a substitute for TLS, token lifecycle management, rate limiting, or production identity infrastructure.

### Controlled tool executor

- Allows only explicitly registered Python callables.
- Validates tool names and delegates argument validation to trusted per-tool validators.
- Evaluates `(subject, tool:invoke, tool:<name>)` before invoking a handler.
- Rejects unregistered tools even if an accidental allow rule exists.
- Requires a pre-execution audit sink; if that write fails, the handler is not called.
- It is not an MCP transport, shell sandbox, or general prompt-injection defense. Handler code is trusted and must enforce its own resource/time limits.

## Trust boundaries

| Boundary | Risk | Required control |
|---|---|---|
| Caller → identity mapping | Forged or stolen identity | Server-side authentication mapping; never accept subject from model/request parameters |
| Policy file → Core | Malformed or ambiguous policy | Strict schema, duplicate-key rejection, size limit, controlled file permissions |
| Core → PEP | Decision bypass or confusion | All protected operations must pass through the PEP; default deny |
| Filesystem path → file descriptor | Traversal, symlink substitution, special files | Validate components, descriptor-relative traversal, no-follow flags, regular-file check, bounded read |
| PEP → audit | Lost or sensitive records | Minimal event schema; configure reliable sink; define fail-closed behaviour |
| LLM/RAG → tool executor | Prompt injection and confused deputy | Treat model/retrieved/tool output as untrusted; authorize each action independently |
| Application → host OS | Privilege escalation outside PEP | Least-privilege OS account, filesystem permissions, process/container isolation, network controls |

## Audit and privacy

Events record decision metadata, not file contents, bearer tokens, prompts, or arbitrary request payloads. The current example audit output is not durable or tamper-evident. Production-grade audit requires append-only or integrity-protected storage, access control, retention, recovery, and tested behaviour during storage failure.

## Not implemented / not claimed

- MCP client/server transport integration.
- External identity provider, token rotation/revocation, TLS termination, rate limiting.
- Durable tamper-evident audit backend.
- OS sandbox, kernel enforcement, endpoint/network-wide enforcement.
- General prevention of indirect prompt injection.
- Production post-quantum cryptography or homomorphic encryption.
- Production readiness or formal security certification.

These are separate milestones requiring implementation, threat analysis, and tests before they can be described as implemented.

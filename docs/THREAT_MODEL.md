# KazyxGuard Initial Threat Model

> Status: initial prototype threat model. Revise this document whenever integrations are added.

## 1. Assets

- **Authorization integrity:** only explicitly permitted actions should be allowed.
- **Policy integrity:** rules must not be silently weakened or ambiguously interpreted.
- **Protected resources:** tools, files, services, and data future adapters may expose.
- **Audit evidence:** decisions and test outcomes needed to investigate failures.
- **Secrets and sensitive content:** credentials, private keys, tokens, prompts, retrieved documents, and user data.

## 2. Security objectives

1. Deny requests when no exact allow rule matches.
2. Reject malformed identifiers and contradictory policy configuration.
3. Produce deterministic decisions with stable reason codes.
4. Avoid including secrets or full untrusted content in audit records.
5. Keep authorization independent from model-generated text or tool output.
6. Make limitations explicit: a library can only govern operations whose callers enforce its decisions.

## 3. Adversaries and failure sources

- A user or process submitting malformed or unauthorized requests.
- A malicious or compromised AI agent attempting to invoke a tool outside its permissions.
- Indirect prompt injection embedded in retrieved documents, web pages, repository files, or tool responses.
- A developer accidentally configuring overly broad or contradictory rules.
- A compromised integration that ignores or changes the Core decision.
- An operator who can alter local policy or logs.

The prototype does not defend against a fully compromised host, malicious administrator, arbitrary memory modification, or an executor that bypasses the policy engine. The HTTP demo's bearer-token mapping is a basic local identity binding, not a production identity provider.

## 4. Threats and mitigations

| Threat | Example | Prototype mitigation | Residual risk |
|---|---|---|---|
| Unauthorized action | Unknown subject requests a sensitive action | Exact matching and default deny | Local library callers can still assert a subject; HTTP demo relies on a configured bearer token |
| Policy ambiguity | Same tuple has allow and deny | Reject contradictory duplicates; deny wins across matching rules | Complex policy composition needs separate specification |
| Malformed input | Empty or whitespace-only identifiers | Validate identifiers and fail closed | Richer inputs need additional schema validation |
| Prompt injection | Retrieved text tells an agent to exfiltrate a file | Core does not treat text as policy | No AI/MCP adapter exists yet; model behaviour itself is not controlled |
| Decision bypass | Integration executes after a deny result | File PEP and controlled tool PEP stop before the handler on denial; regression tests assert no call | A library cannot stop a caller that bypasses these PEPs |\n| Unregistered tool invocation | Agent requests a tool not configured by the operator | Controlled tool PEP denies unregistered tools before execution | Registered handlers remain trusted code and require least privilege |\n| Audit backend failure | Audit sink fails before a sensitive tool invocation | Controlled tool PEP fails closed before invoking the handler | Failure after execution cannot roll back the completed operation |
| Audit leakage | Logs include tokens or full prompts | Minimal decision record only | Caller may separately log sensitive data |
| Policy tampering | Local policy is modified | Out of scope for in-memory prototype | Future policy loading needs permissions and integrity controls |
| Denial of service | Repeated HTTP requests or huge policies | Policy files are size-limited; API demo binds to loopback | Rate limiting, quotas, and production server hardening are not implemented |
| Token theft or reuse | An attacker obtains the demo bearer token | Token is required and mapped server-side; token comparison is constant-time | No rotation, revocation, short-lived tokens, TLS termination, or external identity provider |
| Network exposure | Operator binds demo API to a public interface | Example runner explicitly binds to 127.0.0.1 | Deployment configuration can bypass this safety; do not expose the demo directly |

## 5. Trust boundaries

- **Request boundary:** all request fields are untrusted until validated; the HTTP endpoint accepts no client-supplied subject.
- **Identity boundary:** the API maps a bearer token to a subject using trusted server-side configuration; token provisioning and revocation are outside the current prototype.
- **Policy boundary:** rules are security-sensitive configuration and must be validated.
- **AI content boundary:** model output, retrieved content, and tool responses are data, not authorization instructions.
- **Enforcement boundary:** the component performing the operation must consult and obey the decision.
- **Audit boundary:** logs can be sensitive and need separate access and retention controls.

## 6. Security invariants to test

- No matching allow rule means deny.
- A matching explicit deny rule means deny.
- A matching allow rule only grants the exact subject/action/resource tuple.
- Contradictory duplicate rules cannot be loaded.
- Empty or whitespace-only identifiers cannot produce an allow decision.
- A policy decision does not depend on an LLM or network service.
- Audit output contains no arbitrary request payload or secret field.

## 7. Verification plan

Unit tests for the first Core milestone must cover exact-match allow, explicit deny, default deny, non-matching subject/action/resource, deny precedence, contradictory duplicate rules, invalid identifiers, stable reason codes, and minimal decision records.

For future AI/MCP integration tests, use mock tools and synthetic prompt-injection strings. Verify that untrusted content cannot change policy and that denied calls never reach the tool executor. Do not test against systems without authorization.

## 8. Assumptions and open questions

- The local library/demo caller is responsible for supplying a subject; it is not authenticated. The HTTP adapter binds a bearer token to a fixed subject through trusted in-process configuration, but this is not production identity management.
- Policy configuration is supplied by the application, but validation is still required.
- The prototype is a library plus a minimal local HTTP adapter, not a host security boundary.
- Audit output is structured but not yet cryptographically tamper-evident.
- Wildcards, roles, external identity providers, token rotation/revocation, TLS deployment, persistent tamper-evident audit storage, and OS-level enforcement are deliberately deferred.


## 9. Additional controls for the controlled tool PEP

- **Asset:** integrity of the boundary between an AI-generated proposal and actual tool execution.
- **Scenario:** an agent proposes a tool name or arguments that are not configured or authorized.
- **Controls:** explicit registry, per-tool argument validator, exact policy tuple, required pre-execution audit write, default deny, and tests asserting the handler was not called on denial or pre-execution audit failure.
- **Detection/evidence:** structured authorization decision event and tests in `tests/test_tool_guard.py`.
- **Residual risk:** the subject must be established by a trusted caller; Python handlers and validators are trusted code; audit persistence and integrity depend on the sink; the component does not implement MCP transport or isolate a handler from the host.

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

The prototype does not defend against a fully compromised host, malicious administrator, arbitrary memory modification, or an executor that bypasses the policy engine.

## 4. Threats and mitigations

| Threat | Example | Prototype mitigation | Residual risk |
|---|---|---|---|
| Unauthorized action | Unknown subject requests a sensitive action | Exact matching and default deny | Subject may be spoofed unless integration authenticates it |
| Policy ambiguity | Same tuple has allow and deny | Reject contradictory duplicates; deny wins across matching rules | Complex policy composition needs separate specification |
| Malformed input | Empty or whitespace-only identifiers | Validate identifiers and fail closed | Richer inputs need additional schema validation |
| Prompt injection | Retrieved text tells an agent to exfiltrate a file | Core does not treat text as policy | No AI/MCP adapter exists yet; model behaviour itself is not controlled |
| Decision bypass | Integration executes after a deny result | Enforcement adapter must stop execution | A library cannot stop a caller that ignores its decision |
| Audit leakage | Logs include tokens or full prompts | Minimal decision record only | Caller may separately log sensitive data |
| Policy tampering | Local policy is modified | Out of scope for in-memory prototype | Future policy loading needs permissions and integrity controls |
| Denial of service | Repeated requests or huge policies | No remote service in first milestone | Rate limits and resource bounds needed for future service adapters |

## 5. Trust boundaries

- **Request boundary:** all request fields are untrusted until validated.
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

- The initial caller is responsible for authenticating the subject. Until identity binding exists, the subject string is only an asserted identifier.
- Policy configuration is supplied by the application, but validation is still required.
- The prototype is a library, not a host security boundary.
- Audit output is structured but not yet cryptographically tamper-evident.
- Wildcards, roles, policy files, identity providers, remote APIs, and OS-level enforcement are deliberately deferred.

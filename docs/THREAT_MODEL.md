# KazyxGuard Threat Model

**Status:** threat model for the experimental baseline on `main`. Revisit whenever a new adapter, executor, or deployment mode is introduced.

## 1. Assets

- **Authorization integrity:** only explicitly permitted operations should execute.
- **Policy integrity:** rules must not be silently weakened or ambiguously interpreted.
- **Protected resources:** files and explicitly registered Python tools.
- **Audit evidence:** decisions and execution outcomes needed to investigate failures.
- **Secrets and sensitive content:** credentials, private keys, tokens, prompts, retrieved documents, and user data.

## 2. Security objectives

1. Deny requests when no exact allow rule matches.
2. Reject malformed identifiers and ambiguous policy configuration.
3. Produce deterministic decisions with stable reason codes.
4. Require a pre-operation audit write for protected-file reads and tool execution.
5. Avoid recording secrets, file contents, prompts, tool arguments, or arbitrary request payloads in audit events.
6. Keep authorization independent from model-generated text or tool output.
7. Make residual risks explicit: the application controls only operations routed through its PEPs.

## 3. Adversaries and failure sources

- A user or process submitting malformed or unauthorized requests.
- A malicious or compromised AI agent attempting to invoke a tool outside its permissions.
- Indirect prompt injection embedded in retrieved documents, web pages, repository files, or tool responses.
- A developer accidentally configuring overly broad or contradictory rules.
- A compromised integration that ignores or changes the Core decision.
- An operator who can alter local policy, protected files, or logs.
- Dependency or workflow compromise in the software supply chain.

The prototype does not defend against a fully compromised host, malicious administrator, arbitrary memory modification, or an executor that bypasses the policy engine. The API token map is a local identity adapter, not production identity management.

## 4. Threats and mitigations

| Threat | Prototype mitigation | Residual risk |
|---|---|---|
| Unauthorized action | Exact matching, explicit deny, default deny | Direct library callers can assert a subject; only the API maps a bearer token to a server-side subject |
| Policy ambiguity or malformed policy | Strict schema, duplicate JSON-key rejection, size limit, conflicting-rule rejection | Local policy file permissions and integrity remain deployment responsibilities |
| Prompt injection | Model output is not an authorization decision; tool PEP independently checks policy | No actual MCP transport integration or general prompt-injection prevention is implemented |
| Decision bypass | File and tool PEPs stop before the protected operation on denial | A caller can bypass the PEP entirely unless the surrounding system forces all access through it |
| Path traversal | Reject absolute paths, backslashes, empty components, `.`, and `..` | Filesystem root and parent directories must be administrator-controlled |
| Symlink substitution | Descriptor-relative POSIX opens with `O_NOFOLLOW`; reject symlink components | Platform support is required; host compromise and privileged filesystem changes are outside scope |
| Special or oversized file | Require a regular file and bound reads to 1 MiB by default | Resource limits for other operation types are not yet implemented |
| Audit failure before operation | Mandatory file audit sink; required tool audit sink; fail closed if pre-operation write raises | Sink reliability and persistence depend on its implementation |
| Audit failure after tool execution | Dedicated error warns that the tool ran and must not be automatically retried | Side effects cannot be rolled back; durable transaction/idempotency controls are not provided |
| Audit leakage | Minimal events exclude file content, tokens, prompts, and tool arguments | Other application code may log sensitive data independently |
| Token theft or reuse | Strong token length requirement, server-side subject mapping, constant-time candidate comparison | No rotation/revocation, expiry, TLS termination, or external identity provider |
| Denial of service | Policy size limit, bounded file reads, local loopback demo | API rate limits, quotas, and production server hardening are absent |
| Dependency compromise | GitHub Actions validation and Dependabot update proposals | No lockfile or complete software supply-chain attestation; updates require review |

## 5. Trust boundaries

- **Request boundary:** all request fields are untrusted until validated.
- **Identity boundary:** the API maps configured bearer tokens to server-side subjects; provisioning and revocation are outside the current prototype.
- **Policy boundary:** rules are security-sensitive configuration and must be validated and access-controlled.
- **AI content boundary:** model output, retrieved content, and tool responses are data, not authorization instructions.
- **Enforcement boundary:** the component performing the operation must consult and obey the policy decision.
- **Audit boundary:** logs may be sensitive and need separate access, retention, integrity, and recovery controls.
- **Host boundary:** Python-level enforcement is not a sandbox and does not replace Unix permissions, process isolation, or network controls.

## 6. Security invariants to test

- No matching allow rule means deny.
- A matching explicit deny rule means deny.
- An allow rule grants only the exact subject/action/resource tuple.
- Contradictory duplicate rules cannot be loaded.
- Invalid identifiers and malformed policy input cannot produce an allow decision.
- An unregistered tool cannot execute, even if a policy contains an accidental allow rule.
- Invalid tool arguments never reach the handler and are audited as rejected.
- Failure of the required pre-operation audit prevents the protected operation.
- Symlink components, traversal, non-regular files, and oversized reads are rejected.
- Audit events exclude arbitrary arguments, file contents, and credentials.

## 7. Verification plan

CI runs unit/integration tests, both demonstration scripts, and Ruff across supported Python versions. Tests use synthetic files and mock handlers only. Future MCP tests must verify that untrusted content cannot change policy and that denied calls never reach the tool executor. Do not test against systems without authorization.

## 8. Assumptions and deferred controls

- The protected root and all parent directories are controlled by a trusted administrator.
- The API demo is bound to loopback and must not be exposed directly to untrusted networks.
- Audit sinks must be implemented and operated reliably; current sample output is not durable or tamper-evident.
- External identity, token rotation/revocation, TLS ingress, rate limiting, persistent audit storage, OS-level enforcement, and actual MCP transport are deferred.
- Post-quantum cryptography and homomorphic encryption are research goals, not implemented protections.

# Policy engine contract

## Purpose

The policy engine is a deterministic, in-process authorization decision point. Given a subject, action, and resource, it returns an explicit allow or deny decision with a reason code.

It is not, by itself, an enforcement point: it does not authenticate the subject, intercept arbitrary operating-system operations, isolate a process, or stop code that bypasses the caller and invokes a resource directly.

## Request model

Every request contains exactly three identifiers:

- `subject`: the principal requesting an operation, such as `agent:research`.
- `action`: the operation being requested, such as `file:read`.
- `resource`: the named target, such as `docs/public.txt`.

Identifiers must be non-empty strings and must not contain surrounding whitespace. Matching is exact and case-sensitive. The engine does not normalize paths, resolve aliases, expand wildcards, or infer identities.

## Rule model

A rule consists of the same three identifiers and one effect: `allow` or `deny`.

- Rules with the same tuple and the same effect are redundant but accepted.
- Rules with the same tuple and conflicting effects are rejected when the engine is constructed.
- Unknown effects and invalid identifiers are rejected.
- The configured rules are snapshotted at construction; later changes to the caller's input list do not change engine behavior.

## Decision semantics

| Condition | Result | Reason code |
|---|---|---|
| Exact matching rule with effect `allow` | Allow | `EXPLICIT_ALLOW` |
| Exact matching rule with effect `deny` | Deny | `EXPLICIT_DENY` |
| No matching rule | Deny | `DEFAULT_DENY` |

Because conflicting rules are rejected at initialization, a request cannot match both an allow and a deny rule for the same tuple.

## Complexity

Rules are indexed by the exact `(subject, action, resource)` tuple during construction. Evaluation uses a dictionary lookup, giving expected constant-time lookup under normal Python hash-table behavior. Construction is linear in the number of rules, excluding hash-collision pathologies.

## Audit event

`Decision.to_audit_event()` returns a minimal dictionary containing the event type, boolean decision, reason code, subject, action, and resource. It does not include prompts, tokens, arbitrary arguments, or tool output.

The returned dictionary is a representation for the caller to serialize or store. The engine does not provide durable storage, tamper resistance, timestamps, request correlation, or delivery guarantees.

## Integration requirements

A future enforcement adapter must:

1. Obtain the subject identity from a trusted source rather than blindly trusting a caller-supplied string.
2. Validate and canonicalize resource identifiers according to the resource type before evaluating the policy.
3. Evaluate the policy before performing the protected side effect.
4. Fail closed if policy evaluation or policy loading fails.
5. Ensure the protected operation cannot be reached through an unguarded alternate path within the intended trust boundary.
6. Emit audit events without recording secrets or unnecessary sensitive payloads.
7. Test both successful operations and proof that denied operations do not execute.

## Current limitations

- No identity authentication or authorization delegation.
- No wildcard, role, group, time-based, or network-context policy semantics.
- No policy reload, signature verification, or secure policy distribution.
- No operating-system enforcement, sandbox, or complete filesystem race protection.
- No persistent audit backend.

These limitations are deliberate for the initial prototype and must not be represented as implemented features.

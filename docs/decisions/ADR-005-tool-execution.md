# ADR-005: Authorize local tool execution before invoking handlers

- **Status:** Accepted for the experimental MVP
- **Date:** 2026-12-31

## Context

KazyxGuard must prove that a model-generated action cannot directly execute merely
because an agent proposed it. The existing deterministic policy engine and file
PEP provide a basis, but AI/MCP tool execution needs a separate enforcement boundary.

## Decision

Implement a local `ControlledToolExecutor` around an explicit registry of
`ToolSpec` callables. Each tool supplies an argument validator. The executor uses
the exact subject/action/resource tuple `(subject, "tool:invoke", "tool:<name>")`,
emits an authorization event before execution, and fails closed if that audit write
fails. Unregistered tools are denied regardless of an accidental allow rule.

## Options considered

- **Let the agent call arbitrary Python or shell:** rejected because it exposes
  an unbounded execution surface and gives no reliable enforcement point.
- **Use a remote policy service:** deferred because the MVP is local and does not
  require network-dependent decisions.
- **Implement a full MCP gateway immediately:** deferred until the local PEP
  contract is tested; protocol transport, session lifecycle, errors, and timeouts
  deserve a separate integration.
- **Use the existing Core as an in-process library:** selected because it is
  deterministic, independently testable, and has no model or network dependency.

## Consequences

The design is small, testable, and denies before execution. The caller must
establish identity from a trusted source; the policy engine is not an authenticator.
Tool handlers and validators are trusted code and must remain narrowly scoped.
The audit sink is required, but its durability and integrity are not guaranteed by
this interface. A post-execution audit failure cannot undo the operation.

## Verification

Tests cover allowed invocation, default-deny with no handler call, unregistered
tools, argument-validation failure, invalid registry configuration, and pre-execution
audit failure. CI results must be checked for the commit that contains these tests.

## Revisit when

A real MCP transport, multi-process deployment, per-tool timeout/cancellation,
OS-level sandboxing, or durable audit requirements are introduced.

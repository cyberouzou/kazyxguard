# Controlled tool execution contract

## Purpose and status

`src/kazyxguard/tool_guard.py` implements a local Policy Enforcement Point (PEP)
for explicitly registered Python callables. It demonstrates the security boundary
needed before a future AI-agent or MCP adapter. It is **not** a complete MCP
gateway, a shell sandbox, or a general process-isolation mechanism.

## Contract

- A tool is made available only through an administrator-supplied `ToolSpec`.
- Tool names are constrained to a small identifier grammar; registry keys must
  match the specification name.
- Each tool has an application-defined argument validator. Invalid arguments
  never reach the handler.
- Authorization uses the exact tuple `(subject, "tool:invoke", "tool:<name>")`.
- A missing registration is denied even if an overly broad policy accidentally
  contains an allow rule for that name.
- The authorization event is sent to the required audit sink before execution.
  If that write fails, the handler is not invoked. A denial also prevents invocation.
- A separate event is emitted after successful handler execution. If this second
  audit write fails, the operation has already happened; the caller receives the
  audit error, but the operation cannot be rolled back by this component.

## Trust boundaries

The caller must supply a subject established by a trusted authentication layer.
Never take the subject or permissions from an LLM response, retrieved document,
tool output, or arbitrary client parameter. Handler implementations and argument
validators are trusted code and must remain narrowly scoped. Tool results are
untrusted data for any downstream model.

## Why this design

A local library is simpler to test and avoids a network hop on the critical
authorization path. A registry of explicit callables avoids arbitrary shell
execution and accidental tool discovery. The deterministic policy engine remains
independent from model vendors and HTTP frameworks. A required audit sink gives
the MVP a fail-closed pre-execution decision trail.

Alternatives such as a remote PDP, a message broker, Kubernetes, or a full MCP
proxy add operational complexity without a demonstrated need in this local MVP.
Re-evaluate them when independent deployment, multi-host scale, or protocol
interception becomes a real requirement.

## Limitations and next steps

This component currently has no network transport, MCP lifecycle handling,
per-tool rate limits, timeout/cancellation contract, OS sandbox, or persistent
audit backend. The audit sink's durability and integrity depend on its
implementation. It does not neutralize prompt injection; it limits the actions
that a model-driven caller can actually execute. The next integration should
wrap one local MCP test tool and prove that denied requests never reach it.

"""Policy-enforced execution boundary for explicitly registered tools.

This module is a local PEP for callable tools. It does not execute shell commands,
discover tools dynamically, or trust model output as an authorization decision.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from .core import Decision, PolicyEngine

AuditEvent = dict[str, str | bool]
AuditSink = Callable[[AuditEvent], None]
ToolHandler = Callable[[dict[str, object]], object]
ArgumentValidator = Callable[[dict[str, object]], bool]
_TOOL_NAME = re.compile(r"[a-z][a-z0-9_.-]{0,63}\Z")


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """A tool that an administrator explicitly makes available to the executor."""

    name: str
    handler: ToolHandler
    validate_args: ArgumentValidator

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not _TOOL_NAME.fullmatch(self.name):
            raise ValueError("tool name must match [a-z][a-z0-9_.-]{0,63}")
        if not callable(self.handler):
            raise ValueError("tool handler must be callable")
        if not callable(self.validate_args):
            raise ValueError("tool argument validator must be callable")


class PostExecutionAuditError(RuntimeError):
    """A tool ran, but its outcome could not be recorded; automatic retries are unsafe."""


class ControlledToolExecutor:
    """Authorize each registered tool call before executing its handler.

    The subject must come from a trusted caller boundary. The executor requires
    an audit sink and writes the authorization event before running a handler;
    if that audit write fails, the handler is not called. This is not a general
    sandbox: registered handlers must still enforce their own resource limits.
    """

    def __init__(
        self,
        policy: PolicyEngine,
        tools: Mapping[str, ToolSpec],
        audit_sink: AuditSink,
    ) -> None:
        if not callable(audit_sink):
            raise ValueError("an audit sink is required")
        snapshot = dict(tools)
        for key, spec in snapshot.items():
            if not isinstance(spec, ToolSpec) or key != spec.name:
                raise ValueError("tool registry keys must match ToolSpec names")
        self._policy = policy
        self._tools = snapshot
        self._audit_sink = audit_sink

    def invoke(self, subject: str, tool_name: str, arguments: dict[str, object]) -> object:
        """Validate, authorize, audit, then invoke one registered tool."""
        if not isinstance(tool_name, str) or not _TOOL_NAME.fullmatch(tool_name):
            raise ValueError("invalid tool name")
        if not isinstance(arguments, dict) or any(
            not isinstance(key, str) for key in arguments
        ):
            raise ValueError("tool arguments must be a dictionary with string keys")

        spec = self._tools.get(tool_name)
        resource = f"tool:{tool_name}"
        if spec is None:
            event: AuditEvent = {
                "event_type": "authorization_decision",
                "allowed": False,
                "reason_code": "TOOL_NOT_REGISTERED",
                "subject": subject,
                "action": "tool:invoke",
                "resource": resource,
            }
            self._audit_sink(event)
            raise PermissionError("TOOL_NOT_REGISTERED: access denied")

        # A validator is trusted application code. Any exception is fail-closed.
        try:
            valid_arguments = spec.validate_args(dict(arguments))
        except Exception as exc:
            self._audit_sink(
                {
                    "event_type": "authorization_decision",
                    "allowed": False,
                    "reason_code": "INVALID_ARGUMENTS",
                    "subject": subject,
                    "action": "tool:invoke",
                    "resource": resource,
                }
            )
            raise ValueError("tool arguments failed validation") from exc
        if not valid_arguments:
            self._audit_sink(
                {
                    "event_type": "authorization_decision",
                    "allowed": False,
                    "reason_code": "INVALID_ARGUMENTS",
                    "subject": subject,
                    "action": "tool:invoke",
                    "resource": resource,
                }
            )
            raise ValueError("tool arguments failed validation")

        decision: Decision = self._policy.evaluate(subject, "tool:invoke", resource)
        event = decision.to_audit_event()
        self._audit_sink(event)  # Fail closed: never execute before audit succeeds.
        if not decision.allowed:
            raise PermissionError(f"{decision.reason_code}: access denied")

        try:
            result = spec.handler(dict(arguments))
        except Exception:
            try:
                self._audit_sink(
                    {
                        "event_type": "tool_execution",
                        "allowed": True,
                        "reason_code": "HANDLER_FAILED",
                        "subject": subject,
                        "action": "tool:invoke",
                        "resource": resource,
                    }
                )
            except Exception as audit_exc:
                raise PostExecutionAuditError(
                    "tool handler failed and its outcome could not be audited"
                ) from audit_exc
            raise

        try:
            self._audit_sink(
                {
                    "event_type": "tool_execution",
                    "allowed": True,
                    "reason_code": "EXECUTED",
                    "subject": subject,
                    "action": "tool:invoke",
                    "resource": resource,
                }
            )
        except Exception as audit_exc:
            raise PostExecutionAuditError(
                "tool executed but outcome audit failed; do not retry automatically"
            ) from audit_exc
        return result

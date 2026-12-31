from __future__ import annotations

import pytest

from kazyxguard.core import Effect, PolicyEngine, PolicyRule
from kazyxguard.tool_guard import (
    ControlledToolExecutor,
    PostExecutionAuditError,
    ToolSpec,
)


def test_allowed_tool_is_executed_and_audited():
    calls = []
    events = []
    tool = ToolSpec(
        "echo",
        lambda args: calls.append(args["message"]) or args["message"],
        lambda args: set(args) == {"message"} and isinstance(args["message"], str),
    )
    executor = ControlledToolExecutor(
        PolicyEngine(
            [PolicyRule("agent:test", "tool:invoke", "tool:echo", Effect.ALLOW)]
        ),
        {"echo": tool},
        events.append,
    )

    assert executor.invoke("agent:test", "echo", {"message": "hello"}) == "hello"
    assert calls == ["hello"]
    assert events[0]["event_type"] == "authorization_decision"
    assert events[0]["allowed"] is True
    assert events[1]["event_type"] == "tool_execution"


def test_denied_tool_is_never_called():
    calls = []
    events = []
    tool = ToolSpec("danger", lambda args: calls.append(args), lambda args: True)
    executor = ControlledToolExecutor(PolicyEngine(), {"danger": tool}, events.append)

    with pytest.raises(PermissionError, match="DEFAULT_DENY"):
        executor.invoke("agent:test", "danger", {})

    assert calls == []
    assert events[0]["allowed"] is False
    assert events[0]["reason_code"] == "DEFAULT_DENY"


def test_unregistered_tool_is_denied_even_if_policy_would_allow():
    events = []
    executor = ControlledToolExecutor(
        PolicyEngine(
            [PolicyRule("agent:test", "tool:invoke", "tool:ghost", Effect.ALLOW)]
        ),
        {},
        events.append,
    )

    with pytest.raises(PermissionError, match="TOOL_NOT_REGISTERED"):
        executor.invoke("agent:test", "ghost", {})

    assert events[0]["reason_code"] == "TOOL_NOT_REGISTERED"
    assert events[0]["allowed"] is False


def test_invalid_arguments_never_reach_handler():
    calls = []
    events = []
    executor = ControlledToolExecutor(
        PolicyEngine(
            [PolicyRule("agent:test", "tool:invoke", "tool:echo", Effect.ALLOW)]
        ),
        {"echo": ToolSpec("echo", lambda args: calls.append(args), lambda args: False)},
        events.append,
    )

    with pytest.raises(ValueError, match="validation"):
        executor.invoke("agent:test", "echo", {"unexpected": True})

    assert calls == []
    assert events[0]["allowed"] is False
    assert events[0]["reason_code"] == "INVALID_ARGUMENTS"


def test_audit_failure_prevents_tool_execution():
    calls = []

    def fail_audit(event):
        raise OSError("audit unavailable")

    executor = ControlledToolExecutor(
        PolicyEngine(
            [PolicyRule("agent:test", "tool:invoke", "tool:echo", Effect.ALLOW)]
        ),
        {"echo": ToolSpec("echo", lambda args: calls.append(args), lambda args: True)},
        fail_audit,
    )

    with pytest.raises(OSError, match="audit unavailable"):
        executor.invoke("agent:test", "echo", {})

    assert calls == []


def test_tool_names_and_registry_keys_are_validated():
    with pytest.raises(ValueError, match="tool name"):
        ToolSpec("../shell", lambda args: None, lambda args: True)
    with pytest.raises(ValueError, match="registry keys"):
        ControlledToolExecutor(
            PolicyEngine(),
            {"different": ToolSpec("echo", lambda args: None, lambda args: True)},
            lambda event: None,
        )



def test_handler_failure_is_audited_without_recording_arguments():
    events = []

    def fail_handler(args):
        raise RuntimeError("handler failed")

    executor = ControlledToolExecutor(
        PolicyEngine(
            [PolicyRule("agent:test", "tool:invoke", "tool:fail", Effect.ALLOW)]
        ),
        {"fail": ToolSpec("fail", fail_handler, lambda args: True)},
        events.append,
    )

    with pytest.raises(RuntimeError, match="handler failed"):
        executor.invoke("agent:test", "fail", {"secret": "never-log-this"})

    assert events[0]["allowed"] is True
    assert events[1]["event_type"] == "tool_execution"
    assert events[1]["reason_code"] == "HANDLER_FAILED"
    assert "never-log-this" not in str(events)


def test_post_execution_audit_failure_warns_against_automatic_retry():
    calls = []

    def audit_sink(event):
        if event["event_type"] == "tool_execution":
            raise OSError("audit unavailable after execution")

    executor = ControlledToolExecutor(
        PolicyEngine(
            [PolicyRule("agent:test", "tool:invoke", "tool:once", Effect.ALLOW)]
        ),
        {"once": ToolSpec("once", lambda args: calls.append("called"), lambda args: True)},
        audit_sink,
    )

    with pytest.raises(PostExecutionAuditError, match="do not retry automatically"):
        executor.invoke("agent:test", "once", {})

    assert calls == ["called"]

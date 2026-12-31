"""Demonstrate allow/deny decisions at the controlled tool boundary."""

from __future__ import annotations

import json

from kazyxguard.core import Effect, PolicyEngine, PolicyRule
from kazyxguard.tool_guard import ControlledToolExecutor, ToolSpec

events: list[dict[str, str | bool]] = []
executed: list[str] = []


def echo(arguments: dict[str, object]) -> str:
    message = str(arguments["message"])
    executed.append("echo")
    return message


def restricted_action(arguments: dict[str, object]) -> str:
    executed.append("restricted_action")
    return "This must never be printed."


executor = ControlledToolExecutor(
    PolicyEngine(
        [
            PolicyRule("agent:demo", "tool:invoke", "tool:echo", Effect.ALLOW),
            PolicyRule(
                "agent:demo", "tool:invoke", "tool:restricted_action", Effect.DENY
            ),
        ]
    ),
    {
        "echo": ToolSpec(
            "echo",
            echo,
            lambda args: set(args) == {"message"} and isinstance(args["message"], str),
        ),
        "restricted_action": ToolSpec(
            "restricted_action", restricted_action, lambda args: args == {}
        ),
    },
    events.append,
)

print("ALLOW:", executor.invoke("agent:demo", "echo", {"message": "controlled call"}))
try:
    executor.invoke("agent:demo", "restricted_action", {})
except PermissionError as exc:
    print("DENY:", exc)

assert executed == ["echo"], f"unexpected tool execution: {executed}"
assert events[0]["allowed"] is True
assert events[2]["allowed"] is False
print("PROOF: denied handler was not called")
print("AUDIT:", json.dumps(events, sort_keys=True))

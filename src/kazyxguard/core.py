"""Minimal deterministic policy evaluator for the KazyxGuard prototype."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum


class Effect(StrEnum):
    """The effect a policy rule has on a matching request."""

    ALLOW = "allow"
    DENY = "deny"


def _validate_identifier(value: str, field_name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    if value != value.strip():
        raise ValueError(f"{field_name} must not contain surrounding whitespace")


@dataclass(frozen=True, slots=True)
class PolicyRule:
    """An exact-match rule for one subject, action, and resource."""

    subject: str
    action: str
    resource: str
    effect: Effect

    def __post_init__(self) -> None:
        _validate_identifier(self.subject, "subject")
        _validate_identifier(self.action, "action")
        _validate_identifier(self.resource, "resource")
        if not isinstance(self.effect, Effect):
            raise ValueError("effect must be an Effect value")


@dataclass(frozen=True, slots=True)
class Decision:
    """Authorization result and minimal audit-ready fields."""

    allowed: bool
    reason_code: str
    subject: str
    action: str
    resource: str

    def to_audit_event(self) -> dict[str, str | bool]:
        """Return a minimal structured record without arbitrary request payload."""
        return {
            "event_type": "authorization_decision",
            "allowed": self.allowed,
            "reason_code": self.reason_code,
            "subject": self.subject,
            "action": self.action,
            "resource": self.resource,
        }


class PolicyEngine:
    """Evaluate rules deterministically with default-deny semantics."""

    def __init__(self, rules: Iterable[PolicyRule] = ()) -> None:
        self._rules = tuple(rules)
        effects_by_tuple: dict[tuple[str, str, str], Effect] = {}

        for rule in self._rules:
            if not isinstance(rule, PolicyRule):
                raise ValueError("all rules must be PolicyRule instances")
            key = (rule.subject, rule.action, rule.resource)
            previous = effects_by_tuple.get(key)
            if previous is not None and previous != rule.effect:
                raise ValueError(
                    "conflicting rules for the same subject/action/resource tuple"
                )
            effects_by_tuple[key] = rule.effect

    def evaluate(self, subject: str, action: str, resource: str) -> Decision:
        """Return an authorization decision for the exact request tuple."""
        _validate_identifier(subject, "subject")
        _validate_identifier(action, "action")
        _validate_identifier(resource, "resource")

        matching = [
            rule
            for rule in self._rules
            if (rule.subject, rule.action, rule.resource)
            == (subject, action, resource)
        ]

        if any(rule.effect is Effect.DENY for rule in matching):
            return Decision(False, "EXPLICIT_DENY", subject, action, resource)
        if any(rule.effect is Effect.ALLOW for rule in matching):
            return Decision(True, "EXPLICIT_ALLOW", subject, action, resource)
        return Decision(False, "DEFAULT_DENY", subject, action, resource)

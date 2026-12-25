"""Strict JSON policy-file loader for the KazyxGuard prototype."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .core import Effect, PolicyEngine, PolicyRule

_MAX_POLICY_BYTES = 1_000_000
_ROOT_KEYS = {"version", "rules"}
_RULE_KEYS = {"subject", "action", "resource", "effect"}


class _DuplicatePolicyKeyError(ValueError):
    """Raised when a JSON object contains the same key more than once."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build a JSON object while rejecting duplicate keys at every nesting level."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicatePolicyKeyError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def load_policy(path: str | Path) -> PolicyEngine:
    """Load a version-1 JSON policy file and validate its complete structure.

    The caller must protect the policy file from unauthorized modification.
    Loading a file does not authenticate subjects or enforce OS permissions.
    """
    policy_path = Path(path)
    try:
        raw = policy_path.read_bytes()
    except OSError as exc:
        raise ValueError("cannot read policy file") from exc

    if len(raw) > _MAX_POLICY_BYTES:
        raise ValueError("policy file exceeds the 1 MB size limit")

    try:
        text = raw.decode("utf-8")
        data: Any = json.loads(text, object_pairs_hook=_unique_object)
    except _DuplicatePolicyKeyError as exc:
        raise ValueError(f"policy file contains {exc}") from exc
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("policy file must be readable UTF-8 JSON") from exc

    if not isinstance(data, dict) or set(data) != _ROOT_KEYS:
        raise ValueError("policy document must contain exactly 'version' and 'rules'")
    if data["version"] != 1 or isinstance(data["version"], bool):
        raise ValueError("unsupported policy version; expected integer 1")
    if not isinstance(data["rules"], list):
        raise ValueError("'rules' must be a list")

    rules: list[PolicyRule] = []
    for index, item in enumerate(data["rules"]):
        if not isinstance(item, dict) or set(item) != _RULE_KEYS:
            raise ValueError(
                f"rule at index {index} must contain exactly subject, action, resource, effect"
            )
        try:
            effect = Effect(item["effect"])
            rules.append(
                PolicyRule(
                    subject=item["subject"],
                    action=item["action"],
                    resource=item["resource"],
                    effect=effect,
                )
            )
        except (ValueError, TypeError) as exc:
            raise ValueError(f"invalid rule at index {index}: {exc}") from exc

    return PolicyEngine(rules)

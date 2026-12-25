"""Strict JSON policy-file loader for the KazyxGuard prototype."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .core import Effect, PolicyEngine, PolicyRule

_MAX_POLICY_BYTES = 1_000_000
_ROOT_KEYS = {"version", "rules"}
_RULE_KEYS = {"subject", "action", "resource", "effect"}


def load_policy(path: str | Path) -> PolicyEngine:
    """Load a version-1 JSON policy file and validate its complete structure.

    The caller must protect the policy file from unauthorized modification.
    Loading a file does not authenticate subjects or enforce OS permissions.
    """
    policy_path = Path(path)
    try:
        size = policy_path.stat().st_size
    except OSError as exc:
        raise ValueError(f"cannot access policy file: {policy_path}") from exc

    if size > _MAX_POLICY_BYTES:
        raise ValueError("policy file exceeds the 1 MB size limit")

    try:
        data: Any = json.loads(policy_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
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

import pytest

from kazyxguard import Decision, Effect, PolicyEngine, PolicyRule


def rule(effect: Effect = Effect.ALLOW) -> PolicyRule:
    return PolicyRule("agent:research", "file:read", "docs/public.txt", effect)


def test_exact_matching_rule_allows() -> None:
    decision = PolicyEngine([rule()]).evaluate(
        "agent:research", "file:read", "docs/public.txt"
    )
    assert decision == Decision(
        True, "EXPLICIT_ALLOW", "agent:research", "file:read", "docs/public.txt"
    )


def test_explicit_deny_is_enforced() -> None:
    decision = PolicyEngine([rule(Effect.DENY)]).evaluate(
        "agent:research", "file:read", "docs/public.txt"
    )
    assert not decision.allowed
    assert decision.reason_code == "EXPLICIT_DENY"


def test_no_matching_rule_denies_by_default() -> None:
    decision = PolicyEngine([rule()]).evaluate(
        "agent:research", "file:write", "docs/public.txt"
    )
    assert not decision.allowed
    assert decision.reason_code == "DEFAULT_DENY"


@pytest.mark.parametrize(
    ("subject", "action", "resource"),
    [
        ("agent:other", "file:read", "docs/public.txt"),
        ("agent:research", "file:read", "docs/private.txt"),
        ("agent:research", "file:delete", "docs/public.txt"),
    ],
)
def test_every_attribute_must_match(subject: str, action: str, resource: str) -> None:
    decision = PolicyEngine([rule()]).evaluate(subject, action, resource)
    assert not decision.allowed
    assert decision.reason_code == "DEFAULT_DENY"


def test_conflicting_duplicate_rules_are_rejected() -> None:
    with pytest.raises(ValueError, match="conflicting rules"):
        PolicyEngine([rule(Effect.ALLOW), rule(Effect.DENY)])


def test_identical_duplicate_rules_are_deterministic() -> None:
    engine = PolicyEngine([rule(Effect.ALLOW), rule(Effect.ALLOW)])
    decision = engine.evaluate("agent:research", "file:read", "docs/public.txt")
    assert decision.allowed
    assert decision.reason_code == "EXPLICIT_ALLOW"


def test_engine_takes_immutable_snapshot_of_input_rules() -> None:
    rules = [rule(Effect.ALLOW)]
    engine = PolicyEngine(rules)
    rules.clear()

    decision = engine.evaluate("agent:research", "file:read", "docs/public.txt")
    assert decision.allowed


def test_non_policy_rule_is_rejected() -> None:
    with pytest.raises(ValueError, match="PolicyRule"):
        PolicyEngine([object()])  # type: ignore[list-item]


@pytest.mark.parametrize("value", ["", " ", " agent ", None, 123])
def test_invalid_request_identifiers_are_rejected(value: object) -> None:
    with pytest.raises(ValueError):
        PolicyEngine().evaluate(value, "file:read", "docs/public.txt")  # type: ignore[arg-type]


def test_invalid_rule_identifier_is_rejected() -> None:
    with pytest.raises(ValueError, match="subject"):
        PolicyRule("", "file:read", "docs/public.txt", Effect.ALLOW)


def test_audit_event_is_structured_and_minimal() -> None:
    decision = PolicyEngine([rule()]).evaluate(
        "agent:research", "file:read", "docs/public.txt"
    )
    event = decision.to_audit_event()
    assert event["event_type"] == "authorization_decision"
    assert event["reason_code"] == "EXPLICIT_ALLOW"
    assert "prompt" not in event
    assert "token" not in event

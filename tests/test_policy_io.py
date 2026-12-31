import json

import pytest

from kazyxguard import Effect, load_policy


def write_policy(tmp_path, document):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def test_load_policy_and_evaluate(tmp_path) -> None:
    path = write_policy(
        tmp_path,
        {
            "version": 1,
            "rules": [
                {
                    "subject": "agent:research",
                    "action": "file:read",
                    "resource": "docs/public.txt",
                    "effect": "allow",
                }
            ],
        },
    )
    decision = load_policy(path).evaluate(
        "agent:research", "file:read", "docs/public.txt"
    )
    assert decision.allowed
    assert decision.reason_code == "EXPLICIT_ALLOW"


@pytest.mark.parametrize(
    "document",
    [
        [],
        {"version": 1},
        {"version": 2, "rules": []},
        {"version": True, "rules": []},
        {"version": 1, "rules": {}},
        {"version": 1, "rules": [{"subject": "a", "action": "b"}]},
        {
            "version": 1,
            "rules": [
                {
                    "subject": "a",
                    "action": "b",
                    "resource": "c",
                    "effect": "allow",
                    "wildcard": "*",
                }
            ],
        },
        {
            "version": 1,
            "rules": [
                {"subject": "a", "action": "b", "resource": "c", "effect": "grant"}
            ],
        },
    ],
)
def test_invalid_policy_document_is_rejected(tmp_path, document) -> None:
    path = write_policy(tmp_path, document)
    with pytest.raises(ValueError):
        load_policy(path)


def test_conflicting_rules_in_file_are_rejected(tmp_path) -> None:
    base = {"subject": "agent:a", "action": "file:read", "resource": "x"}
    document = {
        "version": 1,
        "rules": [
            {**base, "effect": Effect.ALLOW.value},
            {**base, "effect": Effect.DENY.value},
        ],
    }
    path = write_policy(tmp_path, document)
    with pytest.raises(ValueError, match="conflicting rules"):
        load_policy(path)


def test_malformed_json_is_rejected(tmp_path) -> None:
    path = tmp_path / "policy.json"
    path.write_text("{bad json", encoding="utf-8")
    with pytest.raises(ValueError, match="UTF-8 JSON"):
        load_policy(path)


def test_duplicate_json_keys_are_rejected(tmp_path) -> None:
    path = tmp_path / "policy.json"
    path.write_text(
        '{"version": 1, "rules": [], "version": 1}',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="duplicate JSON key"):
        load_policy(path)


def test_duplicate_keys_inside_rule_are_rejected(tmp_path) -> None:
    path = tmp_path / "policy.json"
    path.write_text(
        '{"version": 1, "rules": [{"subject": "agent:a", "subject": "agent:b",'
        '"action": "file:read", "resource": "x", "effect": "allow"}]}',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="duplicate JSON key"):
        load_policy(path)


def test_policy_file_size_limit_is_enforced(tmp_path) -> None:
    path = tmp_path / "policy.json"
    path.write_bytes(b" " * 1_000_001)
    with pytest.raises(ValueError, match="1 MB size limit"):
        load_policy(path)



def test_invalid_utf8_policy_is_rejected(tmp_path) -> None:
    path = tmp_path / "policy.json"
    path.write_bytes(b'{"version": 1, "rules": []}\xff')
    with pytest.raises(ValueError, match="UTF-8 JSON"):
        load_policy(path)


def test_policy_file_must_be_a_json_object(tmp_path) -> None:
    path = tmp_path / "policy.json"
    path.write_text("null", encoding="utf-8")
    with pytest.raises(ValueError, match="exactly 'version' and 'rules'"):
        load_policy(path)

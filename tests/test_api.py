"""Integration tests for the authenticated HTTP boundary."""

import pytest
from fastapi.testclient import TestClient

from kazyxguard.api import create_app
from kazyxguard.core import Effect, PolicyEngine, PolicyRule
from kazyxguard.file_guard import ProtectedFileService

RESEARCH_TOKEN = "valid-token-" + "a" * 32
OTHER_TOKEN = "other-token-" + "b" * 32


def make_client(tmp_path):
    (tmp_path / "public.txt").write_text("public test content", encoding="utf-8")
    (tmp_path / "private.txt").write_text("private test content", encoding="utf-8")
    policy = PolicyEngine(
        [
            PolicyRule("agent:research", "file:read", "public.txt", Effect.ALLOW),
            PolicyRule("agent:research", "file:read", "private.txt", Effect.DENY),
        ]
    )
    service = ProtectedFileService(tmp_path, policy, audit_sink=lambda event: None)
    app = create_app(
        service,
        {RESEARCH_TOKEN: "agent:research", OTHER_TOKEN: "agent:other"},
    )
    return TestClient(app)


def test_health_endpoint_is_available(tmp_path):
    client = make_client(tmp_path)

    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_missing_or_invalid_token_is_rejected(tmp_path):
    client = make_client(tmp_path)

    assert client.get("/v1/files/public.txt").status_code == 401
    response = client.get(
        "/v1/files/public.txt",
        headers={"Authorization": "Bearer invalid-token"},
    )
    assert response.status_code == 401


def test_valid_token_can_read_explicitly_allowed_file(tmp_path):
    client = make_client(tmp_path)

    response = client.get(
        "/v1/files/public.txt",
        headers={"Authorization": f"Bearer {RESEARCH_TOKEN}"},
    )

    assert response.status_code == 200
    assert response.json() == {
        "resource": "public.txt",
        "content": "public test content",
    }


def test_policy_denial_returns_forbidden_without_content(tmp_path):
    client = make_client(tmp_path)

    response = client.get(
        "/v1/files/private.txt",
        headers={"Authorization": f"Bearer {RESEARCH_TOKEN}"},
    )

    assert response.status_code == 403
    assert response.json() == {"detail": "Access denied"}
    assert "private test content" not in response.text


def test_client_cannot_choose_a_more_privileged_subject(tmp_path):
    client = make_client(tmp_path)

    response = client.get(
        "/v1/files/public.txt?subject=agent%3Aresearch",
        headers={"Authorization": f"Bearer {OTHER_TOKEN}"},
    )

    assert response.status_code == 403
    assert response.json() == {"detail": "Access denied"}


def test_default_deny_does_not_disclose_missing_resource(tmp_path):
    client = make_client(tmp_path)

    response = client.get(
        "/v1/files/does-not-exist.txt",
        headers={"Authorization": f"Bearer {RESEARCH_TOKEN}"},
    )

    assert response.status_code == 403
    assert response.json() == {"detail": "Access denied"}


def test_api_rejects_short_bearer_tokens(tmp_path):
    (tmp_path / "public.txt").write_text("content", encoding="utf-8")
    service = ProtectedFileService(tmp_path, PolicyEngine(), audit_sink=lambda event: None)

    with pytest.raises(ValueError, match="at least 32 characters"):
        create_app(service, {"short": "agent:research"})


def test_api_rejects_invalid_subject_mapping(tmp_path):
    (tmp_path / "public.txt").write_text("content", encoding="utf-8")
    service = ProtectedFileService(tmp_path, PolicyEngine(), audit_sink=lambda event: None)

    with pytest.raises(ValueError, match="mapped subjects"):
        create_app(service, {"valid-token-" + "a" * 32: " "})


def test_sensitive_responses_are_not_cacheable(tmp_path):
    client = make_client(tmp_path)

    response = client.get("/health")

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"

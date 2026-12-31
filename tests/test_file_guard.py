from __future__ import annotations

import pytest

from kazyxguard.core import Effect, PolicyEngine, PolicyRule
from kazyxguard.file_guard import ProtectedFileService


def discard_audit_event(event: dict[str, str | bool]) -> None:
    """Test sink for cases that do not inspect audit records."""


@pytest.fixture
def protected_root(tmp_path):
    (tmp_path / "docs").mkdir()
    (tmp_path / "secrets").mkdir()
    (tmp_path / "docs" / "public.txt").write_text("public demo data", encoding="utf-8")
    (tmp_path / "docs" / "unknown.txt").write_text("unlisted demo data", encoding="utf-8")
    (tmp_path / "secrets" / "credentials.txt").write_text(
        "DEMO-SECRET-NOT-FOR-READING", encoding="utf-8"
    )
    return tmp_path


@pytest.fixture
def service(protected_root):
    policy = PolicyEngine(
        [
            PolicyRule("agent:research", "file:read", "docs/public.txt", Effect.ALLOW),
            PolicyRule(
                "agent:research", "file:read", "secrets/credentials.txt", Effect.DENY
            ),
        ]
    )
    return ProtectedFileService(protected_root, policy, audit_sink=discard_audit_event)


def test_allowed_file_is_read(service):
    assert service.read_text("agent:research", "docs/public.txt") == "public demo data"


def test_explicitly_denied_file_is_not_returned(service):
    with pytest.raises(PermissionError, match="EXPLICIT_DENY"):
        service.read_text("agent:research", "secrets/credentials.txt")


def test_unknown_resource_is_denied_by_default(service):
    with pytest.raises(PermissionError, match="DEFAULT_DENY"):
        service.read_text("agent:research", "docs/unknown.txt")


def test_missing_resource_is_denied_without_revealing_existence(service):
    with pytest.raises(PermissionError, match="DEFAULT_DENY"):
        service.read_text("agent:research", "docs/does-not-exist.txt")


@pytest.mark.parametrize(
    "path", ["../outside.txt", "/etc/passwd", "docs/../secrets/credentials.txt"]
)
def test_path_traversal_and_absolute_paths_are_rejected(service, path):
    with pytest.raises(ValueError, match="path"):
        service.read_text("agent:research", path)


def test_symlink_cannot_escape_protected_root(protected_root, tmp_path):
    outside = tmp_path.parent / "kazyxguard-outside-secret.txt"
    outside.write_text("outside", encoding="utf-8")
    link = protected_root / "docs" / "escape.txt"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is not supported in this environment")

    symlink_service = ProtectedFileService(
        protected_root,
        PolicyEngine(
            [PolicyRule("agent:research", "file:read", "docs/escape.txt", Effect.ALLOW)]
        ),
        audit_sink=discard_audit_event,
    )
    with pytest.raises(ValueError, match="unavailable or unsafe to open"):
        symlink_service.read_text("agent:research", "docs/escape.txt")


def test_audit_event_is_emitted_without_file_content(protected_root):
    events = []
    service = ProtectedFileService(
        protected_root,
        PolicyEngine(
            [PolicyRule("agent:research", "file:read", "docs/public.txt", Effect.ALLOW)]
        ),
        audit_sink=events.append,
    )

    service.read_text("agent:research", "docs/public.txt")

    assert len(events) == 1
    assert events[0]["event_type"] == "authorization_decision"
    assert events[0]["allowed"] is True
    assert events[0]["resource"] == "docs/public.txt"
    assert "public demo data" not in str(events[0])


def test_denied_access_is_audited(protected_root):
    events = []
    service = ProtectedFileService(
        protected_root, PolicyEngine(), audit_sink=events.append
    )

    with pytest.raises(PermissionError):
        service.read_text("agent:research", "docs/public.txt")

    assert events[0]["allowed"] is False
    assert events[0]["reason_code"] == "DEFAULT_DENY"


def test_symlink_inside_root_is_rejected(protected_root):
    target = protected_root / "docs" / "public.txt"
    link = protected_root / "docs" / "alias.txt"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is not supported in this environment")

    symlink_service = ProtectedFileService(
        protected_root,
        PolicyEngine(
            [PolicyRule("agent:research", "file:read", "docs/alias.txt", Effect.ALLOW)]
        ),
        audit_sink=discard_audit_event,
    )
    with pytest.raises(ValueError, match="unavailable or unsafe to open"):
        symlink_service.read_text("agent:research", "docs/alias.txt")


def test_file_size_limit_is_enforced(protected_root):
    large = protected_root / "docs" / "large.txt"
    large.write_text("x" * 20, encoding="utf-8")
    service = ProtectedFileService(
        protected_root,
        PolicyEngine(
            [PolicyRule("agent:research", "file:read", "docs/large.txt", Effect.ALLOW)]
        ),
        audit_sink=discard_audit_event,
        max_file_bytes=10,
    )

    with pytest.raises(ValueError, match="size limit"):
        service.read_text("agent:research", "docs/large.txt")


@pytest.mark.parametrize("path", ["", "./docs/public.txt", "docs//public.txt", "docs/"])
def test_ambiguous_paths_are_rejected(service, path):
    with pytest.raises(ValueError):
        service.read_text("agent:research", path)


def test_audit_failure_prevents_file_open(protected_root):
    def fail_audit(event: dict[str, str | bool]) -> None:
        raise OSError("audit unavailable")

    service = ProtectedFileService(
        protected_root,
        PolicyEngine(
            [PolicyRule("agent:research", "file:read", "docs/public.txt", Effect.ALLOW)]
        ),
        audit_sink=fail_audit,
    )

    with pytest.raises(OSError, match="audit unavailable"):
        service.read_text("agent:research", "docs/public.txt")


def test_audit_sink_is_required(protected_root):
    with pytest.raises(TypeError):
        ProtectedFileService(protected_root, PolicyEngine())  # type: ignore[call-arg]

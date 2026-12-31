"""Policy-enforced read-only access to files beneath a configured root."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from .core import Decision, PolicyEngine

AuditSink = Callable[[dict[str, str | bool]], None]


class ProtectedFileService:
    """A small policy-enforcement point (PEP) for reading files.

    The service resolves the target beneath a fixed root, asks the policy engine
    before reading file contents, and emits a minimal audit event. The subject
    is supplied by the embedding application: this class does not authenticate
    it. This prototype also does not eliminate filesystem TOCTOU races.
    """

    def __init__(
        self,
        root: str | Path,
        policy: PolicyEngine,
        audit_sink: AuditSink | None = None,
    ) -> None:
        self._root = Path(root).resolve(strict=True)
        if not self._root.is_dir():
            raise ValueError("protected root must be a directory")
        self._policy = policy
        self._audit_sink = audit_sink

    def read_text(self, subject: str, relative_path: str) -> str:
        """Authorize and read a UTF-8 text file under the protected root."""
        requested = Path(relative_path)
        if (
            not relative_path
            or "\x00" in relative_path
            or requested.is_absolute()
            or ".." in requested.parts
        ):
            raise ValueError("path must be a non-empty relative path without '..'")

        try:
            # Resolve existing symlink components while permitting a missing leaf.
            # This lets the policy decision happen before revealing whether a
            # denied resource exists, while still rejecting paths outside root.
            target = (self._root / requested).resolve(strict=False)
            resource = target.relative_to(self._root).as_posix()
        except (OSError, RuntimeError, ValueError) as exc:
            raise ValueError("requested path is invalid or outside the protected root") from exc

        decision: Decision = self._policy.evaluate(subject, "file:read", resource)
        if self._audit_sink is not None:
            self._audit_sink(decision.to_audit_event())

        if not decision.allowed:
            raise PermissionError(f"{decision.reason_code}: access denied")

        if not target.is_file():
            raise ValueError("authorized resource is missing or is not a regular file")

        try:
            return target.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise ValueError("authorized file could not be read as UTF-8 text") from exc

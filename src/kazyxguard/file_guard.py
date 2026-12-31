"""Policy-enforced, read-only access to files beneath a configured root."""

from __future__ import annotations

import os
import stat
from collections.abc import Callable
from pathlib import Path

from .core import Decision, PolicyEngine

AuditSink = Callable[[dict[str, str | bool]], None]
_DEFAULT_MAX_FILE_BYTES = 1_048_576


class ProtectedFileService:
    """A small policy-enforcement point (PEP) for reading UTF-8 files.

    Reads use descriptor-relative traversal and O_NOFOLLOW so path components
    cannot be swapped for symlinks between validation and open on supported
    POSIX systems. The policy decision is made before touching the target path.
    This is still not an OS sandbox and does not protect a compromised process.
    """

    def __init__(
        self,
        root: str | Path,
        policy: PolicyEngine,
        audit_sink: AuditSink,
        *,
        max_file_bytes: int = _DEFAULT_MAX_FILE_BYTES,
    ) -> None:
        self._root = Path(root).resolve(strict=True)
        if not self._root.is_dir():
            raise ValueError("protected root must be a directory")
        if not isinstance(max_file_bytes, int) or isinstance(max_file_bytes, bool):
            raise ValueError("max_file_bytes must be a positive integer")
        if max_file_bytes < 1:
            raise ValueError("max_file_bytes must be a positive integer")
        if not all(hasattr(os, name) for name in ("O_NOFOLLOW", "O_DIRECTORY")):
            raise RuntimeError("secure descriptor-relative file access requires POSIX O_NOFOLLOW")
        if not callable(audit_sink):
            raise ValueError("an audit sink is required")
        self._policy = policy
        self._audit_sink = audit_sink
        self._max_file_bytes = max_file_bytes

    @staticmethod
    def _validate_relative_path(relative_path: str) -> tuple[str, ...]:
        """Accept only unambiguous slash-separated relative paths."""
        if not isinstance(relative_path, str) or not relative_path or "\x00" in relative_path:
            raise ValueError("path must be a non-empty relative path without traversal")
        if relative_path.startswith("/") or "\\" in relative_path:
            raise ValueError("path must use relative POSIX-style components")
        parts = tuple(relative_path.split("/"))
        if any(part in ("", ".", "..") for part in parts):
            raise ValueError("path must not contain empty, '.' or '..' components")
        return parts

    def _read_beneath_root(self, parts: tuple[str, ...]) -> str:
        """Open each component without following symlinks, then read a bounded file."""
        directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        file_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        directory_fd = os.open(self._root, directory_flags | getattr(os, "O_CLOEXEC", 0))
        current_fd = directory_fd
        file_fd: int | None = None
        try:
            for component in parts[:-1]:
                next_fd = os.open(
                    component,
                    directory_flags | getattr(os, "O_CLOEXEC", 0),
                    dir_fd=current_fd,
                )
                if current_fd != directory_fd:
                    os.close(current_fd)
                current_fd = next_fd

            # O_NONBLOCK prevents a FIFO from hanging the caller before fstat.
            file_fd = os.open(
                parts[-1],
                file_flags | getattr(os, "O_NONBLOCK", 0),
                dir_fd=current_fd,
            )
            metadata = os.fstat(file_fd)
            if not stat.S_ISREG(metadata.st_mode):
                raise ValueError("authorized resource is not a regular file")
            if metadata.st_size > self._max_file_bytes:
                raise ValueError("authorized file exceeds the configured size limit")

            with os.fdopen(file_fd, "rb") as stream:
                file_fd = None  # fdopen owns and closes this descriptor
                data = stream.read(self._max_file_bytes + 1)
            if len(data) > self._max_file_bytes:
                raise ValueError("authorized file exceeds the configured size limit")
            try:
                return data.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError("authorized file is not valid UTF-8 text") from exc
        finally:
            if file_fd is not None:
                os.close(file_fd)
            if current_fd != directory_fd:
                os.close(current_fd)
            os.close(directory_fd)

    def read_text(self, subject: str, relative_path: str) -> str:
        """Authorize and read a bounded UTF-8 text file under the protected root."""
        parts = self._validate_relative_path(relative_path)
        resource = "/".join(parts)
        decision: Decision = self._policy.evaluate(subject, "file:read", resource)

        # Audit is mandatory; if the write fails, the protected operation is not attempted.
        self._audit_sink(decision.to_audit_event())
        if not decision.allowed:
            raise PermissionError(f"{decision.reason_code}: access denied")

        try:
            return self._read_beneath_root(parts)
        except ValueError:
            raise
        except OSError as exc:
            # Do not expose host paths or distinguish missing/symlinked targets.
            raise ValueError("authorized resource is unavailable or unsafe to open") from exc

"""Minimal authenticated HTTP adapter for the protected-file PEP."""

from __future__ import annotations

import hmac
from collections.abc import Mapping

from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel

from .file_guard import ProtectedFileService

_MIN_TOKEN_LENGTH = 32


class FileReadResponse(BaseModel):
    """Response model for an authorized UTF-8 file read."""

    resource: str
    content: str


def create_app(
    file_service: ProtectedFileService,
    token_subjects: Mapping[str, str],
) -> FastAPI:
    """Create an API mapping strong bearer tokens to trusted server-side subjects.

    This mapping is a small local identity adapter, not a complete identity
    provider. The caller must provision random tokens securely and serve the
    application only over a trusted transport. The demo binds to loopback.
    """
    token_subjects = dict(token_subjects)
    if not token_subjects:
        raise ValueError("at least one API token must be configured")
    for token, subject in token_subjects.items():
        if not isinstance(token, str) or not token.isascii() or len(token) < _MIN_TOKEN_LENGTH:
            raise ValueError("API tokens must be ASCII strings of at least 32 characters")
        if (
            not isinstance(subject, str)
            or not subject.strip()
            or subject != subject.strip()
        ):
            raise ValueError(
                "mapped subjects must be non-empty strings without surrounding whitespace"
            )

    app = FastAPI(
        title="KazyxGuard API",
        version="0.1.0",
        description="Authenticated API for policy-controlled protected-file reads.",
    )

    @app.middleware("http")
    async def set_security_headers(request: Request, call_next):
        """Prevent caching of potentially sensitive responses and MIME sniffing."""
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    def authenticate(authorization: str | None) -> str:
        if not authorization:
            raise HTTPException(status_code=401, detail="Bearer token required")
        scheme, separator, supplied_token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not separator or not supplied_token:
            raise HTTPException(status_code=401, detail="Invalid bearer authentication")
        if not supplied_token.isascii():
            raise HTTPException(status_code=401, detail="Invalid bearer token")

        subject = None
        for expected_token, mapped_subject in token_subjects.items():
            if hmac.compare_digest(supplied_token, expected_token):
                subject = mapped_subject
        if subject is None:
            raise HTTPException(status_code=401, detail="Invalid bearer token")
        return subject

    @app.get("/health")
    def health() -> dict[str, str]:
        """Return process health without exposing policy or identity information."""
        return {"status": "ok"}

    @app.get("/v1/files/{resource_path:path}", response_model=FileReadResponse)
    def read_protected_file(
        resource_path: str,
        authorization: str | None = Header(default=None),
    ) -> FileReadResponse:
        subject = authenticate(authorization)
        try:
            content = file_service.read_text(subject, resource_path)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail="Access denied") from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid or unavailable resource") from exc
        return FileReadResponse(resource=resource_path, content=content)

    return app

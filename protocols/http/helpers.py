"""Shared helpers for HTTP adapters."""

from __future__ import annotations

from urllib.parse import quote

from flask import current_app, request
from werkzeug.exceptions import RequestEntityTooLarge

from config.constants import AuthenticationError, SESSION_COOKIE_NAME
from server.application import ApplicationContext
from server.session_manager import SessionRecord
from security.session_security import client_ip_from_environ


def get_context() -> ApplicationContext:
    context = current_app.extensions.get("messenger")
    if context is None:  # pragma: no cover - misconfiguration guard
        raise RuntimeError("Messenger context is not initialised")
    return context


def request_ip() -> str:
    context = get_context()
    return client_ip_from_environ(
        request.environ, trust_proxy=context.settings.trust_proxy_headers
    )


def _bearer_token() -> str | None:
    header = request.headers.get("Authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    return None


def current_session() -> SessionRecord:
    context = get_context()
    token = _bearer_token() or request.cookies.get(SESSION_COOKIE_NAME)
    record = context.sessions.validate_token(token)
    if record is None:
        raise AuthenticationError()
    return record


def optional_session() -> SessionRecord | None:
    """Return the current session or ``None`` (used for gentle probes)."""
    context = get_context()
    token = _bearer_token() or request.cookies.get(SESSION_COOKIE_NAME)
    return context.sessions.validate_token(token)


def require_session() -> SessionRecord:
    return current_session()


def content_disposition(filename: str, *, inline: bool = False) -> str:
    """Build an RFC 5987 compatible, header-injection-safe disposition."""
    safe_ascii = filename.encode("ascii", "ignore").decode("ascii") or "fichier"
    safe_ascii = safe_ascii.replace("\\", "_").replace('"', "_").replace("\r", "").replace("\n", "")
    encoded = quote(filename, safe="")
    kind = "inline" if inline else "attachment"
    return f'{kind}; filename="{safe_ascii}"; filename*=UTF-8\'\'{encoded}'


__all__ = [
    "RequestEntityTooLarge",
    "content_disposition",
    "current_session",
    "get_context",
    "optional_session",
    "request_ip",
    "require_session",
]

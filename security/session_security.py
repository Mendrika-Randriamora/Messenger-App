"""Session token helpers, origin policy and constant-time comparisons."""

from __future__ import annotations

import fnmatch
import hashlib
import hmac
import secrets
from urllib.parse import urlparse


def generate_token(nbytes: int = 32) -> str:
    """Return a URL-safe cryptographically secure token."""
    return secrets.token_urlsafe(nbytes)


def hash_token(token: str) -> str:
    """Hash a bearer token before storing it in memory."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def constant_time_equals(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


def client_ip_from_environ(environ: dict, *, trust_proxy: bool) -> str:
    """Resolve the observed client IP.

    ``X-Forwarded-For`` is honoured only when the deployment explicitly trusts
    its reverse proxy (Cloudflare Tunnel, nginx, ...).
    """
    if trust_proxy:
        forwarded = environ.get("HTTP_X_FORWARDED_FOR", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
        real_ip = environ.get("HTTP_X_REAL_IP", "")
        if real_ip:
            return real_ip.strip()
    return environ.get("REMOTE_ADDR", "unknown")


class OriginPolicy:
    """Same-origin + explicit allow-list validation for browser transports."""

    def __init__(self, allowed_origins: list[str] | None = None) -> None:
        self.patterns = [item.strip().rstrip("/") for item in (allowed_origins or []) if item.strip()]

    def is_allowed(self, origin: str | None, request_host: str | None) -> bool:
        # Non-browser clients (Python SDK, tests) do not send Origin. They still
        # authenticate with a session token, so absence of Origin is accepted.
        if not origin:
            return True
        origin = origin.strip().rstrip("/")
        if origin in {"null"}:
            return False

        for pattern in self.patterns:
            if fnmatch.fnmatchcase(origin, pattern) or fnmatch.fnmatchcase(origin, pattern + "/*"):
                return True

        parsed = urlparse(origin)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return False

        if not request_host:
            return False

        host_value = request_host.strip()
        host_name = host_value.split(":")[0].lower()
        try:
            host_port = int(host_value.rsplit(":", 1)[1]) if ":" in host_value else None
        except ValueError:
            host_port = None

        if parsed.hostname.lower() == host_name:
            if host_port is None:
                return True
            return parsed.port in {host_port, None, 80, 443}
        return False

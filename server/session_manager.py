"""Temporary sessions and browser identities, entirely in RAM.

Two identifiers are deliberately distinct:
* ``session_id``  - technical session, renewed on each login;
* ``identity_id`` - stable-for-this-server-run id bound to a secret browser
  token, used for conversation ids and offline message queues.

Neither an IP address nor a pseudonym is ever used as a technical identifier.
"""

from __future__ import annotations

import logging
import secrets
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from config.constants import AuthenticationError
from config.settings import Settings
from models.user import NetworkCapability, normalize_username
from security.session_security import generate_token, hash_token

logger = logging.getLogger(__name__)


@dataclass
class Identity:
    id: str
    token_hash: str
    username: str
    created_at: datetime
    last_seen: datetime
    sessions: set[str] = field(default_factory=set)


@dataclass
class SessionRecord:
    session_id: str
    token_hash: str
    identity_id: str
    username: str
    ip_address: str
    local_ip: str | None
    capabilities: list[NetworkCapability]
    tcp_endpoint: str | None
    created_at: datetime
    expires_at: datetime
    last_seen: datetime
    socket_id: str | None = None

    @property
    def user_id(self) -> str:
        return self.identity_id

    def is_expired(self, now: datetime | None = None) -> bool:
        return (now or datetime.now(timezone.utc)) >= self.expires_at


@dataclass
class SessionCreation:
    record: SessionRecord
    token: str
    identity_token: str
    identity_created: bool = False
    identity_reset: bool = False


class SessionManager:
    MAX_SESSIONS_PER_IDENTITY = 5

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._sessions: dict[str, SessionRecord] = {}
        self._by_token: dict[str, str] = {}
        self._by_socket: dict[str, str] = {}
        self._identities: dict[str, Identity] = {}
        self._identity_by_token: dict[str, str] = {}
        self._lock = threading.RLock()

    # ------------------------------------------------------------------
    # Identity management
    # ------------------------------------------------------------------
    def _create_identity(self, username: str) -> tuple[Identity, str]:
        raw = generate_token(32)
        identity = Identity(
            id=f"usr_{uuid.uuid4().hex}",
            token_hash=hash_token(raw),
            username=username,
            created_at=datetime.now(timezone.utc),
            last_seen=datetime.now(timezone.utc),
        )
        self._identities[identity.id] = identity
        self._identity_by_token[identity.token_hash] = identity.id
        return identity, raw

    def resolve_identity(self, identity_token: str | None) -> Identity | None:
        if not identity_token:
            return None
        digest = hash_token(identity_token)
        with self._lock:
            identity_id = self._identity_by_token.get(digest)
            return self._identities.get(identity_id) if identity_id else None

    def identity_exists(self, identity_id: str) -> bool:
        with self._lock:
            return identity_id in self._identities

    def get_identity(self, identity_id: str) -> Identity | None:
        with self._lock:
            return self._identities.get(identity_id)

    # ------------------------------------------------------------------
    # Session lifecycle
    # ------------------------------------------------------------------
    def create_session(
        self,
        *,
        username: str,
        ip_address: str,
        local_ip: str | None = None,
        capabilities: list[NetworkCapability] | None = None,
        identity_token: str | None = None,
        tcp_endpoint: str | None = None,
    ) -> SessionCreation:
        username = normalize_username(username)
        now = datetime.now(timezone.utc)
        with self._lock:
            identity = self.resolve_identity(identity_token)
            reset = bool(identity_token) and identity is None
            created = False
            if identity is None:
                identity, identity_raw = self._create_identity(username)
                created = True
            else:
                identity_raw = identity_token or ""
                identity.username = username
                identity.last_seen = now

            token = generate_token(32)
            record = SessionRecord(
                session_id=f"ses_{uuid.uuid4().hex}",
                token_hash=hash_token(token),
                identity_id=identity.id,
                username=username,
                ip_address=ip_address,
                local_ip=local_ip,
                capabilities=list(capabilities or []),
                tcp_endpoint=tcp_endpoint,
                created_at=now,
                expires_at=now + timedelta(seconds=self._settings.session_ttl_seconds),
                last_seen=now,
            )
            self._sessions[record.session_id] = record
            self._by_token[record.token_hash] = record.session_id
            identity.sessions.add(record.session_id)
            self._trim_identity_sessions(identity)
            return SessionCreation(
                record=record,
                token=token,
                identity_token=identity_raw,
                identity_created=created,
                identity_reset=reset,
            )

    def _trim_identity_sessions(self, identity: Identity) -> None:
        if len(identity.sessions) <= self.MAX_SESSIONS_PER_IDENTITY:
            return
        ordered = sorted(
            identity.sessions,
            key=lambda sid: self._sessions[sid].created_at if sid in self._sessions else datetime.min.replace(tzinfo=timezone.utc),
        )
        for session_id in ordered[: len(identity.sessions) - self.MAX_SESSIONS_PER_IDENTITY]:
            self.revoke(session_id)

    def validate_token(self, token: str | None) -> SessionRecord | None:
        if not token:
            return None
        digest = hash_token(token)
        with self._lock:
            session_id = self._by_token.get(digest)
            if not session_id:
                return None
            record = self._sessions.get(session_id)
            if record is None:
                self._by_token.pop(digest, None)
                return None
            if record.is_expired():
                self.revoke(session_id)
                return None
            record.last_seen = datetime.now(timezone.utc)
            return record

    def validate_or_raise(self, token: str | None) -> SessionRecord:
        record = self.validate_token(token)
        if record is None:
            raise AuthenticationError()
        return record

    def get(self, session_id: str) -> SessionRecord | None:
        with self._lock:
            return self._sessions.get(session_id)

    def bind_socket(self, session_id: str, socket_id: str) -> str | None:
        """Bind a socket to a session; return the previous socket id if any."""
        with self._lock:
            record = self._sessions.get(session_id)
            if record is None:
                return None
            previous = record.socket_id
            if previous and previous != socket_id:
                self._by_socket.pop(previous, None)
            record.socket_id = socket_id
            record.last_seen = datetime.now(timezone.utc)
            self._by_socket[socket_id] = session_id
            return previous if previous != socket_id else None

    def unbind_socket(self, socket_id: str) -> SessionRecord | None:
        with self._lock:
            session_id = self._by_socket.pop(socket_id, None)
            if session_id is None:
                return None
            record = self._sessions.get(session_id)
            if record is not None and record.socket_id == socket_id:
                record.socket_id = None
            return record

    def get_by_socket(self, socket_id: str) -> SessionRecord | None:
        with self._lock:
            session_id = self._by_socket.get(socket_id)
            return self._sessions.get(session_id) if session_id else None

    def current_socket(self, identity_id: str) -> str | None:
        with self._lock:
            for record in self._sessions.values():
                if record.identity_id == identity_id and record.socket_id:
                    return record.socket_id
        return None

    def revoke(self, session_id: str) -> SessionRecord | None:
        with self._lock:
            record = self._sessions.pop(session_id, None)
            if record is None:
                return None
            self._by_token.pop(record.token_hash, None)
            if record.socket_id:
                self._by_socket.pop(record.socket_id, None)
            identity = self._identities.get(record.identity_id)
            if identity:
                identity.sessions.discard(session_id)
            return record

    def revoke_identity_sessions(self, identity_id: str) -> list[SessionRecord]:
        with self._lock:
            identity = self._identities.get(identity_id)
            session_ids = list(identity.sessions) if identity else []
        return [record for sid in session_ids if (record := self.revoke(sid)) is not None]

    def purge_expired(self) -> list[SessionRecord]:
        now = datetime.now(timezone.utc)
        with self._lock:
            expired = [record for record in self._sessions.values() if record.is_expired(now)]
        purged = []
        for record in expired:
            removed = self.revoke(record.session_id)
            if removed:
                purged.append(removed)
        if purged:
            logger.info("Purged %d expired session(s)", len(purged))
        return purged

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "sessions": len(self._sessions),
                "identities": len(self._identities),
                "bound_sockets": len(self._by_socket),
            }

    def clear(self) -> None:
        with self._lock:
            self._sessions.clear()
            self._by_token.clear()
            self._by_socket.clear()
            self._identities.clear()
            self._identity_by_token.clear()


def new_csrf_token() -> str:
    return secrets.token_urlsafe(24)

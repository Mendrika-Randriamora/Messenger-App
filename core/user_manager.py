"""In-memory user registry with duplicate-pseudonym handling."""

from __future__ import annotations

import threading

from models.user import NetworkCapability, PublicUser, User


class UserManager:
    def __init__(self) -> None:
        self._users: dict[str, User] = {}
        self._session_index: dict[str, str] = {}
        self._lock = threading.RLock()

    def add_user(
        self,
        *,
        user_id: str,
        session_id: str,
        username: str,
        ip_address: str,
        local_ip: str | None = None,
        capabilities: list[NetworkCapability] | None = None,
        tcp_endpoint: str | None = None,
    ) -> User:
        with self._lock:
            self.remove_session(session_id)
            display_name, discriminator = self._allocate_display_name(username)
            user = User(
                id=user_id,
                session_id=session_id,
                username=username,
                display_name=display_name,
                discriminator=discriminator,
                ip_address=ip_address,
                local_ip=local_ip,
                capabilities=capabilities or [],
                tcp_endpoint=tcp_endpoint,
            )
            self._users[user_id] = user
            self._session_index[session_id] = user_id
            return user

    def _allocate_display_name(self, username: str) -> tuple[str, int]:
        taken = {u.display_name.casefold() for u in self._users.values()}
        base = username
        if base.casefold() not in taken:
            return base, 1
        candidate = 2
        while f"{base} ({candidate})".casefold() in taken:
            candidate += 1
        return f"{base} ({candidate})", candidate

    def remove_session(self, session_id: str) -> User | None:
        with self._lock:
            user_id = self._session_index.pop(session_id, None)
            if user_id is None:
                return None
            return self._users.pop(user_id, None)

    def remove_user(self, user_id: str) -> User | None:
        with self._lock:
            user = self._users.pop(user_id, None)
            if user is not None:
                self._session_index.pop(user.session_id, None)
            return user

    def get(self, user_id: str) -> User | None:
        with self._lock:
            return self._users.get(user_id)

    def get_by_session(self, session_id: str) -> User | None:
        with self._lock:
            user_id = self._session_index.get(session_id)
            return self._users.get(user_id) if user_id else None

    def all_users(self) -> list[User]:
        with self._lock:
            return list(self._users.values())

    def public_users(self) -> list[PublicUser]:
        return [user.to_public() for user in sorted(self.all_users(), key=lambda u: u.display_name.casefold())]

    def count(self) -> int:
        with self._lock:
            return len(self._users)

    def clear(self) -> None:
        with self._lock:
            self._users.clear()
            self._session_index.clear()

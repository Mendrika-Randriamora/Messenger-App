"""Socket.IO connection registry implementing the abstract transport."""

from __future__ import annotations

import logging
import threading
from typing import Any

from config.constants import PUBLIC_ROOM, USER_ROOM_PREFIX
from core.event_manager import EventManager
from core.transport import MessageTransport
from core.user_manager import UserManager
from models.user import User
from server.session_manager import SessionManager

logger = logging.getLogger(__name__)


class ConnectionManager(MessageTransport):
    def __init__(
        self,
        *,
        socketio,
        users: UserManager,
        sessions: SessionManager,
        event_manager: EventManager | None = None,
        namespace: str = "/",
    ) -> None:
        self._socketio = socketio
        self._users = users
        self._sessions = sessions
        self._events = event_manager
        self._namespace = namespace
        self._user_sockets: dict[str, str] = {}
        self._sid_users: dict[str, str] = {}
        self._lock = threading.RLock()

    # ------------------------------------------------------------------
    # Registration
    # ------------------------------------------------------------------
    def register(self, socket_id: str, user: User) -> str | None:
        """Register a socket, returning a displaced socket id if any."""
        with self._lock:
            previous = self._user_sockets.get(user.id)
            self._user_sockets[user.id] = socket_id
            self._sid_users[socket_id] = user.id

        self._enter_room(socket_id, PUBLIC_ROOM)
        self._enter_room(socket_id, f"{USER_ROOM_PREFIX}{user.id}")

        if previous and previous != socket_id:
            logger.info("Replacing previous socket for %s", user.id)
            self._emit_to_sid(previous, "session:replaced", {"reason": "Nouvelle connexion pour cette identité."})
            try:
                self._socketio.server.disconnect(previous, namespace=self._namespace)
            except Exception:  # pragma: no cover - already gone
                logger.debug("Previous socket already disconnected", exc_info=True)
            return previous
        return None

    def unregister(self, socket_id: str) -> User | None:
        with self._lock:
            user_id = self._sid_users.pop(socket_id, None)
            if user_id is None:
                return None
            is_current = self._user_sockets.get(user_id) == socket_id
            if is_current:
                self._user_sockets.pop(user_id, None)
        self._sessions.unbind_socket(socket_id)
        if not is_current:
            return None
        user = self._users.remove_user(user_id)
        if user is not None and self._events:
            self._events.publish("connection.closed", {"user_id": user.id})
        return user

    # ------------------------------------------------------------------
    # Transport interface
    # ------------------------------------------------------------------
    def send_to_user(self, user_id: str, event: str, data: dict[str, Any]) -> bool:
        with self._lock:
            socket_id = self._user_sockets.get(user_id)
        if not socket_id:
            return False
        return self._emit_to_sid(socket_id, event, data)

    def broadcast_public(self, event: str, data: dict[str, Any]) -> int:
        try:
            self._socketio.emit(event, data, to=PUBLIC_ROOM, namespace=self._namespace)
        except Exception:
            logger.exception("Failed to broadcast public event %s", event)
            return 0
        with self._lock:
            return len(self._user_sockets)

    def is_online(self, user_id: str) -> bool:
        with self._lock:
            return user_id in self._user_sockets

    # ------------------------------------------------------------------
    def socket_for(self, user_id: str) -> str | None:
        with self._lock:
            return self._user_sockets.get(user_id)

    def user_for_socket(self, socket_id: str) -> str | None:
        with self._lock:
            return self._sid_users.get(socket_id)

    def online_user_ids(self) -> list[str]:
        with self._lock:
            return list(self._user_sockets)

    def online_count(self) -> int:
        with self._lock:
            return len(self._user_sockets)

    def count_for_ip(self, ip_address: str) -> int:
        return sum(1 for user in self._users.all_users() if user.ip_address == ip_address)

    def send_to_socket(self, socket_id: str, event: str, data: dict[str, Any]) -> bool:
        return self._emit_to_sid(socket_id, event, data)

    def disconnect_socket(self, socket_id: str, reason: str = "server") -> None:
        try:
            self._socketio.server.disconnect(socket_id, namespace=self._namespace)
        except Exception:
            logger.debug("Could not disconnect socket %s", socket_id, exc_info=True)

    # ------------------------------------------------------------------
    def _emit_to_sid(self, socket_id: str, event: str, data: dict[str, Any]) -> bool:
        try:
            self._socketio.emit(event, data, to=socket_id, namespace=self._namespace)
            return True
        except Exception:
            logger.exception("Failed to emit %s to socket", event)
            return False

    def _enter_room(self, socket_id: str, room: str) -> None:
        try:
            self._socketio.server.enter_room(socket_id, room, namespace=self._namespace)
        except Exception:  # pragma: no cover - e.g. socket already closed
            logger.debug("Could not add socket %s to room %s", socket_id, room, exc_info=True)

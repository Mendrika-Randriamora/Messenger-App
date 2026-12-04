"""WebSocket adapter (Flask-SocketIO): authentication, presence and events."""

from __future__ import annotations

import logging
from typing import Any

from flask import request

from config.constants import SESSION_COOKIE_NAME
from config.constants import AuthenticationError, MessengerError, RateLimitError, ValidationError
from models.user import PublicUser
from server.application import ApplicationContext
from security.session_security import client_ip_from_environ

logger = logging.getLogger(__name__)


class WebSocketServer:
    def __init__(self, context: ApplicationContext) -> None:
        self.context = context
        self.socketio = None

    # ------------------------------------------------------------------
    def register(self, socketio) -> None:
        self.socketio = socketio
        context = self.context

        @socketio.on("connect")
        def _connect(auth):  # type: ignore[no-untyped-def]
            return self._handle_connect(auth)

        @socketio.on("disconnect")
        def _disconnect(reason=None):  # type: ignore[no-untyped-def]
            self._handle_disconnect(reason)

        @socketio.on("metrics:ping")
        def _metrics_ping(payload):  # type: ignore[no-untyped-def]
            # Lightweight authenticated echo used by the diagnostics page for RTT.
            if self._current_user() is None:
                return
            self.socketio.emit("metrics:pong", payload if isinstance(payload, dict) else {}, to=request.sid)

        @socketio.on("message:send")
        def _message_send(payload):  # type: ignore[no-untyped-def]
            self._handle_message_send(payload)

        @socketio.on("message:ack")
        def _message_ack(payload):  # type: ignore[no-untyped-def]
            self._handle_message_ack(payload)

        @socketio.on("file:share")
        def _file_share(payload):  # type: ignore[no-untyped-def]
            self._handle_file_share(payload)

        @socketio.on("transfer:cancel")
        def _transfer_cancel(payload):  # type: ignore[no-untyped-def]
            self._handle_transfer_cancel(payload)

        @socketio.on("client:capabilities")
        def _capabilities(payload):  # type: ignore[no-untyped-def]
            self._handle_capabilities(payload)

        logger.debug("WebSocket handlers registered")

    # ------------------------------------------------------------------
    # Connection lifecycle
    # ------------------------------------------------------------------
    def _handle_connect(self, auth: Any) -> bool:
        context = self.context
        origin = request.headers.get("Origin")
        if not context.origin_policy.is_allowed(origin, request.host):
            logger.warning("Rejected socket connection from disallowed origin %s", origin)
            raise ConnectionRefusedError("origin_not_allowed")

        auth_data = auth if isinstance(auth, dict) else {}
        token = auth_data.get("token") or request.cookies.get(SESSION_COOKIE_NAME)
        record = context.sessions.validate_token(token)
        if record is None:
            logger.info("Rejected unauthenticated socket connection")
            raise ConnectionRefusedError("authentication_required")

        identity_token = auth_data.get("identity_token")
        if identity_token:
            identity = context.sessions.resolve_identity(str(identity_token))
            if identity is None or identity.id != record.identity_id:
                logger.warning("Rejected socket with mismatched identity token")
                raise ConnectionRefusedError("identity_mismatch")

        context.sessions.purge_expired()
        if context.connections.count_for_ip(record.ip_address) >= context.settings.max_connections_per_ip:
            logger.warning("Connection limit reached for IP %s", record.ip_address)
            raise ConnectionRefusedError("too_many_connections")

        capabilities = record.capabilities
        if isinstance(auth_data.get("capabilities"), list):
            capabilities = context.user_capabilities(auth_data["capabilities"])
        local_ip = auth_data.get("local_ip") or record.local_ip
        tcp_endpoint = auth_data.get("tcp_endpoint") or record.tcp_endpoint

        user = context.users.add_user(
            user_id=record.identity_id,
            session_id=record.session_id,
            username=record.username,
            ip_address=record.ip_address,
            local_ip=local_ip,
            capabilities=capabilities,
            tcp_endpoint=tcp_endpoint,
        )
        context.connections.register(request.sid, user)
        context.sessions.bind_socket(record.session_id, request.sid)

        public_user = user.to_public()
        plan = context.transfers.plan(capabilities, direct_endpoint=tcp_endpoint)
        pending_before = context.pending.user_stats(user.id)["messages"]
        socketio = self.socketio
        socketio.emit(
            "session:ready",
            {
                "user": public_user.model_dump(mode="json"),
                "users": [u.model_dump(mode="json") for u in context.users.public_users()],
                "server": context.server_info(),
                "protocol_plan": plan.model_dump(mode="json"),
                "pending_count": pending_before,
            },
            to=request.sid,
        )
        context.connections.broadcast_public(
            "user:joined", {"user": public_user.model_dump(mode="json")}
        )

        delivered = context.delivery.deliver_pending(user.id)
        if delivered:
            socketio.emit("queue:delivered", {"count": delivered}, to=request.sid)

        if context.events:
            context.events.publish(
                "connection.opened", {"user_id": user.id, "ip": record.ip_address}
            )
        logger.info("User %s connected from %s (users=%d)", user.id, record.ip_address, context.users.count())
        return True

    def _handle_disconnect(self, reason: Any = None) -> None:
        context = self.context
        try:
            user = context.connections.unregister(request.sid)
        except Exception:  # pragma: no cover - teardown races
            logger.exception("Error while unregistering socket")
            return
        if user is None:
            return
        context.connections.broadcast_public(
            "user:left",
            {"user_id": user.id, "display_name": user.display_name},
        )
        logger.info("User %s disconnected (%s)", user.id, reason)

    # ------------------------------------------------------------------
    # Messaging events
    # ------------------------------------------------------------------
    def _handle_message_send(self, payload: Any) -> None:
        user = self._current_user()
        if user is None:
            return
        payload_dict = payload if isinstance(payload, dict) else {}
        client_ref = str(payload_dict.get("client_ref", ""))
        try:
            self._enforce_socket_rate(user.id)
            command_response = self.context.command_manager.dispatch(
                user, str(payload_dict.get("body") or "")
            )
            if command_response is not None:
                # System command response (e.g. /set-led, /check-status) already published.
                return
            self.context.messages.send_message(user, payload_dict)
        except MessengerError as exc:
            self._emit_error(client_ref, exc)
        except Exception:
            logger.exception("Unhandled error while sending a message")
            self._emit_error(client_ref, ValidationError("Le message n'a pas pu être envoyé."))

    def _handle_file_share(self, payload: Any) -> None:
        user = self._current_user()
        if user is None:
            return
        payload_dict = payload if isinstance(payload, dict) else {}
        client_ref = str(payload_dict.get("client_ref", ""))
        try:
            self._enforce_socket_rate(user.id)
            self.context.messages.share_file(user, payload_dict)
        except MessengerError as exc:
            self._emit_error(client_ref, exc)
        except Exception:
            logger.exception("Unhandled error while sharing a file")
            self._emit_error(client_ref, ValidationError("Le fichier n'a pas pu être partagé."))

    def _handle_message_ack(self, payload: Any) -> None:
        user = self._current_user()
        if user is None:
            return
        payload_dict = payload if isinstance(payload, dict) else {}
        message_id = str(payload_dict.get("message_id", "")).strip()
        if not message_id:
            return
        try:
            self.context.delivery.acknowledge(user.id, message_id)
        except Exception:
            logger.exception("Error while acknowledging message")

    def _handle_transfer_cancel(self, payload: Any) -> None:
        user = self._current_user()
        if user is None:
            return
        payload_dict = payload if isinstance(payload, dict) else {}
        transfer_id = str(payload_dict.get("transfer_id", "")).strip()
        if not transfer_id:
            return
        record = self.context.transfers.cancel(transfer_id, user_id=user.id)
        self.socketio.emit(
            "transfer:cancelled",
            {"transfer_id": transfer_id, "cancelled": record},
            to=request.sid,
        )

    def _handle_capabilities(self, payload: Any) -> None:
        user = self._current_user()
        if user is None:
            return
        payload_dict = payload if isinstance(payload, dict) else {}
        capabilities = self.context.user_capabilities(payload_dict.get("capabilities") or [])
        user.capabilities = capabilities
        user.tcp_endpoint = payload_dict.get("tcp_endpoint") or user.tcp_endpoint
        plan = self.context.transfers.plan(capabilities, direct_endpoint=user.tcp_endpoint)
        self.socketio.emit(
            "protocol:plan",
            {
                "plan": plan.model_dump(mode="json"),
                "user": PublicUser.model_validate(user.to_public()).model_dump(mode="json"),
            },
            to=request.sid,
        )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _current_user(self):
        user_id = self.context.connections.user_for_socket(request.sid)
        if not user_id:
            return None
        user = self.context.users.get(user_id)
        if user is None:
            return None
        return user

    def _enforce_socket_rate(self, user_id: str) -> None:
        limit = self.context.settings.rate_limit_socket_events_per_10s
        if not self.context.socket_limiter.allow(f"socket:{user_id}", limit=limit, window_seconds=10.0):
            raise RateLimitError("Trop d'événements envoyés. Patientez quelques secondes.")

    def _emit_error(self, client_ref: str, exc: MessengerError) -> None:
        self.socketio.emit(
            "message:error",
            {
                "client_ref": client_ref,
                "code": exc.code,
                "message": str(exc),
            },
            to=request.sid,
        )

    def _client_ip(self) -> str:
        return client_ip_from_environ(
            request.environ, trust_proxy=self.context.settings.trust_proxy_headers
        )

    def _require_auth(self) -> bool:
        if self._current_user() is None:
            raise AuthenticationError()
        return True

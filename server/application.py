"""Application composition root.

Wires configuration, domain managers, Flask, Socket.IO and the HTTP API
together while keeping every layer replaceable and independently testable.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from flask import Flask
from flask_socketio import SocketIO

from config.constants import CLIENT_HEADER, SESSION_COOKIE_NAME, __version__
from config.logging_config import configure_logging
from config.settings import Settings, get_settings
from core.delivery_manager import DeliveryManager
from core.event_manager import EventManager
from core.file_manager import FileManager
from core.message_manager import MessageManager
from core.pending_message_queue import PendingMessageQueue
from core.protocol_manager import ProtocolManager
from core.transfer_manager import TransferManager
from core.user_manager import UserManager
from core.command_manager import CommandManager
from core.firebase_client import FirebaseDeviceClient
from models.user import NetworkCapability
from security.rate_limiter import SlidingWindowRateLimiter
from security.session_security import OriginPolicy
from server.connection_manager import ConnectionManager
from server.session_manager import SessionManager

logger = logging.getLogger(__name__)

SESSION_COOKIE_MAX_AGE = 60 * 60 * 24 * 365  # session record enforces expiry too


@dataclass
class ApplicationContext:
    """Explicit service container shared by HTTP and WebSocket adapters."""

    settings: Settings
    events: EventManager
    users: UserManager
    sessions: SessionManager
    pending: PendingMessageQueue
    protocols: ProtocolManager
    transfers: TransferManager
    files: FileManager
    delivery: DeliveryManager
    messages: MessageManager
    command_manager: CommandManager
    connections: ConnectionManager
    rate_limiter: SlidingWindowRateLimiter
    login_limiter: SlidingWindowRateLimiter
    socket_limiter: SlidingWindowRateLimiter
    origin_policy: OriginPolicy
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    websocket: Any = None
    discovery_client: Any = None
    discovery_responder: Any = None
    server_manager: Any = None
    runtime_ports: dict[str, int] = field(default_factory=dict)

    # ------------------------------------------------------------------
    def server_info(self) -> dict[str, Any]:
        settings = self.settings
        http_port = self.runtime_ports.get("http", settings.port)
        tcp_port = self.runtime_ports.get("tcp")
        ftp_port = self.runtime_ports.get("ftp")
        sftp_port = self.runtime_ports.get("sftp")
        udp_port = self.runtime_ports.get("udp")
        return {
            "name": settings.app_name,
            "version": __version__,
            "environment": settings.environment,
            "capabilities": self.protocols.server_capabilities(),
            "protocols": self.protocols.describe(),
            "limits": {
                "max_file_size_mb": settings.max_file_size_mb,
                "max_message_length": settings.max_message_length,
                "max_recipients_per_message": settings.max_recipients_per_message,
                "max_username_length": settings.max_username_length,
                "file_retention_seconds": settings.file_retention_seconds,
                "pending_ttl_seconds": settings.pending_ttl_seconds,
                "max_uploads_per_user": settings.max_uploads_per_user,
            },
            "services": {
                "http_port": http_port,
                "tcp_port": tcp_port,
                "ftp_port": ftp_port,
                "ftp_tls": settings.ftp_tls_enabled,
                "sftp_port": sftp_port,
                "udp_port": udp_port,
            },
            "public_base_url": settings.public_base_url or None,
        }

    def browser_capabilities(self, secure: bool = False) -> list[str]:
        caps = ["websocket", "http"]
        if secure:
            caps.append("https")
        return caps

    def is_known_user(self, user_id: str) -> bool:
        return self.sessions.identity_exists(user_id)

    def user_capabilities(self, capabilities: list[str]) -> list[NetworkCapability]:
        result: list[NetworkCapability] = []
        for item in capabilities:
            try:
                result.append(NetworkCapability(item))
            except ValueError:
                continue
        return result


@dataclass
class MessengerApplication:
    settings: Settings
    context: ApplicationContext
    flask_app: Flask
    socketio: SocketIO

    def run(self) -> None:
        from server.server_manager import ServerManager

        ServerManager(self).run()


def create_application(
    settings: Settings | None = None,
    *,
    configure_logs: bool = True,
) -> MessengerApplication:
    settings = (settings or get_settings()).finalize()
    if configure_logs:
        configure_logging(settings.log_level, settings.log_path, settings.log_file)

    if settings.is_production and not settings.ssl_enabled and not settings.public_base_url:
        logger.warning(
            "Production mode without HTTPS: configure TLS or a trusted reverse proxy before exposing this server."
        )

    # --- Domain / infrastructure ---------------------------------------
    events = EventManager()
    users = UserManager()
    sessions = SessionManager(settings)
    pending = PendingMessageQueue(settings)
    protocols = ProtocolManager(settings)
    rate_limiter = SlidingWindowRateLimiter()
    login_limiter = SlidingWindowRateLimiter()
    socket_limiter = SlidingWindowRateLimiter()
    transfers = TransferManager(settings=settings, protocol_manager=protocols, event_manager=events)
    files = FileManager(settings=settings, event_manager=events)

    # --- Flask / Socket.IO ---------------------------------------------
    flask_app = Flask(
        __name__,
        template_folder=str(settings.project_root / "web" / "templates"),
        static_folder=str(settings.project_root / "web" / "static"),
        static_url_path="/static",
    )
    flask_app.config.update(
        SECRET_KEY=settings.secret_key,
        MAX_CONTENT_LENGTH=settings.max_file_size_bytes + 2 * 1024 * 1024,
        JSON_SORT_KEYS=False,
        TEMPLATES_AUTO_RELOAD=settings.debug,
        PROPAGATE_EXCEPTIONS=False,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=settings.cookie_secure,
    )
    flask_app.json.ensure_ascii = False

    socketio = SocketIO(
        flask_app,
        async_mode="threading",
        cors_allowed_origins=settings.allowed_origins_list or None,
        ping_interval=settings.websocket_ping_interval,
        ping_timeout=settings.websocket_ping_timeout,
        max_http_buffer_size=10 * 1024 * 1024,
        logger=settings.verbose_socketio_logs,
        engineio_logger=settings.verbose_socketio_logs,
    )

    connections = ConnectionManager(
        socketio=socketio,
        users=users,
        sessions=sessions,
        event_manager=events,
    )
    delivery = DeliveryManager(
        transport=connections,
        pending_queue=pending,
        settings=settings,
        event_manager=events,
    )
    messages = MessageManager(
        settings=settings,
        users=users,
        delivery=delivery,
        files=files,
        rate_limiter=rate_limiter,
        is_known_user=sessions.identity_exists,
        event_manager=events,
    )
    firebase_client = FirebaseDeviceClient(settings=settings)
    command_manager = CommandManager(
        firebase=firebase_client,
        delivery=delivery,
        rate_limiter=rate_limiter,
        settings=settings,
    )

    context = ApplicationContext(
        settings=settings,
        events=events,
        users=users,
        sessions=sessions,
        pending=pending,
        protocols=protocols,
        transfers=transfers,
        files=files,
        delivery=delivery,
        messages=messages,
        command_manager=command_manager,
        connections=connections,
        rate_limiter=rate_limiter,
        login_limiter=login_limiter,
        socket_limiter=socket_limiter,
        origin_policy=OriginPolicy(settings.allowed_origins_list),
    )
    flask_app.extensions["messenger"] = context

    # --- Adapters -------------------------------------------------------
    from protocols.websocket.websocket_server import WebSocketServer
    from web.routes.pages import pages_bp
    from protocols.http.api import api_bp

    websocket = WebSocketServer(context)
    websocket.register(socketio)
    context.websocket = websocket

    flask_app.register_blueprint(pages_bp)
    flask_app.register_blueprint(api_bp)

    _install_security_headers(flask_app, context)
    _install_error_handlers(flask_app, context)

    logger.info(
        "%s %s ready (storage=%s, http=%s:%s, debug=%s)",
        settings.app_name,
        __version__,
        settings.storage_path,
        settings.host,
        settings.port,
        settings.debug,
    )
    return MessengerApplication(settings=settings, context=context, flask_app=flask_app, socketio=socketio)


def _install_security_headers(app: Flask, context: ApplicationContext) -> None:
    @app.after_request
    def _headers(response):  # type: ignore[override]
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: blob:; "
            "media-src 'self' blob:; "
            "connect-src 'self' ws: wss:; "
            "font-src 'self'; "
            "object-src 'none'; "
            "base-uri 'none'; "
            "form-action 'self'; "
            "frame-ancestors 'none'",
        )
        if context.settings.cookie_secure:
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        return response


def _install_error_handlers(app: Flask, context: ApplicationContext) -> None:
    from werkzeug.exceptions import HTTPException, RequestEntityTooLarge

    from config.constants import MessengerError

    @app.errorhandler(RequestEntityTooLarge)
    def _too_large(_error):
        limit = context.settings.max_file_size_mb
        return {
            "error": {
                "code": "file_too_large",
                "message": f"Fichier trop volumineux (maximum {limit} Mo).",
            }
        }, 413

    @app.errorhandler(MessengerError)
    def _messenger_error(error: MessengerError):
        from flask import jsonify, request

        if request.path.startswith("/api/"):
            return jsonify({"error": error.to_dict()}), error.http_status
        return error.to_dict(), error.http_status

    @app.errorhandler(HTTPException)
    def _http_error(error: HTTPException):
        from flask import jsonify, request

        if request.path.startswith("/api/"):
            return (
                jsonify(
                    {
                        "error": {
                            "code": f"http_{error.code}",
                            "message": error.description or "Erreur HTTP.",
                        }
                    }
                ),
                error.code or 500,
            )
        return error

"""Runtime composition: start optional network services, sweeper and Flask.

``ServerManager`` is deliberately explicit: every optional service is started
best-effort, its *real* bound port is recorded, and a failure never hides
behind a misleading "available" flag.  The HTTP/Socket.IO server is the only
mandatory component.
"""

from __future__ import annotations

import logging
import signal
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from werkzeug.serving import BaseWSGIServer, make_server

from config.settings import Settings
from protocols.base_protocol import ProtocolError
from protocols.ftp.ftp_server import FtpsServer
from protocols.sftp.sftp_server import SftpServer
from protocols.tcp.tcp_server import TcpFileServer
from protocols.udp.discovery import DiscoveryClient, DiscoveryResponder
from security.network import format_endpoint
from security.tls import ensure_self_signed_certificate
from server.application import MessengerApplication

logger = logging.getLogger(__name__)


class ServerManager:
    def __init__(self, application: MessengerApplication) -> None:
        self.application = application
        self.settings: Settings = application.settings
        self.context = application.context
        self.ftps: FtpsServer | None = None
        self.sftp: SftpServer | None = None
        self.tcp: TcpFileServer | None = None
        self.discovery: DiscoveryResponder | None = None
        self._sweeper: threading.Thread | None = None
        self._http_server: BaseWSGIServer | None = None
        self._running = threading.Event()
        self._shutdown = threading.Event()
        self._http_failed = threading.Event()
        self._started_at: datetime | None = None

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    @property
    def is_running(self) -> bool:
        return self._running.is_set()

    @property
    def bound_port(self) -> int | None:
        """Actual HTTP port once listening (``None`` before the socket binds)."""
        if self._http_server is not None:
            return int(self._http_server.server_port)
        return self.context.runtime_ports.get("http")

    def wait_until_ready(self, timeout: float = 10.0) -> bool:
        """Block until the HTTP socket is bound (used by scripts and tests)."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.bound_port:
                return True
            if self._http_failed.is_set():
                return False
            time.sleep(0.02)
        return False

    def stop(self) -> None:
        """Ask the blocking HTTP loop to exit.

        Safe to call from another thread (signal handler, tests, CLI).  The
        serving thread returns from :meth:`run`, which then stops optional
        services in its ``finally`` block.
        """
        self._running.clear()
        server = self._http_server
        if server is not None:
            try:
                server.shutdown()
            except Exception:  # pragma: no cover - defensive shutdown
                logger.exception("Error while stopping the HTTP server")

    def start_services(self) -> None:
        """Start every configured optional service (never raises for one)."""
        if self._running.is_set():
            return
        self._shutdown.clear()
        self._http_failed.clear()
        self.context.server_manager = self
        self.settings.ensure_directories()
        self._cleanup_stale_storage()
        self._start_ftps()
        self._start_sftp()
        self._start_tcp()
        self._start_discovery()
        self._running.set()
        self._started_at = datetime.now(timezone.utc)
        self._sweeper = threading.Thread(target=self._sweep_loop, name="messenger-sweeper", daemon=True)
        self._sweeper.start()
        logger.info(
            "Services ready: %s",
            ", ".join(
                f"{name}={endpoint or 'off'}"
                for name, endpoint in (
                    ("http", format_endpoint(self.settings.host, self.settings.port)),
                    ("tcp", self.context.protocols.describe().get("tcp", {}).get("endpoint")),
                    ("ftps", self.context.protocols.describe().get("ftps", {}).get("endpoint")),
                    ("sftp", self.context.protocols.describe().get("sftp", {}).get("endpoint")),
                    ("udp", self.context.protocols.describe().get("udp", {}).get("endpoint")),
                )
            ),
        )

    def stop_services(self) -> None:
        self._running.clear()
        self._shutdown.set()
        for name, service in (
            ("UDP discovery", self.discovery),
            ("TCP", self.tcp),
            ("SFTP", self.sftp),
            ("FTPS", self.ftps),
        ):
            if service is None:
                continue
            try:
                service.stop()
            except Exception:  # pragma: no cover - defensive shutdown
                logger.exception("Error while stopping %s", name)
        self.discovery = None
        self.tcp = None
        self.sftp = None
        self.ftps = None
        self.context.discovery_client = None
        self.context.discovery_responder = None
        if self._sweeper and self._sweeper.is_alive():
            self._sweeper.join(timeout=3)
        self._sweeper = None
        # No persistent history: pending messages and temporary files go away.
        try:
            self.context.pending.clear()
        except Exception:  # pragma: no cover - defensive
            logger.exception("Could not clear pending queue")
        for name in ("tcp", "ftp", "ftps", "sftp", "udp"):
            self.context.protocols.set_availability(name, False, reason="Service arrêté")
        self.context.runtime_ports.clear()
        try:
            self.application.socketio.server.shutdown()
        except Exception:  # pragma: no cover - defensive shutdown
            logger.exception("Could not shut down Socket.IO background tasks")
        logger.info("All optional services stopped")

    def run(self) -> None:
        """Start services and serve HTTP/Socket.IO until interrupted."""
        self.start_services()
        self._install_signal_handlers()
        try:
            self._serve_http()
        finally:
            self._running.clear()
            self.stop_services()

    # ------------------------------------------------------------------
    # Optional services
    # ------------------------------------------------------------------
    def _start_ftps(self) -> None:
        settings = self.settings
        if not settings.ftp_enabled:
            self.context.protocols.set_availability("ftps", False, reason="FTPS désactivé (FTP_ENABLED=false).")
            return
        if not settings.ftp_tls_enabled and not settings.ftp_allow_plain:
            self.context.protocols.set_availability(
                "ftps",
                False,
                reason="FTP en clair interdit (activez FTPS ou FTP_ALLOW_PLAIN sur un LAN isolé).",
            )
            return
        server = FtpsServer(settings=settings, event_manager=self.context.events)
        try:
            server.start()
        except ProtocolError as exc:
            logger.error("FTPS unavailable: %s", exc)
            self.context.protocols.set_availability("ftps", False, reason=str(exc))
            return
        self.ftps = server
        self.context.files.add_access_provider(server)
        endpoint = format_endpoint(server.advertised_host(), server.port)
        self.context.runtime_ports["ftp"] = server.port
        self.context.protocols.set_availability(
            "ftps",
            True,
            reason="Serveur FTPS" if server.tls_enabled else "Serveur FTP en clair (LAN isolé)",
            endpoint=endpoint,
        )

    def _start_sftp(self) -> None:
        settings = self.settings
        if not settings.sftp_enabled:
            self.context.protocols.set_availability("sftp", False, reason="SFTP désactivé (SFTP_ENABLED=false).")
            return
        server = SftpServer(settings=settings, event_manager=self.context.events)
        try:
            server.start()
        except ProtocolError as exc:
            logger.error("SFTP unavailable: %s", exc)
            self.context.protocols.set_availability("sftp", False, reason=str(exc))
            return
        self.sftp = server
        self.context.files.add_access_provider(server)
        endpoint = format_endpoint(server.advertised_host(), server.port)
        self.context.runtime_ports["sftp"] = server.port
        self.context.protocols.set_availability("sftp", True, reason="Serveur SFTP", endpoint=endpoint)

    def _start_tcp(self) -> None:
        settings = self.settings
        if not settings.tcp_file_enabled:
            self.context.protocols.set_availability("tcp", False, reason="TCP désactivé (TCP_FILE_ENABLED=false).")
            return
        server = TcpFileServer(
            settings=settings,
            receive_dir=settings.temp_path / "tcp-incoming",
            event_manager=self.context.events,
        )
        try:
            server.start()
        except ProtocolError as exc:
            logger.error("TCP receiver unavailable: %s", exc)
            self.context.protocols.set_availability("tcp", False, reason=str(exc))
            return
        self.tcp = server
        self.context.runtime_ports["tcp"] = server.port
        self.context.protocols.set_availability(
            "tcp",
            True,
            reason="Réception TCP optionnelle côté serveur (les clients Python écoutent aussi en direct).",
            endpoint=server.advertised_endpoint(),
        )

    def _start_discovery(self) -> None:
        settings = self.settings
        if not settings.udp_discovery_enabled:
            self.context.protocols.set_availability("udp", False, reason="Découverte UDP désactivée.")
            self.context.discovery_client = None
            return
        responder = DiscoveryResponder(
            settings=settings,
            event_manager=self.context.events,
            info_provider=self.context.server_info,
        )
        try:
            responder.start()
        except ProtocolError as exc:
            logger.error("UDP discovery unavailable: %s", exc)
            self.context.protocols.set_availability("udp", False, reason=str(exc))
            self.context.discovery_client = None
            return
        self.discovery = responder
        self.context.discovery_responder = responder
        self.context.runtime_ports["udp"] = responder.port
        self.context.discovery_client = DiscoveryClient(
            settings=settings,
            port=responder.port,
            extra_addresses=["127.0.0.1"],
        )
        self.context.protocols.set_availability(
            "udp",
            True,
            reason="Découverte UDP (broadcast LAN)",
            endpoint=f"udp/{responder.port}",
        )

    # ------------------------------------------------------------------
    # Housekeeping
    # ------------------------------------------------------------------
    def _sweep_loop(self) -> None:
        interval = max(5, self.settings.pending_sweep_interval_seconds)
        while not self._shutdown.wait(interval):
            try:
                expired = self.context.pending.expire()
                if expired:
                    logger.info("Expired %d pending message(s)", len(expired))
                self.context.files.cleanup()
                self.context.sessions.purge_expired()
                if self.ftps is not None:
                    self.ftps.cleanup_expired()
                if self.sftp is not None:
                    self.sftp.cleanup_expired()
                self._cleanup_tcp_incoming()
            except Exception:  # pragma: no cover - sweeper must survive
                logger.exception("Housekeeping cycle failed")

    def _cleanup_tcp_incoming(self) -> None:
        directory = self.settings.temp_path / "tcp-incoming"
        if not directory.is_dir():
            return
        cutoff = time.time() - self.settings.file_retention_seconds
        removed = 0
        for path in directory.iterdir():
            try:
                if path.is_file() and path.stat().st_mtime < cutoff:
                    path.unlink(missing_ok=True)
                    removed += 1
            except OSError:
                logger.debug("Could not remove %s", path, exc_info=True)
        if removed:
            logger.info("Removed %d stale TCP receive file(s)", removed)

    def _cleanup_stale_storage(self) -> None:
        """Delete leftovers from a previous run (no persistent history)."""
        for directory in (self.settings.temp_path, self.settings.temp_path / "tcp-incoming"):
            if not directory.is_dir():
                continue
            for path in directory.iterdir():
                if not path.is_file():
                    continue
                try:
                    path.unlink()
                except OSError:
                    logger.debug("Could not remove stale file %s", path, exc_info=True)
        # Remove empty per-attachment FTPS/SFTP folders from a previous run.
        for root in (self.settings.ftp_root_path, self.settings.sftp_root_path):
            if not root.is_dir():
                continue
            for path in root.iterdir():
                if path.is_dir():
                    try:
                        for child in sorted(path.rglob("*"), reverse=True):
                            if child.is_file() or child.is_symlink():
                                child.unlink(missing_ok=True)
                            elif child.is_dir():
                                child.rmdir()
                        path.rmdir()
                    except OSError:
                        logger.debug("Could not clean %s", path, exc_info=True)

    # ------------------------------------------------------------------
    # HTTP server
    # ------------------------------------------------------------------
    def _serve_http(self) -> None:
        settings = self.settings
        ssl_context: tuple[str, str] | None = None
        scheme = "http"
        if settings.ssl_enabled:
            cert, key = self._tls_files()
            ssl_context = (str(cert), str(key))
            scheme = "https"

        try:
            server = make_server(
                settings.host,
                settings.port,
                self.application.flask_app,
                threaded=True,
                ssl_context=ssl_context,
            )
        except OSError as exc:
            self._http_failed.set()
            logger.error("Cannot bind %s:%s (%s)", settings.host, settings.port, exc)
            raise RuntimeError(
                f"Impossible d'écouter sur {settings.host}:{settings.port}: {exc}"
            ) from exc

        self._http_server = server
        self._running.set()
        port = int(server.server_port)
        self.context.runtime_ports["http"] = port
        bound_host = settings.host
        display_host = "127.0.0.1" if bound_host in {"0.0.0.0", "::"} else bound_host
        logger.info("%s interface available at %s://%s:%s", settings.app_name, scheme, display_host, port)
        logger.info("Press Ctrl+C to stop the server")

        try:
            server.serve_forever()
        finally:
            server.server_close()
            self._http_server = None
            logger.info("HTTP server stopped")

    def _tls_files(self) -> tuple[Path, Path]:
        settings = self.settings
        cert = settings.tls_cert_path
        key = settings.tls_key_path
        if cert and key and cert.exists() and key.exists():
            return cert, key
        if cert or key:
            logger.warning(
                "TLS_CERT_FILE/TLS_KEY_FILE are incomplete; generating a self-signed certificate instead."
            )
        return ensure_self_signed_certificate(
            settings.keys_path / "https_cert.pem",
            settings.keys_path / "https_key.pem",
            extra_hosts=[settings.host] if settings.host not in {"0.0.0.0", "::"} else [],
        )

    # ------------------------------------------------------------------
    def _install_signal_handlers(self) -> None:
        def _handler(signum, _frame):  # type: ignore[no-untyped-def]
            logger.info("Received signal %s; shutting down", signum)
            # ``shutdown`` must run outside the serving thread: it blocks until
            # serve_forever() returns, so delegating avoids a deadlock.
            threading.Thread(target=self.stop, name="messenger-shutdown", daemon=True).start()

        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                signal.signal(sig, _handler)
            except (ValueError, OSError):  # pragma: no cover - non-main thread
                pass

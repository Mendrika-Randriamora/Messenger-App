"""Real FTPS server with ephemeral, per-recipient read-only accounts.

Design
------
* Every private file share provisions one *short-lived* account per recipient.
* The account home directory contains exactly one file (the shared one) and
  grants read-only permissions (``elr``: change directory, list, retrieve).
* Credentials are random, expire with the file, and are revoked as soon as the
  file is deleted or its retention period elapses.
* TLS is mandatory by default.  Plain FTP is only started when the operator
  explicitly sets ``FTP_TLS_ENABLED=false`` **and** ``FTP_ALLOW_PLAIN=true``.
"""

from __future__ import annotations

import logging
import os
import secrets
import shutil
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from pyftpdlib.authorizers import AuthenticationFailed, DummyAuthorizer
from pyftpdlib.handlers import FTPHandler, TLS_FTPHandler
from pyftpdlib.servers import FTPServer

from config.settings import Settings
from core.event_manager import EventManager
from core.file_manager import FileAccessProvider
from models.attachment import TransferAccess
from protocols.base_protocol import BaseProtocol, ProtocolError
from security.file_validator import sanitize_filename
from security.network import detect_local_ip
from security.tls import ensure_self_signed_certificate

logger = logging.getLogger(__name__)

_UNSAFE_CHARS = "/\\"


@dataclass
class _Grant:
    username: str
    password: str
    attachment_id: str
    recipient_id: str
    home: Path
    expires_at: datetime
    remote_path: str


class _ExpiringAuthorizer(DummyAuthorizer):
    """``DummyAuthorizer`` with expiring accounts and a re-entrant lock.

    pyftpdlib mutates the user table from I/O threads; the lock keeps
    provisioning/revocation (called from HTTP request threads) safe.
    """

    def __init__(self) -> None:
        super().__init__()
        self._lock = threading.RLock()
        self._expiry: dict[str, float] = {}

    def add_ephemeral_account(self, username: str, password: str, home: Path, expires_at: datetime) -> None:
        with self._lock:
            self.add_user(username, password, str(home), perm="elr")
            self._expiry[username] = expires_at.timestamp()

    def remove_ephemeral_account(self, username: str) -> None:
        with self._lock:
            self._expiry.pop(username, None)
            if self.has_user(username):
                self.remove_user(username)

    def has_user(self, username):  # type: ignore[override]
        with self._lock:
            return super().has_user(username)

    def validate_authentication(self, username, password, handler):  # type: ignore[override]
        with self._lock:
            expires = self._expiry.get(username)
            if expires is None or expires <= time.time():
                raise AuthenticationFailed("This transfer link has expired.")
            super().validate_authentication(username, password, handler)

    def get_home_dir(self, username):  # type: ignore[override]
        with self._lock:
            return super().get_home_dir(username)

    def get_perms(self, username):  # type: ignore[override]
        with self._lock:
            return super().get_perms(username)

    def get_msg_login(self, username):  # type: ignore[override]
        with self._lock:
            return super().get_msg_login(username)

    def get_msg_quit(self, username):  # type: ignore[override]
        with self._lock:
            return super().get_msg_quit(username)


class _BaseHandler(FTPHandler):
    """Shared hardening for plain and TLS handlers."""

    def on_connect(self):  # pragma: no cover - logging only
        logger.debug("FTP connection from %s", self.remote_ip)

    def on_login(self, username):  # pragma: no cover - logging only
        logger.info("FTPS login from %s (account %s)", self.remote_ip, username)


class _TlsHandler(TLS_FTPHandler):
    def on_login(self, username):  # pragma: no cover - logging only
        logger.info("FTPS login from %s (account %s)", self.remote_ip, username)


class FtpsServer(BaseProtocol, FileAccessProvider):
    """Runs a real FTPS server and provisions per-recipient accounts."""

    name = "ftps"
    protocol = "ftps"

    def __init__(
        self,
        *,
        settings: Settings,
        event_manager: EventManager | None = None,
        root: Path | None = None,
    ) -> None:
        self.settings = settings
        self.events = event_manager
        self.root = Path(root or settings.ftp_root_path)
        self._authorizer = _ExpiringAuthorizer()
        self._grants: dict[str, dict[str, _Grant]] = {}
        self._lock = threading.RLock()
        self._server: FTPServer | None = None
        self._thread: threading.Thread | None = None
        self._running = threading.Event()
        self._shutdown = threading.Event()
        self._bound_port = 0
        self._tls = settings.ftp_tls_enabled
        self._cert_path: Path | None = None
        self._key_path: Path | None = None
        self._sweeper: threading.Thread | None = None

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    @property
    def is_running(self) -> bool:
        return self._running.is_set()

    @property
    def tls_enabled(self) -> bool:
        return self._tls

    @property
    def port(self) -> int:
        return self._bound_port

    def advertised_host(self) -> str:
        return self.settings.ftp_advertise_host.strip() or detect_local_ip() or "127.0.0.1"

    def start(self) -> None:
        if self._running.is_set():
            return
        self._shutdown.clear()
        if not self.settings.ftp_enabled:
            raise ProtocolError("Le serveur FTPS est désactivé (FTP_ENABLED=false).")
        if not self.settings.ftp_tls_enabled and not self.settings.ftp_allow_plain:
            raise ProtocolError(
                "FTP en clair interdit : activez FTP_TLS_ENABLED ou, sur un LAN isolé, FTP_ALLOW_PLAIN."
            )

        self.root.mkdir(parents=True, exist_ok=True)
        handler, tls = self._build_handler()
        start, end = self.settings.ftp_passive_port_range
        handler.passive_ports = range(start, end + 1)
        handler.authorizer = self._authorizer
        handler.banner = "Python Messenger secure file transfer"
        handler.max_login_attempts = 3
        handler.timeout = 300
        handler.permit_foreign_addresses = False

        try:
            server = FTPServer((self.settings.ftp_host, self.settings.ftp_port), handler)
            server.max_cons = self.settings.ftp_max_sessions
            server.max_cons_per_ip = 10
            self._bound_port = server.socket.getsockname()[1]
        except OSError as exc:
            raise ProtocolError(f"Impossible de démarrer le serveur FTPS : {exc}") from exc

        self._server = server
        self._tls = tls
        self._running.set()
        self._thread = threading.Thread(target=self._serve, name="ftps-server", daemon=True)
        self._thread.start()
        self._sweeper = threading.Thread(target=self._sweep_loop, name="ftps-sweeper", daemon=True)
        self._sweeper.start()
        logger.info(
            "FTPS server listening on %s:%s (TLS=%s, passive ports %s-%s)",
            self.settings.ftp_host,
            self._bound_port,
            tls,
            start,
            end,
        )

    def _build_handler(self):
        use_tls = self.settings.ftp_tls_enabled
        if use_tls:
            cert = self.settings.tls_cert_path
            key = self.settings.tls_key_path
            if not (cert and key and cert.exists() and key.exists()):
                cert, key = ensure_self_signed_certificate(
                    self.settings.keys_path / "ftps_cert.pem",
                    self.settings.keys_path / "ftps_key.pem",
                    extra_hosts=[self.advertised_host()],
                )
            self._cert_path, self._key_path = Path(cert), Path(key)

            class Handler(_TlsHandler):
                certfile = str(cert)
                keyfile = str(key)
                tls_control_required = True
                tls_data_required = True

            if self.settings.ftp_advertise_host.strip():
                Handler.masquerade_address = self.settings.ftp_advertise_host.strip()
            return Handler, True

        class PlainHandler(_BaseHandler):
            pass

        if self.settings.ftp_advertise_host.strip():
            PlainHandler.masquerade_address = self.settings.ftp_advertise_host.strip()
        return PlainHandler, False

    def _serve(self) -> None:
        server = self._server
        if server is None:
            return
        try:
            server.serve_forever(timeout=0.5, blocking=True, handle_exit=False)
        except Exception:  # pragma: no cover - defensive shutdown path
            logger.exception("FTPS server loop stopped unexpectedly")
        finally:
            self._running.clear()

    def stop(self) -> None:
        self._running.clear()
        self._shutdown.set()
        server = self._server
        self._server = None
        if server is not None:
            try:
                server.close_all()
            except Exception:  # pragma: no cover - defensive
                logger.debug("Error while closing FTPS server", exc_info=True)
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3)
        self._thread = None
        with self._lock:
            for grants in list(self._grants.values()):
                for grant in list(grants.values()):
                    self._drop_grant(grant)
            self._grants.clear()
        logger.info("FTPS server stopped")

    # ------------------------------------------------------------------
    # FileAccessProvider
    # ------------------------------------------------------------------
    def is_available(self) -> bool:
        return self._running.is_set()

    def provision(
        self,
        *,
        attachment_id: str,
        filename: str,
        source_path: Path,
        owner_id: str,
        recipient_id: str,
        expires_at: datetime,
    ) -> TransferAccess | None:
        if not self._running.is_set():
            return None
        source = Path(source_path)
        if not source.is_file():
            return None
        safe_name = sanitize_filename(filename)
        if any(char in safe_name for char in _UNSAFE_CHARS):
            safe_name = safe_name.replace("\\", "_").replace("/", "_")

        with self._lock:
            existing = self._grants.get(attachment_id, {}).get(recipient_id)
            if existing and existing.expires_at > datetime.now(timezone.utc):
                return self._access_for(existing)
            if existing is not None:
                self._drop_grant(existing)
                self._grants.get(attachment_id, {}).pop(recipient_id, None)

            username, password = self._new_account()
            home = self.root / attachment_id / username
            home.mkdir(parents=True, exist_ok=False)
            destination = home / safe_name
            try:
                self._materialize(source, destination)
            except OSError:
                shutil.rmtree(home, ignore_errors=True)
                raise

            account = _Grant(
                username=username,
                password=password,
                attachment_id=attachment_id,
                recipient_id=recipient_id,
                home=home,
                expires_at=expires_at,
                remote_path=safe_name,
            )
            try:
                self._authorizer.add_ephemeral_account(account.username, account.password, home, expires_at)
            except Exception:
                shutil.rmtree(home, ignore_errors=True)
                raise

            grant = account
            self._grants.setdefault(attachment_id, {})[recipient_id] = grant
        if self.events:
            self.events.publish(
                "ftps.access.granted",
                {"attachment_id": attachment_id, "recipient_id": recipient_id, "username": grant.username},
            )
        return self._access_for(grant)

    def revoke(self, attachment_id: str) -> None:
        with self._lock:
            grants = self._grants.pop(attachment_id, {})
            for grant in grants.values():
                self._drop_grant(grant)
        if grants and self.events:
            self.events.publish("ftps.access.revoked", {"attachment_id": attachment_id, "count": len(grants)})

    def cleanup_expired(self, now: datetime | None = None) -> int:
        now = now or datetime.now(timezone.utc)
        removed = 0
        with self._lock:
            for attachment_id, grants in list(self._grants.items()):
                for recipient_id, grant in list(grants.items()):
                    if grant.expires_at <= now:
                        self._drop_grant(grant)
                        grants.pop(recipient_id, None)
                        removed += 1
                if not grants:
                    self._grants.pop(attachment_id, None)
        return removed

    def stats(self) -> dict:
        with self._lock:
            grants = sum(len(item) for item in self._grants.values())
            attachments = len(self._grants)
        return {
            "running": self.is_running,
            "tls": self._tls,
            "port": self._bound_port,
            "grants": grants,
            "attachments": attachments,
        }

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------
    def _access_for(self, grant: _Grant) -> TransferAccess:
        return TransferAccess(
            protocol="ftps" if self._tls else "ftp",
            host=self.advertised_host(),
            port=self._bound_port,
            username=grant.username,
            password=grant.password,
            remote_path=grant.remote_path,
            expires_at=grant.expires_at,
        )

    def _new_account(self) -> tuple[str, str]:
        for _ in range(10):
            username = "pm" + secrets.token_hex(6)
            if not self._authorizer.has_user(username):
                return username, secrets.token_urlsafe(24)
        raise ProtocolError("Impossible de générer un compte de transfert unique.")

    @staticmethod
    def _materialize(source: Path, destination: Path) -> None:
        try:
            os.link(source, destination)
        except OSError:
            shutil.copy2(source, destination)

    def _drop_grant(self, grant: _Grant) -> None:
        try:
            self._authorizer.remove_ephemeral_account(grant.username)
        except Exception:  # pragma: no cover - defensive
            logger.debug("Could not remove FTP account %s", grant.username, exc_info=True)
        try:
            shutil.rmtree(grant.home, ignore_errors=True)
        except Exception:  # pragma: no cover - defensive
            logger.debug("Could not remove FTP home %s", grant.home, exc_info=True)
        try:
            parent = grant.home.parent
            if parent.exists() and not any(parent.iterdir()):
                parent.rmdir()
        except OSError:
            pass

    def _sweep_loop(self) -> None:
        interval = max(5, min(60, self.settings.pending_sweep_interval_seconds))
        while not self._shutdown.wait(interval):
            try:
                self.cleanup_expired()
            except Exception:  # pragma: no cover - defensive
                logger.exception("FTPS grant cleanup failed")

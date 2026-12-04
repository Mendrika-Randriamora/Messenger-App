"""Real SFTP server with ephemeral, confined, read-only accounts.

Every private share provisions one account per recipient.  The SFTP
filesystem exposed to that account is *virtual*: it contains a single file,
the shared attachment.  Real paths are never exposed, so path traversal is not
even representable in the protocol.
"""

from __future__ import annotations

import logging
import os
import secrets
import shutil
import socket
import stat
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import paramiko
from paramiko import (
    AUTH_FAILED,
    AUTH_SUCCESSFUL,
    OPEN_SUCCEEDED,
    SFTPAttributes,
    SFTPError,
    SFTPHandle,
    SFTPServerInterface,
    ServerInterface,
)

from config.settings import Settings
from core.event_manager import EventManager
from core.file_manager import FileAccessProvider
from models.attachment import TransferAccess
from protocols.base_protocol import BaseProtocol, ProtocolError
from security.file_validator import sanitize_filename
from security.network import detect_local_ip

logger = logging.getLogger(__name__)


@dataclass
class _SftpGrant:
    username: str
    password: str
    attachment_id: str
    recipient_id: str
    home: Path
    file_path: Path
    remote_path: str
    expires_at: datetime


class _Authorizer:
    """Thread-safe username -> grant/password registry with expiry checks."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._grants: dict[str, _SftpGrant] = {}

    def add(self, grant: _SftpGrant) -> None:
        with self._lock:
            self._grants[grant.username] = grant

    def remove(self, username: str) -> None:
        with self._lock:
            self._grants.pop(username, None)

    def authenticate(self, username: str, password: str) -> _SftpGrant | None:
        with self._lock:
            grant = self._grants.get(username)
        if grant is None or grant.expires_at <= datetime.now(timezone.utc):
            return None
        if not secrets.compare_digest(grant.password, password):
            return None
        return grant

    def grants_for(self, attachment_id: str) -> list[_SftpGrant]:
        with self._lock:
            return [g for g in self._grants.values() if g.attachment_id == attachment_id]

    def all_grants(self) -> list[_SftpGrant]:
        with self._lock:
            return list(self._grants.values())


class _ReadOnlyHandle(SFTPHandle):
    def __init__(self, flags: int, file_path: Path) -> None:
        super().__init__(flags=flags)
        self.readfile = open(file_path, "rb")

    def stat(self):  # type: ignore[override]
        try:
            return SFTPAttributes.from_stat(os.fstat(self.readfile.fileno()))
        except OSError as exc:
            return paramiko.SFTPServer.convert_errno(exc.errno or 1)

    def write(self, offset, data):  # type: ignore[override]
        del offset, data
        return paramiko.SFTP_PERMISSION_DENIED

    def chattr(self, attr):  # type: ignore[override]
        del attr
        return paramiko.SFTP_PERMISSION_DENIED


class _GrantInterface(SFTPServerInterface):
    """Virtual read-only filesystem exposing exactly one file."""

    def __init__(self, server, *args, **kwargs) -> None:
        super().__init__(server, *args, **kwargs)
        grant = getattr(server, "grant", None)
        if grant is None:  # pragma: no cover - only reachable without auth
            raise SFTPError(paramiko.SFTP_PERMISSION_DENIED, "Not authenticated")
        self.grant: _SftpGrant = grant

    # -- path model -----------------------------------------------------
    def _is_root(self, path: str) -> bool:
        cleaned = (path or "").replace("\\", "/").strip()
        return cleaned in {"", "/", ".", "./"}

    def _matches(self, path: str) -> bool:
        cleaned = (path or "").replace("\\", "/")
        if ".." in cleaned.split("/"):
            return False
        parts = [part for part in cleaned.split("/") if part not in {"", "."}]
        return len(parts) == 1 and parts[0] == self.grant.remote_path

    def canonicalize(self, path):  # type: ignore[override]
        cleaned = (path or "").replace("\\", "/")
        if self._is_root(cleaned):
            return "/"
        if self._matches(cleaned):
            return "/" + self.grant.remote_path
        return path

    # -- metadata -------------------------------------------------------
    def _file_attrs(self) -> SFTPAttributes:
        attrs = SFTPAttributes.from_stat(os.stat(self.grant.file_path))
        attrs.filename = self.grant.remote_path
        attrs.st_mode = stat.S_IFREG | 0o444
        attrs.st_uid = 0
        attrs.st_gid = 0
        return attrs

    def _root_attrs(self) -> SFTPAttributes:
        attrs = SFTPAttributes()
        attrs.filename = "/"
        attrs.st_mode = stat.S_IFDIR | 0o555
        attrs.st_size = 0
        attrs.st_uid = 0
        attrs.st_gid = 0
        attrs.st_mtime = int(os.stat(self.grant.home).st_mtime)
        return attrs

    def list_folder(self, path):  # type: ignore[override]
        if self._is_root(path):
            # Keep a copy to prevent SFTPAttributes reuse across handles.
            return [self._file_attrs()]
        return paramiko.SFTP_PERMISSION_DENIED

    def stat(self, path):  # type: ignore[override]
        if self._is_root(path):
            return self._root_attrs()
        if self._matches(path):
            return self._file_attrs()
        return paramiko.SFTP_NO_SUCH_FILE

    def lstat(self, path):  # type: ignore[override]
        return self.stat(path)

    # -- files ----------------------------------------------------------
    def open(self, path, flags, attr):  # type: ignore[override]
        del attr
        if not self._matches(path):
            return paramiko.SFTP_PERMISSION_DENIED
        write_flags = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
        if flags & write_flags:
            return paramiko.SFTP_PERMISSION_DENIED
        try:
            handle = _ReadOnlyHandle(flags, self.grant.file_path)
        except OSError as exc:
            return SFTPServerError.from_errno(exc)
        return handle

    def remove(self, path):  # type: ignore[override]
        del path
        return paramiko.SFTP_PERMISSION_DENIED

    def rename(self, oldpath, newpath):  # type: ignore[override]
        del oldpath, newpath
        return paramiko.SFTP_PERMISSION_DENIED

    def posix_rename(self, oldpath, newpath):  # type: ignore[override]
        del oldpath, newpath
        return paramiko.SFTP_PERMISSION_DENIED

    def mkdir(self, path, attr):  # type: ignore[override]
        del path, attr
        return paramiko.SFTP_PERMISSION_DENIED

    def rmdir(self, path):  # type: ignore[override]
        del path
        return paramiko.SFTP_PERMISSION_DENIED

    def chattr(self, path, attr):  # type: ignore[override]
        del path, attr
        return paramiko.SFTP_PERMISSION_DENIED

    def readlink(self, path):  # type: ignore[override]
        del path
        return paramiko.SFTP_PERMISSION_DENIED

    def symlink(self, target_path, path):  # type: ignore[override]
        del target_path, path
        return paramiko.SFTP_PERMISSION_DENIED


class _ServerInterface(ServerInterface):
    def __init__(self, authorizer: _Authorizer, host_key: paramiko.PKey) -> None:
        self.authorizer = authorizer
        self.host_key = host_key
        self.grant: _SftpGrant | None = None
        self.username: str = ""
        self.transport: paramiko.Transport | None = None

    # -- authentication -------------------------------------------------
    def check_auth_password(self, username, password):  # type: ignore[override]
        grant = self.authorizer.authenticate(username, password)
        if grant is None:
            logger.info("SFTP authentication failed for %r", username)
            return AUTH_FAILED
        self.grant = grant
        self.username = username
        logger.info("SFTP login for %s (account %s)", grant.recipient_id, username)
        return AUTH_SUCCESSFUL

    def check_auth_none(self, username):  # type: ignore[override]
        del username
        return AUTH_FAILED

    def check_auth_publickey(self, username, key):  # type: ignore[override]
        del username, key
        return AUTH_FAILED

    def get_allowed_auths(self, username):  # type: ignore[override]
        del username
        return "password"

    # -- channels -------------------------------------------------------
    def check_channel_request(self, kind, chanid):  # type: ignore[override]
        if kind == "session":
            return OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_subsystem_request(self, channel, name):  # type: ignore[override]
        if name == "sftp" and self.grant is not None:
            transport = channel.get_transport()
            if transport is not None:
                transport.set_subsystem_handler(
                    "sftp", paramiko.SFTPServer, _GrantInterface
                )
            return super().check_channel_subsystem_request(channel, name)
        return False

    def check_channel_pty_request(self, *args, **kwargs):  # type: ignore[override]
        del args, kwargs
        return False


class SftpServer(BaseProtocol, FileAccessProvider):
    """Runs a real SFTP server and provisions per-recipient accounts."""

    name = "sftp"
    protocol = "sftp"

    def __init__(
        self,
        *,
        settings: Settings,
        event_manager: EventManager | None = None,
        root: Path | None = None,
    ) -> None:
        self.settings = settings
        self.events = event_manager
        self.root = Path(root or settings.sftp_root_path)
        self._authorizer = _Authorizer()
        self._grants: dict[str, dict[str, _SftpGrant]] = {}
        self._lock = threading.RLock()
        self._listener: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._running = threading.Event()
        self._bound_port = 0
        self._host_key: paramiko.PKey | None = None
        self._transports: set[paramiko.Transport] = set()
        self._executor = ThreadPoolExecutor(
            max_workers=max(2, settings.max_simultaneous_transfers),
            thread_name_prefix="sftp-conn",
        )

    # ------------------------------------------------------------------
    @property
    def is_running(self) -> bool:
        return self._running.is_set()

    @property
    def port(self) -> int:
        return self._bound_port

    def advertised_host(self) -> str:
        return self.settings.sftp_advertise_host.strip() or detect_local_ip() or "127.0.0.1"

    def host_key_fingerprint(self) -> str | None:
        key = self._host_key
        if key is None:
            return None
        digest = key.fingerprint
        return digest  # type: ignore[return-value]

    # ------------------------------------------------------------------
    def start(self) -> None:
        if self._running.is_set():
            return
        if not self.settings.sftp_enabled:
            raise ProtocolError("Le serveur SFTP est désactivé (SFTP_ENABLED=false).")
        self.root.mkdir(parents=True, exist_ok=True)
        self._host_key = self._load_or_create_host_key()

        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            listener.bind((self.settings.sftp_host, self.settings.sftp_port))
            listener.listen(50)
            listener.settimeout(0.5)
        except OSError as exc:
            listener.close()
            raise ProtocolError(f"Impossible de démarrer le serveur SFTP : {exc}") from exc

        self._listener = listener
        self._bound_port = listener.getsockname()[1]
        self._running.set()
        self._thread = threading.Thread(target=self._accept_loop, name="sftp-server", daemon=True)
        self._thread.start()
        logger.info("SFTP server listening on %s:%s", self.settings.sftp_host, self._bound_port)

    def _load_or_create_host_key(self) -> paramiko.PKey:
        path = self.settings.sftp_host_key_path
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            try:
                return paramiko.PKey.from_path(path)
            except Exception as exc:
                raise ProtocolError(
                    f"Clé d'hôte SFTP illisible ({path}). Supprimez-la pour en générer une nouvelle."
                ) from exc
        key = paramiko.RSAKey.generate(3072)
        key.write_private_key_file(str(path))
        try:
            os.chmod(path, 0o600)
        except OSError:  # pragma: no cover - Windows
            pass
        logger.info("Generated SFTP host key at %s", path)
        return key

    def _accept_loop(self) -> None:
        listener = self._listener
        if listener is None:
            return
        while self._running.is_set():
            try:
                client, address = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self._lock:
                if len(self._transports) >= self.settings.ftp_max_sessions:
                    logger.warning("Rejecting SFTP connection from %s: session limit", address[0])
                    try:
                        client.close()
                    except OSError:
                        pass
                    continue
            self._executor.submit(self._handle_client, client, address)

    def _handle_client(self, client: socket.socket, address) -> None:
        transport: paramiko.Transport | None = None
        try:
            client.settimeout(30)
            transport = paramiko.Transport(client)
            transport.local_version = "SSH-2.0-PythonMessenger_1.0"
            transport.add_server_key(self._host_key)
            server = _ServerInterface(self._authorizer, self._host_key)
            transport.start_server(server=server)
            with self._lock:
                self._transports.add(transport)
            # Keep the transport alive while the subsystem runs.
            transport.join(timeout=300)
        except Exception as exc:
            logger.info("SFTP connection from %s ended: %s", address[0], exc)
        finally:
            if transport is not None:
                try:
                    transport.close()
                except Exception:  # pragma: no cover - defensive
                    pass
                with self._lock:
                    self._transports.discard(transport)
            try:
                client.close()
            except OSError:
                pass

    def stop(self) -> None:
        self._running.clear()
        listener = self._listener
        self._listener = None
        if listener is not None:
            try:
                listener.close()
            except OSError:
                pass
        with self._lock:
            transports = list(self._transports)
            self._transports.clear()
        for transport in transports:
            try:
                transport.close()
            except Exception:  # pragma: no cover - defensive
                pass
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3)
        self._thread = None
        self._executor.shutdown(wait=False, cancel_futures=True)
        with self._lock:
            for grants in list(self._grants.values()):
                for grant in list(grants.values()):
                    self._drop_grant(grant)
            self._grants.clear()
        logger.info("SFTP server stopped")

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

        with self._lock:
            existing = self._grants.get(attachment_id, {}).get(recipient_id)
            if existing and existing.expires_at > datetime.now(timezone.utc):
                return self._access_for(existing)
            if existing is not None:
                self._drop_grant(existing)
                self._grants.get(attachment_id, {}).pop(recipient_id, None)

            username = self._new_username()
            password = secrets.token_urlsafe(24)
            home = self.root / attachment_id / username
            home.mkdir(parents=True, exist_ok=False)
            destination = home / safe_name
            try:
                try:
                    os.link(source, destination)
                except OSError:
                    shutil.copy2(source, destination)
            except OSError:
                shutil.rmtree(home, ignore_errors=True)
                raise

            grant = _SftpGrant(
                username=username,
                password=password,
                attachment_id=attachment_id,
                recipient_id=recipient_id,
                home=home,
                file_path=destination,
                remote_path=safe_name,
                expires_at=expires_at,
            )
            self._authorizer.add(grant)
            self._grants.setdefault(attachment_id, {})[recipient_id] = grant
        if self.events:
            self.events.publish(
                "sftp.access.granted",
                {"attachment_id": attachment_id, "recipient_id": recipient_id, "username": username},
            )
        return self._access_for(grant)

    def revoke(self, attachment_id: str) -> None:
        with self._lock:
            grants = self._grants.pop(attachment_id, {})
            for grant in grants.values():
                self._drop_grant(grant)
        if grants and self.events:
            self.events.publish("sftp.access.revoked", {"attachment_id": attachment_id, "count": len(grants)})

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
            sessions = len(self._transports)
        return {
            "running": self.is_running,
            "port": self._bound_port,
            "host_key_fingerprint": self.host_key_fingerprint(),
            "grants": grants,
            "attachments": attachments,
            "sessions": sessions,
        }

    # ------------------------------------------------------------------
    def _access_for(self, grant: _SftpGrant) -> TransferAccess:
        return TransferAccess(
            protocol="sftp",
            host=self.advertised_host(),
            port=self._bound_port,
            username=grant.username,
            password=grant.password,
            remote_path=grant.remote_path,
            expires_at=grant.expires_at,
        )

    def _new_username(self) -> str:
        for _ in range(10):
            username = "pm" + secrets.token_hex(6)
            if not any(grant.username == username for grant in self._authorizer.all_grants()):
                return username
        raise ProtocolError("Impossible de générer un compte SFTP unique.")

    def _drop_grant(self, grant: _SftpGrant) -> None:
        self._authorizer.remove(grant.username)
        shutil.rmtree(grant.home, ignore_errors=True)
        try:
            parent = grant.home.parent
            if parent.exists() and not any(parent.iterdir()):
                parent.rmdir()
        except OSError:
            pass

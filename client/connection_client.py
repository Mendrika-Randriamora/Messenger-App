"""Python client SDK for the Python Messenger network.

The browser is limited to HTTP/WebSocket.  This SDK is the reference Python
client: it authenticates with the same session API, listens for Socket.IO
events, receives files over direct TCP (PMT1) when possible, and can download
through FTPS, SFTP or the HTTP relay.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import ssl
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import paramiko
import requests
import socketio
from ftplib import FTP, FTP_TLS

from config.settings import Settings
from core.event_manager import EventManager
from models.attachment import AttachmentRef
from protocols.tcp.tcp_server import TcpFileClient, TcpFileServer
from protocols.tcp.file_transfer import TransferResult
from security.file_validator import sanitize_filename
from security.network import detect_local_ip, parse_endpoint, validate_host

logger = logging.getLogger(__name__)


class ClientError(Exception):
    """User-facing client error."""


@dataclass
class ClientConfig:
    server_url: str
    username: str
    receive_dir: Path = Path("downloads")
    identity_file: Path | None = None
    tcp_enabled: bool = True
    tcp_bind_host: str = "0.0.0.0"
    tcp_port: int = 0
    verify_tls: bool = True
    request_timeout: float = 30.0
    max_file_size_mb: int = 100
    auto_ack: bool = True
    sftp_host_key_policy: str = "auto"  # "auto" or "reject"


@dataclass
class _ClientState:
    ready: threading.Event = field(default_factory=threading.Event)
    user: dict | None = None
    users: list[dict] = field(default_factory=list)
    server: dict = field(default_factory=dict)
    protocol_plan: dict = field(default_factory=dict)
    messages: list[dict] = field(default_factory=list)
    statuses: list[dict] = field(default_factory=list)
    errors: list[dict] = field(default_factory=list)
    seen_message_ids: set[str] = field(default_factory=set)
    lock: threading.RLock = field(default_factory=threading.RLock)


class MessengerClient:
    """A real client: session authentication, Socket.IO, TCP, FTPS, SFTP."""

    def __init__(
        self,
        config: ClientConfig,
        *,
        on_message: Callable[[dict, bool], None] | None = None,
        on_status: Callable[[dict], None] | None = None,
        on_users: Callable[[list[dict]], None] | None = None,
        on_error: Callable[[dict], None] | None = None,
        on_file_received: Callable[[TransferResult], None] | None = None,
    ) -> None:
        self.config = config
        self.on_message = on_message
        self.on_status = on_status
        self.on_users = on_users
        self.on_error = on_error
        self.on_file_received = on_file_received

        self.base_url = _normalize_server_url(config.server_url)
        self.config.receive_dir = Path(config.receive_dir).expanduser().resolve()
        self.state = _ClientState()
        self.http = requests.Session()
        self.http.headers.update({"X-PM-Client": "sdk", "Accept": "application/json"})
        self.sio = socketio.Client(reconnection=True, reconnection_attempts=0, request_timeout=20)
        self.token: str | None = None
        self.identity_token: str | None = None
        self._tcp_server: TcpFileServer | None = None
        self._tcp_client = TcpFileClient(self._build_tcp_settings())
        self._tcp_endpoint: str | None = None
        self._closing = threading.Event()
        self._register_handlers()

    # ------------------------------------------------------------------
    # Connection lifecycle
    # ------------------------------------------------------------------
    def connect(self, timeout: float = 15.0) -> dict:
        self.config.receive_dir.mkdir(parents=True, exist_ok=True)
        self._start_tcp_listener()
        self._create_session()
        auth = {
            "token": self.token,
            "identity_token": self.identity_token,
            "capabilities": self._capabilities(),
            "tcp_endpoint": self._tcp_endpoint,
            "local_ip": detect_local_ip(),
        }
        try:
            self.sio.connect(self.base_url, auth=auth, transports=["websocket", "polling"], wait_timeout=10)
        except Exception as exc:
            self._stop_tcp_listener()
            raise ClientError(f"Connexion Socket.IO impossible : {exc}") from exc
        if not self.state.ready.wait(timeout):
            self.disconnect()
            raise ClientError("Le serveur n'a pas confirmé la session (session:ready absent).")
        return self.state.server

    def disconnect(self) -> None:
        self._closing.set()
        try:
            if self.sio.connected:
                self.sio.disconnect()
        except Exception:  # pragma: no cover - defensive
            logger.debug("Socket.IO disconnect failed", exc_info=True)
        self._stop_tcp_listener()
        if self.token:
            try:
                self.http.delete(f"{self.base_url}/api/session", timeout=5)
            except requests.RequestException:
                pass
        self.token = None

    def __enter__(self) -> "MessengerClient":
        self.connect()
        return self

    def __exit__(self, *_exc) -> None:
        self.disconnect()

    # ------------------------------------------------------------------
    # Messaging
    # ------------------------------------------------------------------
    @property
    def user(self) -> dict | None:
        return self.state.user

    @property
    def user_id(self) -> str | None:
        return (self.state.user or {}).get("id")

    def users(self) -> list[dict]:
        with self.state.lock:
            return list(self.state.users)

    def send_public(self, body: str, *, reply_to: dict | None = None) -> str:
        return self._send_message("public", [], body, reply_to=reply_to)

    def send_private(self, recipients: list[str], body: str, *, reply_to: dict | None = None) -> str:
        recipient_ids = self.resolve_user_ids(recipients)
        return self._send_message("private", recipient_ids, body, reply_to=reply_to)

    def reply(self, message: dict, body: str) -> str:
        reply_ref = self.build_reply_ref(message)
        recipient_ids = [
            item for item in message.get("recipient_ids", []) if item and item != self.user_id
        ]
        if not recipient_ids:
            recipient_ids = [message.get("sender_id")]
        scope = message.get("scope", "private")
        return self._send_message(scope, recipient_ids if scope == "private" else [], body, reply_to=reply_ref)

    @staticmethod
    def build_reply_ref(message: dict) -> dict:
        body = " ".join(str(message.get("body") or "").split())[:200]
        if not body and message.get("attachment"):
            body = f"[fichier] {message['attachment'].get('filename', '')}"[:200]
        return {
            "message_id": str(message.get("message_id")),
            "author_name": str(message.get("sender_name") or "Inconnu")[:64],
            "excerpt": body or "Message",
        }

    def _send_message(
        self,
        scope: str,
        recipient_ids: list[str],
        body: str,
        *,
        reply_to: dict | None = None,
    ) -> str:
        body = (body or "").strip()
        if not body:
            raise ClientError("Le message est vide.")
        client_ref = f"cli_{uuid.uuid4().hex[:16]}"
        payload: dict[str, Any] = {
            "client_ref": client_ref,
            "scope": scope,
            "recipient_ids": recipient_ids,
            "body": body,
        }
        if reply_to:
            payload["reply_to"] = reply_to
        self._emit("message:send", payload)
        return client_ref

    # ------------------------------------------------------------------
    # Users
    # ------------------------------------------------------------------
    def resolve_user_ids(self, recipients: list[str]) -> list[str]:
        users = self.users()
        resolved: list[str] = []
        for raw in recipients:
            value = str(raw).strip()
            if not value:
                continue
            match = next((u for u in users if u.get("id") == value), None)
            if match is None:
                lowered = value.casefold()
                matches = [
                    u
                    for u in users
                    if str(u.get("display_name", "")).casefold() == lowered
                    or str(u.get("username", "")).casefold() == lowered
                ]
                if len(matches) > 1:
                    raise ClientError(
                        f"Plusieurs utilisateurs portent le nom « {value} ». Utilisez leur identifiant."
                    )
                match = matches[0] if matches else None
            if match is None:
                raise ClientError(f"Destinataire introuvable : {value}")
            if match.get("id") == self.user_id:
                continue
            if match["id"] not in resolved:
                resolved.append(match["id"])
        if not resolved:
            raise ClientError("Sélectionnez au moins un destinataire différent de vous-même.")
        return resolved

    def find_user(self, user_id: str) -> dict | None:
        return next((u for u in self.users() if u.get("id") == user_id), None)

    # ------------------------------------------------------------------
    # File sharing / downloads
    # ------------------------------------------------------------------
    def send_file(
        self,
        path: str | Path,
        *,
        recipients: list[str] | None = None,
        public: bool = False,
        caption: str = "",
        prefer_direct: bool = True,
        progress: Callable[[int, int], None] | None = None,
    ) -> dict:
        file_path = Path(path).expanduser()
        if not file_path.is_file():
            raise ClientError(f"Fichier introuvable : {file_path}")
        size = file_path.stat().st_size
        if size <= 0:
            raise ClientError("Le fichier est vide.")
        if size > self.config.max_file_size_mb * 1024 * 1024:
            raise ClientError(f"Fichier trop volumineux (max {self.config.max_file_size_mb} Mo).")

        attachment = self.upload_file(file_path)
        recipient_ids = [] if public else self.resolve_user_ids(recipients or [])
        client_ref = f"file_{uuid.uuid4().hex[:16]}"
        payload: dict[str, Any] = {
            "client_ref": client_ref,
            "scope": "public" if public else "private",
            "recipient_ids": recipient_ids,
            "caption": caption.strip(),
            "attachment_id": attachment["attachment_id"],
        }
        self._emit("file:share", payload)

        direct: dict[str, Any] = {}
        if prefer_direct and self.config.tcp_enabled:
            targets = self.users() if public else [self.find_user(uid) for uid in recipient_ids]
            for target in targets:
                if not target or target.get("id") == self.user_id:
                    continue
                endpoint = target.get("tcp_endpoint")
                capabilities = target.get("capabilities") or []
                if not endpoint or "tcp_direct" not in capabilities:
                    direct[target["id"]] = {"ok": False, "error": "Pas d'écoute TCP directe annoncée."}
                    continue
                try:
                    host, port = parse_endpoint(endpoint)
                except ValueError as exc:
                    direct[target["id"]] = {"ok": False, "error": str(exc)}
                    continue
                result = self._tcp_client.send_file(
                    host=host,
                    port=port,
                    path=file_path,
                    sender_name=self.config.username,
                    on_progress=progress,
                    metadata={
                        "attachment_id": attachment["attachment_id"],
                        "sha256": attachment["sha256"],
                        "filename": attachment["filename"],
                    },
                )
                direct[target["id"]] = {
                    "ok": result.ok,
                    "bytes": result.bytes_transferred,
                    "resumed": result.resumed,
                    "error": result.error,
                }
        return {
            "attachment": attachment,
            "direct": direct,
            "client_ref": client_ref,
            "relay_available": True,
        }

    def upload_file(self, path: str | Path) -> dict:
        file_path = Path(path).expanduser()
        if not file_path.is_file():
            raise ClientError(f"Fichier introuvable : {file_path}")
        try:
            with open(file_path, "rb") as handle:
                response = self.http.post(
                    f"{self.base_url}/api/files/upload",
                    files={"file": (file_path.name, handle, "application/octet-stream")},
                    timeout=max(self.config.request_timeout, file_path.stat().st_size / (256 * 1024)),
                )
        except requests.RequestException as exc:
            raise ClientError(f"Envoi du fichier impossible : {exc}") from exc
        if response.status_code not in {200, 201}:
            raise ClientError(_http_error(response))
        return response.json()["attachment"]

    def download_attachment(
        self,
        attachment: dict,
        *,
        destination: str | Path | None = None,
        protocol: str = "auto",
        progress: Callable[[int, int], None] | None = None,
    ) -> Path:
        filename = sanitize_filename(str(attachment.get("filename") or "fichier"))
        target_dir = Path(destination).expanduser().resolve() if destination else self.config.receive_dir
        target_dir.mkdir(parents=True, exist_ok=True)
        target = target_dir / filename
        if target.exists():
            stem, suffix = target.stem, target.suffix
            counter = 2
            while True:
                candidate = target_dir / f"{stem} ({counter}){suffix}"
                if not candidate.exists():
                    target = candidate
                    break
                counter += 1
        expected = str(attachment.get("sha256") or "").lower()
        accesses = {
            "sftp": attachment.get("sftp"),
            "ftps": attachment.get("ftps"),
            "http": attachment.get("download_url") if attachment.get("download_url") else None,
        }
        order = {
            "auto": ["sftp", "ftps", "http"],
            "sftp": ["sftp", "http"],
            "ftps": ["ftps", "http"],
            "http": ["http"],
        }.get(protocol, ["http"])
        errors: list[str] = []
        for candidate in order:
            access = accesses.get(candidate)
            if not access:
                continue
            part = target.with_suffix(target.suffix + ".part")
            try:
                if candidate == "sftp":
                    self._download_sftp(access, part, progress=progress)
                elif candidate == "ftps":
                    self._download_ftps(access, part, progress=progress)
                else:
                    self._download_http(str(access), part, progress=progress)
                if expected:
                    actual = _sha256(part)
                    if actual != expected:
                        raise ClientError("Échec de la vérification SHA-256 après téléchargement.")
                os.replace(part, target)
                return target
            except Exception as exc:
                errors.append(f"{candidate}: {exc}")
                try:
                    part.unlink(missing_ok=True)
                except OSError:
                    pass
        raise ClientError("Téléchargement impossible (" + " | ".join(errors or ["aucun accès"]) + ")")

    def _download_http(
        self,
        url: str,
        destination: Path,
        *,
        progress: Callable[[int, int], None] | None = None,
    ) -> None:
        absolute = url if url.startswith(("http://", "https://")) else f"{self.base_url}{url}"
        with self.http.get(absolute, stream=True, timeout=self.config.request_timeout) as response:
            if response.status_code != 200:
                raise ClientError(_http_error(response))
            total = int(response.headers.get("Content-Length") or 0)
            received = 0
            with open(destination, "wb") as handle:
                for chunk in response.iter_content(chunk_size=64 * 1024):
                    if not chunk:
                        continue
                    handle.write(chunk)
                    received += len(chunk)
                    if progress:
                        progress(received, total or received)

    def _download_ftps(
        self,
        access: dict,
        destination: Path,
        *,
        progress: Callable[[int, int], None] | None = None,
    ) -> None:
        host = validate_host(str(access.get("host")))
        port = int(access.get("port") or 0)
        if not 0 < port < 65536:
            raise ClientError("Port FTPS invalide.")
        protocol = str(access.get("protocol") or "ftps")
        if protocol == "ftps":
            if self.config.verify_tls:
                context = ssl.create_default_context()
            else:
                context = ssl._create_unverified_context()  # noqa: S323 - explicit opt-in
            client = FTP_TLS(context=context)
        else:
            client = FTP()
        client.connect(host, port, timeout=self.config.request_timeout)
        try:
            client.login(str(access.get("username")), str(access.get("password")))
            if isinstance(client, FTP_TLS):
                client.prot_p()
            total = 0
            try:
                total = int(client.size(str(access.get("remote_path"))) or 0)
            except Exception:
                total = 0
            received = 0

            def _write(chunk: bytes) -> None:
                nonlocal received
                handle.write(chunk)
                received += len(chunk)
                if progress:
                    progress(received, total or received)

            with open(destination, "wb") as handle:
                client.retrbinary(f"RETR {access.get('remote_path')}", _write)
            client.quit()
        except Exception:
            try:
                client.close()
            except Exception:
                pass
            raise

    def _download_sftp(
        self,
        access: dict,
        destination: Path,
        *,
        progress: Callable[[int, int], None] | None = None,
    ) -> None:
        host = validate_host(str(access.get("host")))
        port = int(access.get("port") or 0)
        if not 0 < port < 65536:
            raise ClientError("Port SFTP invalide.")
        client = paramiko.SSHClient()
        if self.config.sftp_host_key_policy == "reject":
            client.load_system_host_keys()
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
        else:
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            logger.warning(
                "SFTP host key accepted automatically for %s; provide a known_hosts entry for strict verification.",
                host,
            )
        client.connect(
            host,
            port=port,
            username=str(access.get("username")),
            password=str(access.get("password")),
            look_for_keys=False,
            allow_agent=False,
            timeout=self.config.request_timeout,
        )
        try:
            with client.open_sftp() as sftp:
                remote = "/" + str(access.get("remote_path") or "")
                attrs = sftp.stat(remote)
                total = int(attrs.st_size or 0)
                received = 0

                def _report(transferred: int, _total: int) -> None:
                    if progress:
                        progress(transferred, total or _total)

                sftp.get(remote, str(destination), callback=_report)
                if progress:
                    progress(total, total)
        finally:
            client.close()

    # ------------------------------------------------------------------
    # Socket.IO handlers
    # ------------------------------------------------------------------
    def _register_handlers(self) -> None:
        self.sio.on("session:ready", self._on_ready)
        self.sio.on("message:new", self._on_message)
        self.sio.on("message:status", self._on_status)
        self.sio.on("message:error", self._on_error)
        self.sio.on("user:joined", self._on_user_joined)
        self.sio.on("user:left", self._on_user_left)
        self.sio.on("queue:delivered", self._on_queue_delivered)
        self.sio.on("protocol:plan", self._on_protocol_plan)
        self.sio.on("session:replaced", self._on_replaced)
        self.sio.on("connect_error", self._on_connect_error)
        self.sio.on("disconnect", self._on_disconnect)

    def _on_ready(self, data: dict) -> None:
        with self.state.lock:
            self.state.user = data.get("user")
            self.state.users = list(data.get("users") or [])
            self.state.server = data.get("server") or {}
            self.state.protocol_plan = data.get("protocol_plan") or {}
        self.state.ready.set()
        logger.info("Session ready as %s", (self.state.user or {}).get("display_name"))

    def _on_message(self, data: dict) -> None:
        message = data.get("message") or {}
        outgoing = bool(data.get("outgoing"))
        message_id = str(message.get("message_id") or "")
        if not outgoing and message_id and message.get("scope") == "private":
            with self.state.lock:
                is_new = message_id not in self.state.seen_message_ids
                self.state.seen_message_ids.add(message_id)
                self.state.messages.append(message)
                if len(self.state.messages) > 2000:
                    del self.state.messages[:500]
            if is_new and self.config.auto_ack:
                try:
                    self.sio.emit("message:ack", {"message_id": message_id})
                except Exception:  # pragma: no cover - reconnect race
                    logger.debug("Could not acknowledge %s", message_id, exc_info=True)
        else:
            with self.state.lock:
                self.state.messages.append(message)
                if len(self.state.messages) > 2000:
                    del self.state.messages[:500]
        if self.on_message:
            try:
                self.on_message(message, outgoing)
            except Exception:  # pragma: no cover - user callback
                logger.exception("on_message callback failed")

    def _on_status(self, data: dict) -> None:
        with self.state.lock:
            self.state.statuses.append(data)
            if len(self.state.statuses) > 1000:
                del self.state.statuses[:200]
        if self.on_status:
            self.on_status(data)

    def _on_error(self, data: dict) -> None:
        with self.state.lock:
            self.state.errors.append(data)
        logger.warning("Server error: %s", data.get("message"))
        if self.on_error:
            self.on_error(data)

    def _on_user_joined(self, data: dict) -> None:
        user = data.get("user")
        if not isinstance(user, dict):
            return
        with self.state.lock:
            self.state.users = [u for u in self.state.users if u.get("id") != user.get("id")]
            self.state.users.append(user)
            users = list(self.state.users)
        if self.on_users:
            self.on_users(users)

    def _on_user_left(self, data: dict) -> None:
        user_id = data.get("user_id")
        with self.state.lock:
            self.state.users = [u for u in self.state.users if u.get("id") != user_id]
            users = list(self.state.users)
        if self.on_users:
            self.on_users(users)

    def _on_queue_delivered(self, data: dict) -> None:
        logger.info("Pending messages delivered: %s", data.get("count"))

    def _on_protocol_plan(self, data: dict) -> None:
        with self.state.lock:
            self.state.protocol_plan = data.get("plan") or {}
        if isinstance(data.get("user"), dict):
            self._on_user_joined({"user": data["user"]})

    def _on_replaced(self, _data: dict) -> None:
        logger.warning("This session was replaced by a newer connection.")

    def _on_connect_error(self, data) -> None:
        logger.error("Socket.IO connection error: %s", data)
        with self.state.lock:
            self.state.errors.append({"message": str(data), "code": "connect_error"})

    def _on_disconnect(self, *args) -> None:
        if not self._closing.is_set():
            logger.warning("Disconnected from server: %s", args)

    # ------------------------------------------------------------------
    # TCP listener
    # ------------------------------------------------------------------
    def _start_tcp_listener(self) -> None:
        if not self.config.tcp_enabled:
            return
        settings = self._build_tcp_settings()
        server = TcpFileServer(
            settings=settings,
            receive_dir=self.config.receive_dir,
            on_completed=self._on_tcp_completed,
            event_manager=EventManager(),
        )
        try:
            server.start()
        except Exception as exc:
            logger.warning("Direct TCP receiver unavailable: %s", exc)
            return
        self._tcp_server = server
        host = detect_local_ip()
        self._tcp_endpoint = f"{host}:{server.port}"
        logger.info("Direct TCP receiver listening on %s", self._tcp_endpoint)

    def _stop_tcp_listener(self) -> None:
        if self._tcp_server is not None:
            self._tcp_server.stop()
            self._tcp_server = None
        self._tcp_endpoint = None

    def _on_tcp_completed(self, result: TransferResult) -> None:
        if result.ok:
            logger.info(
                "Direct TCP file received: %s (%d bytes, resumed=%s)",
                result.saved_path,
                result.bytes_transferred,
                result.resumed,
            )
        else:
            logger.warning("Direct TCP file failed: %s", result.error)
        if self.on_file_received:
            self.on_file_received(result)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _create_session(self) -> None:
        self.identity_token = self._load_identity_token()
        payload = {
            "username": self.config.username,
            "capabilities": self._capabilities(),
            "identity_token": self.identity_token,
            "local_ip": detect_local_ip(),
            "tcp_endpoint": self._tcp_endpoint,
        }
        try:
            response = self.http.post(
                f"{self.base_url}/api/session",
                json=payload,
                timeout=self.config.request_timeout,
            )
        except requests.RequestException as exc:
            raise ClientError(f"Serveur injoignable : {exc}") from exc
        if response.status_code not in {200, 201}:
            raise ClientError(_http_error(response))
        body = response.json()
        self.token = body.get("session_token")
        if not self.token:
            raise ClientError("Le serveur n'a pas renvoyé de jeton de session SDK.")
        self.identity_token = body.get("identity_token") or self.identity_token
        self.http.cookies.set("pm_session", self.token)
        self._save_identity_token()
        self.state.user = body.get("user")
        self.state.server = body.get("server") or {}
        self.state.protocol_plan = body.get("protocol_plan") or {}

    def _load_identity_token(self) -> str | None:
        path = self.config.identity_file
        if path is None or not path.exists():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        token = data.get("identity_token") if isinstance(data, dict) else None
        return str(token) if token else None

    def _save_identity_token(self) -> None:
        if self.config.identity_file is None or not self.identity_token:
            return
        path = self.config.identity_file.expanduser()
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({"identity_token": self.identity_token}), encoding="utf-8")
            os.chmod(path, 0o600)
        except OSError:
            logger.warning("Could not persist identity token at %s", path)

    def _capabilities(self) -> list[str]:
        caps = ["websocket", "http", "ftps", "sftp"]
        if self.config.tcp_enabled:
            caps.append("tcp_direct")
        return caps

    def _build_tcp_settings(self) -> Settings:
        return Settings(
            _env_file=None,
            environment="development",
            storage_dir=str(self.config.receive_dir),
            log_dir=str(self.config.receive_dir / ".logs"),
            secret_key="client-local-only",
            max_file_size_mb=self.config.max_file_size_mb,
            tcp_file_host=self.config.tcp_bind_host,
            tcp_file_port=self.config.tcp_port,
            tcp_chunk_size=65_536,
            tcp_transfer_timeout_seconds=30,
        )

    def _emit(self, event: str, payload: dict) -> None:
        if not self.sio.connected:
            raise ClientError("Non connecté au serveur.")
        self.sio.emit(event, payload)


def _normalize_server_url(value: str) -> str:
    raw = (value or "").strip().rstrip("/")
    if not raw:
        raise ClientError("URL du serveur manquante.")
    if not raw.startswith(("http://", "https://")):
        raw = "http://" + raw
    return raw


def _http_error(response: requests.Response) -> str:
    try:
        body = response.json()
        error = body.get("error") or {}
        message = error.get("message") or body.get("message")
        if message:
            return str(message)
    except ValueError:
        pass
    return f"Erreur HTTP {response.status_code}."


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def attachment_from_message(message: dict) -> AttachmentRef | None:
    raw = message.get("attachment")
    if not isinstance(raw, dict):
        return None
    try:
        return AttachmentRef.model_validate(raw)
    except Exception:
        return None

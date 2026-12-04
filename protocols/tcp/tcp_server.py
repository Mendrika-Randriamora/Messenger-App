"""Direct TCP file receiver (runs on a client or a server host)."""

from __future__ import annotations

import logging
import socket
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Callable

from config.settings import Settings
from core.event_manager import EventManager
from protocols.base_protocol import BaseProtocol, ProtocolError
from protocols.tcp.file_transfer import TcpFileTransfer, TransferResult
from security.network import detect_local_ip

logger = logging.getLogger(__name__)


class TcpFileServer(BaseProtocol):
    name = "tcp"

    def __init__(
        self,
        *,
        settings: Settings,
        receive_dir: Path | None = None,
        on_completed: Callable[[TransferResult], None] | None = None,
        event_manager: EventManager | None = None,
        max_workers: int | None = None,
    ) -> None:
        self.settings = settings
        self.receive_dir = Path(receive_dir or (settings.temp_path / "tcp-incoming"))
        self.on_completed = on_completed
        self.events = event_manager
        self.transfer = TcpFileTransfer(settings)
        self._server: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._executor = ThreadPoolExecutor(
            max_workers=max_workers or settings.max_simultaneous_transfers,
            thread_name_prefix="tcp-transfer",
        )
        self._running = threading.Event()
        self._sockets: set[socket.socket] = set()
        self._lock = threading.Lock()
        self._bound_port = 0
        self._bound_host = settings.tcp_file_host
        self._active = 0

    # ------------------------------------------------------------------
    def start(self) -> None:
        if self._running.is_set():
            return
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            server.bind((self.settings.tcp_file_host, self.settings.tcp_file_port))
            server.listen(32)
            server.settimeout(1.0)
        except OSError as exc:
            server.close()
            raise ProtocolError(f"Impossible de démarrer le serveur TCP : {exc}") from exc

        self._server = server
        self._bound_host, self._bound_port = server.getsockname()[:2]
        self._running.set()
        self._thread = threading.Thread(target=self._accept_loop, name="tcp-file-server", daemon=True)
        self._thread.start()
        logger.info("TCP file server listening on %s:%s", self._bound_host, self._bound_port)

    def _accept_loop(self) -> None:
        server = self._server
        if server is None:
            return
        while self._running.is_set():
            try:
                client, address = server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self._lock:
                self._sockets.add(client)
                if self._active >= self.settings.max_simultaneous_transfers:
                    logger.warning("Rejecting TCP transfer from %s: concurrency limit", address)
                    self._sockets.discard(client)
                    try:
                        client.close()
                    except OSError:
                        pass
                    continue
                self._active += 1
            self._executor.submit(self._handle_client, client, address)

    def _handle_client(self, client: socket.socket, address) -> None:
        try:
            client.settimeout(self.settings.tcp_transfer_timeout_seconds)
            result = self.transfer.receive(
                client,
                destination=self.receive_dir,
                default_sender=str(address[0]),
            )
            if result.ok and self.on_completed:
                try:
                    self.on_completed(result)
                except Exception:
                    logger.exception("TCP completion callback failed")
            if self.events:
                self.events.publish(
                    "tcp.transfer.completed",
                    {
                        "ok": result.ok,
                        "transfer_id": result.transfer_id,
                        "bytes": result.bytes_transferred,
                        "path": str(result.saved_path) if result.saved_path else None,
                        "error": result.error,
                        "peer": str(address[0]),
                    },
                )
        except Exception:
            logger.exception("Unhandled TCP transfer error")
        finally:
            with self._lock:
                self._sockets.discard(client)
                self._active = max(0, self._active - 1)
            try:
                client.close()
            except OSError:
                pass

    # ------------------------------------------------------------------
    def stop(self) -> None:
        self._running.clear()
        server = self._server
        if server is not None:
            try:
                server.close()
            except OSError:
                pass
        with self._lock:
            for client in list(self._sockets):
                try:
                    client.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    client.close()
                except OSError:
                    pass
            self._sockets.clear()
        self._executor.shutdown(wait=False, cancel_futures=True)
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2)
        logger.info("TCP file server stopped")

    @property
    def is_running(self) -> bool:
        return self._running.is_set()

    @property
    def port(self) -> int:
        return self._bound_port

    @property
    def host(self) -> str:
        return self._bound_host

    def advertised_endpoint(self) -> str:
        host = self.settings.tcp_file_advertise_host.strip() or detect_local_ip() or "127.0.0.1"
        return f"{host}:{self._bound_port}"

    def active_transfers(self) -> int:
        with self._lock:
            return self._active


class TcpFileClient:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.transfer = TcpFileTransfer(settings)

    def send_file(
        self,
        *,
        host: str,
        port: int,
        path: Path,
        sender_name: str,
        transfer_id: str | None = None,
        on_progress=None,
        cancel_event=None,
        metadata: dict | None = None,
    ) -> TransferResult:
        sock = socket.create_connection((host, port), timeout=self.settings.tcp_transfer_timeout_seconds)
        sock.settimeout(self.settings.tcp_transfer_timeout_seconds)
        try:
            return self.transfer.send(
                sock,
                path,
                sender_name=sender_name,
                transfer_id=transfer_id,
                on_progress=on_progress,
                cancel_event=cancel_event,
                metadata=metadata,
            )
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def probe(self, host: str, port: int, timeout: float = 0.6) -> bool:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except OSError:
            return False

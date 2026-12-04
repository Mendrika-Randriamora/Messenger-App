"""LAN server discovery over UDP broadcast.

Protocol (documented in ``docs/protocols.md``)
---------------------------------------------
Request:  a single UDP datagram containing ``PM-DISCOVER/1`` (12 bytes).
Response: a single UTF-8 JSON object sent back to the source address::

    {
      "protocol": "pm-discovery/1",
      "name": "Python Messenger",
      "version": "1.0.0",
      "host": "192.168.1.20",
      "port": 8080,
      "tls": false,
      "capabilities": ["http", "websocket", ...],
      "services": {"tcp": 9100, "ftp": 2121, "sftp": 2222}
    }

No authentication is performed: the response only contains the same public
information already served by ``GET /api/server/info``.  Discovery never
carries credentials and never transfers files.
"""

from __future__ import annotations

import json
import logging
import socket
import threading
from collections.abc import Callable
from datetime import datetime, timezone

from config.constants import __version__
from config.settings import Settings
from core.event_manager import EventManager
from protocols.base_protocol import BaseProtocol, ProtocolError
from security.network import detect_local_ip

logger = logging.getLogger(__name__)

REQUEST_MAGIC = b"PM-DISCOVER/1"
RESPONSE_PROTOCOL = "pm-discovery/1"
_MAX_DATAGRAM = 4096


class DiscoveryResponder(BaseProtocol):
    """Answers UDP discovery requests and optionally announces itself."""

    name = "udp"

    def __init__(
        self,
        *,
        settings: Settings,
        event_manager: EventManager | None = None,
        info_provider: Callable[[], dict] | None = None,
    ) -> None:
        self.settings = settings
        self.events = event_manager
        self.info_provider = info_provider
        self._socket: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._running = threading.Event()
        self._shutdown = threading.Event()
        self._bound_port = 0
        self._announce_thread: threading.Thread | None = None

    @property
    def is_running(self) -> bool:
        return self._running.is_set()

    @property
    def port(self) -> int:
        return self._bound_port

    def build_response(self, source_ip: str | None = None) -> dict:
        info = self.info_provider() if self.info_provider else {}
        services = info.get("services") or {}
        host = (
            self.settings.ftp_advertise_host.strip()
            or info.get("host")
            or detect_local_ip()
            or source_ip
            or "127.0.0.1"
        )
        return {
            "protocol": RESPONSE_PROTOCOL,
            "name": self.settings.app_name,
            "version": __version__,
            "host": host,
            "port": int(services.get("http_port") or self.settings.port),
            "tls": bool(self.settings.ssl_enabled),
            "environment": self.settings.environment,
            "capabilities": info.get("capabilities") or [],
            "services": {
                "tcp": services.get("tcp_port"),
                "ftp": services.get("ftp_port"),
                "ftp_tls": services.get("ftp_tls"),
                "sftp": services.get("sftp_port"),
            },
            "announced_at": datetime.now(timezone.utc).isoformat(),
        }

    def start(self) -> None:
        if self._running.is_set():
            return
        self._shutdown.clear()
        if not self.settings.udp_discovery_enabled:
            raise ProtocolError("La découverte UDP est désactivée (UDP_DISCOVERY_ENABLED=false).")

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        except OSError:  # pragma: no cover - platform dependent
            pass
        try:
            sock.bind(("0.0.0.0", self.settings.udp_discovery_port))
            sock.settimeout(0.5)
        except OSError as exc:
            sock.close()
            raise ProtocolError(f"Impossible de démarrer la découverte UDP : {exc}") from exc

        self._socket = sock
        self._bound_port = sock.getsockname()[1]
        self._running.set()
        self._thread = threading.Thread(target=self._listen_loop, name="udp-discovery", daemon=True)
        self._thread.start()

        interval = self.settings.udp_broadcast_interval_seconds
        if interval > 0:
            self._announce_thread = threading.Thread(
                target=self._announce_loop, args=(interval,), name="udp-announce", daemon=True
            )
            self._announce_thread.start()
        logger.info("UDP discovery responder listening on port %s", self._bound_port)

    def _listen_loop(self) -> None:
        sock = self._socket
        if sock is None:
            return
        while self._running.is_set():
            try:
                data, address = sock.recvfrom(_MAX_DATAGRAM)
            except socket.timeout:
                continue
            except OSError:
                break
            if data.strip() != REQUEST_MAGIC:
                continue
            try:
                payload = json.dumps(self.build_response(address[0]), ensure_ascii=False).encode("utf-8")
                if len(payload) <= _MAX_DATAGRAM:
                    sock.sendto(payload, address)
            except OSError:
                logger.debug("Could not answer discovery request from %s", address, exc_info=True)
            except Exception:  # pragma: no cover - defensive
                logger.exception("Could not build discovery response")

    def _announce_loop(self, interval: int) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            while not self._shutdown.wait(max(1, interval)):
                try:
                    payload = json.dumps(self.build_response(), ensure_ascii=False).encode("utf-8")
                    sock.sendto(payload, (self.settings.udp_broadcast_address, self.settings.udp_discovery_port))
                except OSError:
                    logger.debug("UDP announcement failed", exc_info=True)
        finally:
            sock.close()

    def stop(self) -> None:
        self._running.clear()
        self._shutdown.set()
        sock = self._socket
        self._socket = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2)
        if self._announce_thread and self._announce_thread.is_alive():
            self._announce_thread.join(timeout=2)
        self._thread = None
        self._announce_thread = None
        logger.info("UDP discovery responder stopped")


class DiscoveryClient:
    """Scans the LAN for messenger servers."""

    def __init__(
        self,
        *,
        settings: Settings,
        port: int | None = None,
        broadcast_address: str | None = None,
        timeout: float | None = None,
        extra_addresses: list[str] | None = None,
    ) -> None:
        self.settings = settings
        self.port = port or settings.udp_discovery_port
        self.broadcast_address = broadcast_address or settings.udp_broadcast_address
        self.timeout = timeout or settings.udp_scan_timeout_seconds
        self.extra_addresses = list(extra_addresses or [])

    def scan(self) -> list[dict]:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.bind(("", 0))
        sock.settimeout(0.3)
        try:
            targets = [(self.broadcast_address, self.port), ("255.255.255.255", self.port)]
            targets.extend((address, self.port) for address in self.extra_addresses)
            seen_targets: set[tuple[str, int]] = set()
            for target in targets:
                if target in seen_targets:
                    continue
                seen_targets.add(target)
                try:
                    sock.sendto(REQUEST_MAGIC, target)
                except OSError:
                    logger.debug("Could not send discovery probe to %s", target, exc_info=True)

            servers: dict[tuple[str, int], dict] = {}
            deadline = _monotonic() + self.timeout
            while _monotonic() < deadline:
                try:
                    data, address = sock.recvfrom(_MAX_DATAGRAM)
                except socket.timeout:
                    continue
                except OSError:
                    break
                parsed = self._parse(data, address)
                if parsed is None:
                    continue
                key = (str(parsed.get("host")), int(parsed.get("port") or 0))
                servers.setdefault(key, parsed)
            return sorted(servers.values(), key=lambda item: (str(item.get("name")), str(item.get("host"))))
        finally:
            sock.close()

    @staticmethod
    def _parse(data: bytes, address) -> dict | None:
        try:
            payload = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        if not isinstance(payload, dict) or payload.get("protocol") != RESPONSE_PROTOCOL:
            return None
        host = str(payload.get("host") or address[0])
        port = payload.get("port")
        if not isinstance(port, int) or not 0 < port < 65536:
            return None
        return {
            "name": str(payload.get("name") or "Python Messenger"),
            "version": str(payload.get("version") or ""),
            "host": host,
            "port": port,
            "tls": bool(payload.get("tls")),
            "capabilities": payload.get("capabilities") if isinstance(payload.get("capabilities"), list) else [],
            "services": payload.get("services") if isinstance(payload.get("services"), dict) else {},
            "address": address[0],
        }

    def probe(self, host: str, port: int | None = None) -> dict | None:
        """Send a unicast probe to one host."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(self.timeout)
        try:
            sock.sendto(REQUEST_MAGIC, (host, port or self.port))
            data, address = sock.recvfrom(_MAX_DATAGRAM)
            return self._parse(data, address)
        except OSError:
            return None
        finally:
            sock.close()


def _monotonic() -> float:
    import time

    return time.monotonic()

"""LAN discovery helper for the Python client."""

from __future__ import annotations

import logging

from config.settings import Settings
from protocols.udp.discovery import DiscoveryClient

logger = logging.getLogger(__name__)


class ServerDiscovery:
    def __init__(
        self,
        *,
        settings: Settings | None = None,
        port: int | None = None,
        timeout: float | None = None,
        broadcast_address: str | None = None,
    ) -> None:
        self.settings = settings or Settings(_env_file=None, environment="development")
        self.port = port
        self.timeout = timeout
        self.broadcast_address = broadcast_address

    def scan(self) -> list[dict]:
        client = DiscoveryClient(
            settings=self.settings,
            port=self.port,
            timeout=self.timeout,
            broadcast_address=self.broadcast_address,
            extra_addresses=["127.0.0.1"],
        )
        servers = client.scan()
        for server in servers:
            scheme = "https" if server.get("tls") else "http"
            server["url"] = f"{scheme}://{server['host']}:{server['port']}"
        return servers

    def first_url(self) -> str | None:
        servers = self.scan()
        return servers[0]["url"] if servers else None


def discover(settings: Settings | None = None, timeout: float | None = None) -> list[dict]:
    return ServerDiscovery(settings=settings, timeout=timeout).scan()

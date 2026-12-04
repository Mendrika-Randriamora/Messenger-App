"""Protocol availability registry and honest transport selection.

A selection always states *how the bytes travel* (direct, relay, server).  The
application must never display "direct" when a server is actually relaying.
"""

from __future__ import annotations

import fnmatch
import threading
from dataclasses import dataclass, field
from typing import Callable

from config.settings import Settings
from models.transfer import (
    ProtocolSelection,
    TransferMode,
    TransferPlan,
    TransferProtocol,
)
from models.user import NetworkCapability


@dataclass
class ProtocolDescriptor:
    name: str
    available: bool
    capabilities: set[TransferProtocol] = field(default_factory=set)
    reason: str = ""
    endpoint: str | None = None


class ProtocolManager:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._protocols: dict[str, ProtocolDescriptor] = {}
        self._lock = threading.RLock()
        self._register_defaults()

    def _register_defaults(self) -> None:
        self.register(
            "http",
            available=True,
            capabilities={TransferProtocol.HTTP},
            reason="Interface et API servies par Flask",
        )
        self.register(
            "websocket",
            available=True,
            capabilities={TransferProtocol.WEBSOCKET},
            reason="Flask-SocketIO (WebSocket ou long-polling)",
        )
        self.register(
            "udp",
            available=self._settings.udp_discovery_enabled,
            capabilities={TransferProtocol.UDP},
            reason="Découverte LAN" if self._settings.udp_discovery_enabled else "Découverte UDP désactivée",
        )
        self.register(
            "tcp",
            available=self._settings.tcp_file_enabled,
            capabilities={TransferProtocol.TCP},
            reason="Transfert direct entre clients Python" if self._settings.tcp_file_enabled else "TCP désactivé",
        )
        self.register(
            "ftps",
            available=self._settings.ftp_enabled and self._settings.ftp_tls_enabled,
            capabilities={TransferProtocol.FTPS},
            reason="Serveur FTPS" if self._settings.ftp_enabled else "FTPS désactivé",
        )
        self.register(
            "sftp",
            available=self._settings.sftp_enabled,
            capabilities={TransferProtocol.SFTP},
            reason="Serveur SFTP" if self._settings.sftp_enabled else "SFTP désactivé",
        )

    # ------------------------------------------------------------------
    def register(
        self,
        name: str,
        *,
        available: bool,
        capabilities: set[TransferProtocol],
        reason: str = "",
        endpoint: str | None = None,
    ) -> None:
        with self._lock:
            self._protocols[name] = ProtocolDescriptor(
                name=name,
                available=available,
                capabilities=set(capabilities),
                reason=reason,
                endpoint=endpoint,
            )

    def set_availability(self, name: str, available: bool, *, reason: str | None = None, endpoint: str | None = None) -> None:
        with self._lock:
            descriptor = self._protocols.get(name)
            if descriptor is None:
                descriptor = ProtocolDescriptor(name=name, available=available)
                self._protocols[name] = descriptor
            descriptor.available = available
            if reason is not None:
                descriptor.reason = reason
            if endpoint is not None:
                descriptor.endpoint = endpoint

    def is_available(self, name: str) -> bool:
        with self._lock:
            descriptor = self._protocols.get(name)
            return bool(descriptor and descriptor.available)

    def describe(self) -> dict[str, dict]:
        with self._lock:
            return {
                name: {
                    "available": descriptor.available,
                    "reason": descriptor.reason,
                    "endpoint": descriptor.endpoint,
                    "capabilities": sorted(p.value for p in descriptor.capabilities),
                }
                for name, descriptor in self._protocols.items()
            }

    def server_capabilities(self) -> list[str]:
        caps = {"websocket", "http"}
        if self._settings.ssl_enabled:
            caps.add("https")
        if self.is_available("tcp"):
            caps.add("tcp_direct")
        if self.is_available("ftps"):
            caps.add("ftps")
        if self.is_available("sftp"):
            caps.add("sftp")
        if self.is_available("udp"):
            caps.add("udp_discovery")
        return sorted(caps)

    # ------------------------------------------------------------------
    def select_messaging(self) -> ProtocolSelection:
        return ProtocolSelection(
            protocol=TransferProtocol.WEBSOCKET,
            mode=TransferMode.RELAY,
            reason="Messagerie temps réel via Flask-SocketIO (relais serveur).",
        )

    def select_discovery(self) -> ProtocolSelection:
        if self.is_available("udp"):
            return ProtocolSelection(
                protocol=TransferProtocol.UDP,
                mode=TransferMode.DIRECT,
                reason="Balayage UDP Broadcast sur le réseau local.",
            )
        return ProtocolSelection(
            protocol=TransferProtocol.HTTP,
            mode=TransferMode.SERVER,
            reason="Découverte UDP désactivée: saisie manuelle de l'adresse IP.",
        )

    def select_web(self) -> ProtocolSelection:
        if self._settings.ssl_enabled:
            return ProtocolSelection(
                protocol=TransferProtocol.HTTP,
                mode=TransferMode.SERVER,
                reason="Interface servie en HTTPS.",
            )
        return ProtocolSelection(
            protocol=TransferProtocol.HTTP,
            mode=TransferMode.SERVER,
            reason="Interface servie en HTTP (activez TLS pour Internet).",
        )

    def select_file_transfer(
        self,
        requester_capabilities: list[NetworkCapability] | list[str],
        *,
        direct_endpoint: str | None = None,
        prefer_direct: bool = True,
    ) -> TransferPlan:
        """Choose the best real transfer path for a given client."""
        caps = {str(cap.value if isinstance(cap, NetworkCapability) else cap) for cap in requester_capabilities}
        alternatives: list[ProtocolSelection] = []

        direct_possible = (
            prefer_direct
            and "tcp_direct" in caps
            and direct_endpoint
            and self.is_available("tcp")
        )
        if direct_possible:
            alternatives.extend(self._server_alternatives(caps))
            return TransferPlan(
                selection=ProtocolSelection(
                    protocol=TransferProtocol.TCP,
                    mode=TransferMode.DIRECT,
                    reason="Connexion TCP directe entre les deux clients (LAN/VPN).",
                ),
                max_file_size_bytes=self._settings.max_file_size_bytes,
                max_simultaneous=self._settings.max_simultaneous_transfers,
                alternatives=alternatives,
            )

        if "ftps" in caps and self.is_available("ftps"):
            alternatives.extend(self._server_alternatives(caps, skip=TransferProtocol.FTPS))
            return TransferPlan(
                selection=ProtocolSelection(
                    protocol=TransferProtocol.FTPS,
                    mode=TransferMode.SERVER,
                    reason="Transfert sécurisé via le serveur FTPS (TLS).",
                ),
                max_file_size_bytes=self._settings.max_file_size_bytes,
                max_simultaneous=self._settings.max_simultaneous_transfers,
                alternatives=alternatives,
            )

        if "sftp" in caps and self.is_available("sftp"):
            alternatives.extend(self._server_alternatives(caps, skip=TransferProtocol.SFTP))
            return TransferPlan(
                selection=ProtocolSelection(
                    protocol=TransferProtocol.SFTP,
                    mode=TransferMode.SERVER,
                    reason="Transfert sécurisé via le serveur SFTP.",
                ),
                max_file_size_bytes=self._settings.max_file_size_bytes,
                max_simultaneous=self._settings.max_simultaneous_transfers,
                alternatives=alternatives,
            )

        alternatives.extend(self._server_alternatives(caps, skip=TransferProtocol.HTTP))
        return TransferPlan(
            selection=ProtocolSelection(
                protocol=TransferProtocol.HTTP,
                mode=TransferMode.RELAY,
                reason="Relais serveur HTTP (le navigateur ne peut pas ouvrir de socket TCP brut).",
            ),
            max_file_size_bytes=self._settings.max_file_size_bytes,
            max_simultaneous=self._settings.max_simultaneous_transfers,
            alternatives=alternatives,
        )

    def _server_alternatives(
        self, caps: set[str], *, skip: TransferProtocol | None = None
    ) -> list[ProtocolSelection]:
        options: list[ProtocolSelection] = []
        if skip != TransferProtocol.FTPS and "ftps" in caps and self.is_available("ftps"):
            options.append(
                ProtocolSelection(
                    protocol=TransferProtocol.FTPS,
                    mode=TransferMode.SERVER,
                    reason="Téléchargement FTPS depuis le serveur.",
                )
            )
        if skip != TransferProtocol.SFTP and "sftp" in caps and self.is_available("sftp"):
            options.append(
                ProtocolSelection(
                    protocol=TransferProtocol.SFTP,
                    mode=TransferMode.SERVER,
                    reason="Téléchargement SFTP depuis le serveur.",
                )
            )
        if skip != TransferProtocol.HTTP:
            options.append(
                ProtocolSelection(
                    protocol=TransferProtocol.HTTP,
                    mode=TransferMode.RELAY,
                    reason="Téléchargement HTTP depuis le serveur.",
                )
            )
        return options

    def matches(self, name: str, pattern: str) -> bool:
        return fnmatch.fnmatchcase(name, pattern)

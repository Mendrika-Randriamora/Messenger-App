"""Network address helpers shared by the discovery and transfer layers."""

from __future__ import annotations

import ipaddress
import logging
import socket
from collections.abc import Iterable

logger = logging.getLogger(__name__)


def detect_local_ip() -> str:
    """Best-effort primary IPv4 address of this machine.

    A UDP socket "connected" to a public address does not send any packet; it
    only asks the kernel which local interface would be used.  This works
    without Internet access on most systems and falls back to the hostname.
    """
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.settimeout(0.5)
        probe.connect(("8.8.8.8", 80))
        address = probe.getsockname()[0]
        if address and not address.startswith("0."):
            return address
    except OSError:
        pass
    finally:
        probe.close()

    try:
        address = socket.gethostbyname(socket.gethostname())
        if address and not address.startswith("127."):
            return address
    except OSError:
        pass
    return "127.0.0.1"


def list_local_ips() -> list[str]:
    """Return every usable IPv4 address known to this host (best effort)."""
    addresses: set[str] = {"127.0.0.1"}
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            addresses.add(info[4][0])
    except OSError:
        pass
    primary = detect_local_ip()
    if primary:
        addresses.add(primary)
    result = []
    for address in addresses:
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            continue
        if parsed.version == 4 and not parsed.is_link_local:
            result.append(address)
    return sorted(result, key=lambda item: (item != "127.0.0.1", item))


def is_private_address(value: str) -> bool:
    try:
        parsed = ipaddress.ip_address(value)
    except ValueError:
        return False
    return parsed.is_private or parsed.is_loopback


def validate_host(value: str) -> str:
    """Validate a hostname/IP used in a connection plan (no scheme, no path)."""
    host = (value or "").strip()
    if not host or len(host) > 253:
        raise ValueError("Adresse réseau invalide.")
    if any(char in host for char in "/\\?#@ \t\r\n"):
        raise ValueError("Adresse réseau invalide.")
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    labels = host.rstrip(".").split(".")
    for label in labels:
        if not label or len(label) > 63:
            raise ValueError("Adresse réseau invalide.")
        if not all(char.isalnum() or char in "-_" for char in label):
            raise ValueError("Adresse réseau invalide.")
        if label.startswith("-") or label.endswith("-"):
            raise ValueError("Adresse réseau invalide.")
    return host


def format_endpoint(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def parse_endpoint(endpoint: str) -> tuple[str, int]:
    """Parse ``host:port`` (IPv6 brackets supported)."""
    raw = (endpoint or "").strip()
    if not raw:
        raise ValueError("Point de terminaison manquant.")
    if raw.startswith("["):
        closing = raw.find("]")
        if closing < 0 or not raw[closing + 1 :].startswith(":"):
            raise ValueError("Point de terminaison invalide.")
        host = raw[1:closing]
        port_text = raw[closing + 2 :]
    else:
        if raw.count(":") != 1:
            raise ValueError("Point de terminaison invalide.")
        host, port_text = raw.rsplit(":", 1)
    host = validate_host(host)
    try:
        port = int(port_text)
    except ValueError as exc:
        raise ValueError("Port invalide.") from exc
    if not 0 < port < 65536:
        raise ValueError("Port invalide.")
    return host, port


def merge_hosts(*groups: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for group in groups:
        for item in group:
            value = (item or "").strip()
            if value and value not in seen:
                seen.add(value)
                result.append(value)
    return result

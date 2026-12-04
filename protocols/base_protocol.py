"""Common contract for optional network protocol services."""

from __future__ import annotations

from abc import ABC, abstractmethod


class ProtocolError(Exception):
    """Raised when a protocol cannot start or a transfer fails."""


class BaseProtocol(ABC):
    name: str = "protocol"

    @abstractmethod
    def start(self) -> None:
        """Start listening (idempotent)."""

    @abstractmethod
    def stop(self) -> None:
        """Stop listening and release resources (idempotent)."""

    @property
    @abstractmethod
    def is_running(self) -> bool:
        """Whether the service is currently accepting connections."""

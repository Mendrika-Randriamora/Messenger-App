"""Abstract transport contract used by the business layer.

The delivery manager must never import Flask-SocketIO directly: this inversion
lets us swap WebSocket for another transport (tests, future protocols) without
touching the domain logic.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class MessageTransport(ABC):
    @abstractmethod
    def send_to_user(self, user_id: str, event: str, data: dict[str, Any]) -> bool:
        """Deliver an event to one connected user. Return False if offline."""

    @abstractmethod
    def broadcast_public(self, event: str, data: dict[str, Any]) -> int:
        """Deliver an event to every authenticated user; return recipient count."""

    @abstractmethod
    def is_online(self, user_id: str) -> bool:
        """Whether the user currently has an active socket."""

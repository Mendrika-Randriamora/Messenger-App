"""User and session related data models."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, field_validator


class NetworkCapability(str, Enum):
    """Capabilities a client can advertise at connection time."""

    WEBSOCKET = "websocket"
    HTTP = "http"
    HTTPS = "https"
    TCP_DIRECT = "tcp_direct"
    FTPS = "ftps"
    SFTP = "sftp"
    UDP_DISCOVERY = "udp_discovery"


_USERNAME_RE = re.compile(r"^[\w .\-]+$", re.UNICODE)


def normalize_username(raw: str) -> str:
    """Validate and normalise a pseudonym.

    Pseudonyms are not technical identifiers: two users may share one.  They
    are only used for display and for a friendly disambiguation suffix.
    """
    value = " ".join(str(raw or "").strip().split())
    if not value:
        raise ValueError("Le pseudonyme est obligatoire.")
    if len(value) < 2:
        raise ValueError("Le pseudonyme doit contenir au moins 2 caractères.")
    if len(value) > 32:
        raise ValueError("Le pseudonyme doit contenir au maximum 32 caractères.")
    if not _USERNAME_RE.match(value):
        raise ValueError(
            "Le pseudonyme ne peut contenir que des lettres, chiffres, espaces, points, tirets et underscores."
        )
    return value


class User(BaseModel):
    """Server-side representation of a connected user."""

    model_config = ConfigDict(use_enum_values=False)

    id: str = Field(description="Stable, non-secret user identity id")
    session_id: str = Field(description="Technical session id (per connection series)")
    username: str
    display_name: str
    discriminator: int = 0
    ip_address: str
    local_ip: str | None = None
    connected_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    capabilities: list[NetworkCapability] = Field(default_factory=list)
    tcp_endpoint: str | None = None

    @field_validator("username", mode="before")
    @classmethod
    def _clean_username(cls, value: object) -> str:
        return normalize_username(str(value))

    def to_public(self) -> "PublicUser":
        return PublicUser(
            id=self.id,
            username=self.username,
            display_name=self.display_name,
            discriminator=self.discriminator,
            ip_address=self.ip_address,
            local_ip=self.local_ip,
            connected_at=self.connected_at,
            capabilities=list(self.capabilities),
            tcp_endpoint=self.tcp_endpoint,
        )


class PublicUser(BaseModel):
    """User information broadcast to other clients (never secrets)."""

    id: str
    username: str
    display_name: str
    discriminator: int = 0
    ip_address: str
    local_ip: str | None = None
    connected_at: datetime
    capabilities: list[NetworkCapability] = Field(default_factory=list)
    tcp_endpoint: str | None = None

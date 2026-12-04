"""Transfer planning and tracking models."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, Field


class TransferProtocol(str, Enum):
    WEBSOCKET = "websocket"
    HTTP = "http"
    TCP = "tcp"
    FTPS = "ftps"
    SFTP = "sftp"
    UDP = "udp"


class TransferMode(str, Enum):
    """How the bytes actually travel. Never claim direct when relaying."""

    DIRECT = "direct"
    RELAY = "relay"
    SERVER = "server"
    LOCAL = "local"


class TransferState(str, Enum):
    PLANNED = "planned"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ProtocolSelection(BaseModel):
    protocol: TransferProtocol
    mode: TransferMode
    reason: str


class TransferPlan(BaseModel):
    selection: ProtocolSelection
    max_file_size_bytes: int
    max_simultaneous: int
    alternatives: list[ProtocolSelection] = Field(default_factory=list)


class TransferRecord(BaseModel):
    transfer_id: str
    user_id: str
    filename: str
    size: int
    protocol: TransferProtocol
    mode: TransferMode
    state: TransferState = TransferState.PLANNED
    bytes_transferred: int = 0
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    finished_at: datetime | None = None
    error: str | None = None

    @property
    def progress_percent(self) -> float:
        if self.size <= 0:
            return 100.0
        return round(min(100.0, self.bytes_transferred * 100.0 / self.size), 1)

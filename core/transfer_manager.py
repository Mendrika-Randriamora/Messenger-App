"""Live transfer tracking, concurrency limits and cancellation."""

from __future__ import annotations

import logging
import threading
import uuid
from collections import OrderedDict
from datetime import datetime, timezone

from config.constants import RateLimitError, ValidationError
from config.settings import Settings
from core.event_manager import EventManager
from core.protocol_manager import ProtocolManager
from models.transfer import (
    TransferMode,
    TransferPlan,
    TransferProtocol,
    TransferRecord,
    TransferState,
)
from models.user import NetworkCapability

logger = logging.getLogger(__name__)


class TransferManager:
    def __init__(
        self,
        *,
        settings: Settings,
        protocol_manager: ProtocolManager,
        event_manager: EventManager | None = None,
    ) -> None:
        self._settings = settings
        self._protocol_manager = protocol_manager
        self._events = event_manager
        self._records: "OrderedDict[str, TransferRecord]" = OrderedDict()
        self._lock = threading.RLock()

    # ------------------------------------------------------------------
    def plan(
        self,
        capabilities: list[NetworkCapability] | list[str],
        *,
        direct_endpoint: str | None = None,
    ) -> TransferPlan:
        return self._protocol_manager.select_file_transfer(capabilities, direct_endpoint=direct_endpoint)

    # ------------------------------------------------------------------
    def begin(
        self,
        *,
        user_id: str,
        filename: str,
        size: int,
        protocol: TransferProtocol = TransferProtocol.HTTP,
        mode: TransferMode = TransferMode.RELAY,
    ) -> TransferRecord:
        if size <= 0:
            raise ValidationError("Le fichier est vide.")
        if size > self._settings.max_file_size_bytes:
            raise ValidationError(
                f"Fichier trop volumineux (maximum {self._settings.max_file_size_mb} Mo)."
            )
        with self._lock:
            self._prune_locked()
            active = [r for r in self._records.values() if r.state == TransferState.RUNNING]
            if len(active) >= self._settings.max_simultaneous_transfers:
                raise RateLimitError("Trop de transferts simultanés sur le serveur. Réessayez plus tard.")
            user_active = [r for r in active if r.user_id == user_id]
            if len(user_active) >= self._settings.max_uploads_per_user:
                raise RateLimitError("Trop de transferts simultanés pour votre session.")
            record = TransferRecord(
                transfer_id=f"tr_{uuid.uuid4().hex[:24]}",
                user_id=user_id,
                filename=filename,
                size=size,
                protocol=protocol,
                mode=mode,
                state=TransferState.RUNNING,
            )
            self._records[record.transfer_id] = record
        self._publish(record)
        return record

    def progress(self, transfer_id: str, transferred: int) -> TransferRecord | None:
        with self._lock:
            record = self._records.get(transfer_id)
            if record is None:
                return None
            record.bytes_transferred = max(0, min(transferred, record.size))
        self._publish(record)
        return record

    def finish(self, transfer_id: str, *, state: TransferState = TransferState.COMPLETED, error: str | None = None) -> TransferRecord | None:
        with self._lock:
            record = self._records.get(transfer_id)
            if record is None:
                return None
            record.state = state
            record.error = error
            record.finished_at = datetime.now(timezone.utc)
        self._publish(record)
        return record

    def cancel(self, transfer_id: str, *, user_id: str | None = None) -> bool:
        with self._lock:
            record = self._records.get(transfer_id)
            if record is None or record.state != TransferState.RUNNING:
                return False
            if user_id is not None and record.user_id != user_id:
                return False
            record.state = TransferState.CANCELLED
            record.finished_at = datetime.now(timezone.utc)
        self._publish(record)
        return True

    def get(self, transfer_id: str) -> TransferRecord | None:
        with self._lock:
            return self._records.get(transfer_id)

    def active_for_user(self, user_id: str) -> list[TransferRecord]:
        with self._lock:
            return [
                record
                for record in self._records.values()
                if record.user_id == user_id and record.state == TransferState.RUNNING
            ]

    def stats(self) -> dict:
        with self._lock:
            self._prune_locked()
            running = [r for r in self._records.values() if r.state == TransferState.RUNNING]
            return {
                "active": len(running),
                "max_simultaneous": self._settings.max_simultaneous_transfers,
                "tracked": len(self._records),
            }

    def _publish(self, record: TransferRecord) -> None:
        if self._events:
            self._events.publish("transfer.updated", record.model_dump(mode="json"))

    def _prune_locked(self) -> None:
        # Keep the most recent 500 finished transfers for diagnostics.
        if len(self._records) <= 500:
            return
        for transfer_id, record in list(self._records.items()):
            if record.state != TransferState.RUNNING:
                self._records.pop(transfer_id, None)
            if len(self._records) <= 400:
                break

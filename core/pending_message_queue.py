"""Bounded, in-memory queue for messages addressed to offline users.

No message is ever written to disk or to a database.  Entries are removed when
the recipient acknowledges them, when they expire, or when the server stops.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any

from config.settings import Settings


@dataclass
class PendingEntry:
    user_id: str
    message_id: str
    conversation_id: str
    sender_id: str
    envelope: dict[str, Any]
    size_bytes: int
    created_at: float
    expires_at: float
    attempts: int = 0
    extra: dict[str, Any] = field(default_factory=dict)

    def is_expired(self, now: float) -> bool:
        return now >= self.expires_at


@dataclass(frozen=True)
class QueueAddResult:
    accepted: bool
    reason: str | None = None


class PendingMessageQueue:
    """Per-user FIFO queues with count, byte and TTL limits."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._queues: dict[str, list[PendingEntry]] = {}
        self._total_bytes = 0
        self._lock = threading.RLock()

    # ------------------------------------------------------------------
    def add(
        self,
        *,
        user_id: str,
        message_id: str,
        conversation_id: str,
        sender_id: str,
        envelope: dict[str, Any],
        size_bytes: int,
        ttl_seconds: int | None = None,
    ) -> QueueAddResult:
        now = time.time()
        ttl = ttl_seconds if ttl_seconds is not None else self._settings.pending_ttl_seconds
        with self._lock:
            queue = self._queues.setdefault(user_id, [])
            if len(queue) >= self._settings.pending_max_per_user:
                return QueueAddResult(False, "queue_full")
            user_bytes = sum(entry.size_bytes for entry in queue)
            if user_bytes + size_bytes > self._settings.pending_max_bytes_per_user:
                return QueueAddResult(False, "queue_full")
            if self._total_bytes + size_bytes > self._settings.pending_max_total_bytes:
                return QueueAddResult(False, "queue_full")
            entry = PendingEntry(
                user_id=user_id,
                message_id=message_id,
                conversation_id=conversation_id,
                sender_id=sender_id,
                envelope=envelope,
                size_bytes=size_bytes,
                created_at=now,
                expires_at=now + ttl,
            )
            queue.append(entry)
            self._total_bytes += size_bytes
            return QueueAddResult(True)

    # ------------------------------------------------------------------
    def peek(self, user_id: str) -> list[PendingEntry]:
        """Return a copy of queued entries without removing them."""
        now = time.time()
        with self._lock:
            queue = self._queues.get(user_id, [])
            entries = [entry for entry in queue if not entry.is_expired(now)]
        for entry in entries:
            entry.attempts += 1
        return entries

    def mark_delivered(self, user_id: str, message_id: str) -> PendingEntry | None:
        """Remove an entry after the recipient confirmed reception."""
        return self.acknowledge(user_id, message_id)

    def acknowledge(self, user_id: str, message_id: str) -> PendingEntry | None:
        with self._lock:
            queue = self._queues.get(user_id)
            if not queue:
                return None
            for index, entry in enumerate(queue):
                if entry.message_id == message_id:
                    queue.pop(index)
                    self._total_bytes = max(0, self._total_bytes - entry.size_bytes)
                    if not queue:
                        self._queues.pop(user_id, None)
                    return entry
        return None

    # ------------------------------------------------------------------
    def expire(self, now: float | None = None) -> list[PendingEntry]:
        now = time.time() if now is None else now
        expired: list[PendingEntry] = []
        with self._lock:
            for user_id, queue in list(self._queues.items()):
                keep: list[PendingEntry] = []
                for entry in queue:
                    if entry.is_expired(now):
                        expired.append(entry)
                        self._total_bytes = max(0, self._total_bytes - entry.size_bytes)
                    else:
                        keep.append(entry)
                if keep:
                    self._queues[user_id] = keep
                else:
                    self._queues.pop(user_id, None)
        return expired

    def clear(self, user_id: str | None = None) -> int:
        with self._lock:
            if user_id is None:
                removed = sum(len(q) for q in self._queues.values())
                self._queues.clear()
                self._total_bytes = 0
                return removed
            queue = self._queues.pop(user_id, [])
            removed_bytes = sum(entry.size_bytes for entry in queue)
            self._total_bytes = max(0, self._total_bytes - removed_bytes)
            return len(queue)

    # ------------------------------------------------------------------
    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "users": len(self._queues),
                "messages": sum(len(q) for q in self._queues.values()),
                "bytes": self._total_bytes,
            }

    def user_stats(self, user_id: str) -> dict[str, int]:
        with self._lock:
            queue = self._queues.get(user_id, [])
            return {"messages": len(queue), "bytes": sum(entry.size_bytes for entry in queue)}

    def has_messages(self, user_id: str) -> bool:
        with self._lock:
            return bool(self._queues.get(user_id))

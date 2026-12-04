"""Per-recipient delivery and acknowledgement management.

Receipt semantics (deliberately no "read" receipt):
* ``sent``        - the server accepted and routed the message;
* ``distributed`` - the recipient explicitly acknowledged reception;
* ``failed``      - routing or queueing failed (unknown recipient, full queue,
                    expired, disconnected without acknowledgement, ...).
"""

from __future__ import annotations

import json
import logging
import threading
import time
from dataclasses import dataclass
from typing import Any

from config.settings import Settings
from core.event_manager import EventManager
from core.pending_message_queue import PendingMessageQueue
from core.transport import MessageTransport
from models.message import DeliveryStatus, DeliveryUpdate, MessageEnvelope

logger = logging.getLogger(__name__)


@dataclass
class _Inflight:
    message_id: str
    sender_id: str
    recipient_id: str
    conversation_id: str
    queued: bool
    created_at: float
    expires_at: float


class DeliveryManager:
    def __init__(
        self,
        *,
        transport: MessageTransport,
        pending_queue: PendingMessageQueue,
        settings: Settings,
        event_manager: EventManager | None = None,
        clock=time.time,
    ) -> None:
        self._transport = transport
        self._queue = pending_queue
        self._settings = settings
        self._events = event_manager
        self._clock = clock
        self._inflight: dict[str, _Inflight] = {}
        self._lock = threading.RLock()
        self._inflight_ttl = min(600.0, float(settings.pending_ttl_seconds))

    # ------------------------------------------------------------------
    # Submission
    # ------------------------------------------------------------------
    def submit_private(self, envelope: MessageEnvelope) -> DeliveryStatus | None:
        """Deliver one 1:1 message. Returns the immediate status or None."""
        if len(envelope.recipient_ids) != 1:
            raise ValueError("Private delivery requires exactly one recipient")
        recipient_id = envelope.recipient_ids[0]
        wire = envelope.to_wire()

        self._echo_to_sender(envelope, recipient_id)

        delivered = self._transport.send_to_user(
            recipient_id, "message:new", {"message": wire, "outgoing": False, "pending": False}
        )
        if delivered:
            self._register_inflight(envelope, recipient_id, queued=False)
            self._send_status(envelope, recipient_id, DeliveryStatus.SENT)
            return DeliveryStatus.SENT

        size_bytes = len(json.dumps(wire, ensure_ascii=False).encode("utf-8"))
        result = self._queue.add(
            user_id=recipient_id,
            message_id=envelope.message_id,
            conversation_id=envelope.conversation_id,
            sender_id=envelope.sender_id,
            envelope=wire,
            size_bytes=size_bytes,
        )
        if not result.accepted:
            logger.warning("Queue rejected message %s for %s (%s)", envelope.message_id, recipient_id, result.reason)
            self._send_status(
                envelope,
                recipient_id,
                DeliveryStatus.FAILED,
                error="La file d'attente du destinataire est pleine.",
            )
            return DeliveryStatus.FAILED

        self._register_inflight(envelope, recipient_id, queued=True, ttl_seconds=self._settings.pending_ttl_seconds)
        self._send_status(envelope, recipient_id, DeliveryStatus.SENT, queued=True)
        return DeliveryStatus.SENT

    def publish_public(self, envelope: MessageEnvelope) -> int:
        wire = envelope.to_wire()
        recipients = self._transport.broadcast_public(
            "message:new", {"message": wire, "outgoing": False, "pending": False}
        )
        self._send_status(envelope, "", DeliveryStatus.SENT)
        return recipients

    # ------------------------------------------------------------------
    # Acknowledgements
    # ------------------------------------------------------------------
    def acknowledge(self, recipient_id: str, message_id: str) -> bool:
        with self._lock:
            record = self._inflight.pop(message_id, None)
        if record is None:
            return False
        if record.recipient_id != recipient_id:
            with self._lock:
                self._inflight[message_id] = record
            logger.warning("Rejected acknowledgement from %s for %s", recipient_id, message_id)
            return False

        if record.queued:
            self._queue.acknowledge(recipient_id, message_id)

        update = DeliveryUpdate(
            message_id=message_id,
            conversation_id=record.conversation_id,
            recipient_id=recipient_id,
            status=DeliveryStatus.DISTRIBUTED,
        )
        self._transport.send_to_user(record.sender_id, "message:status", update.model_dump(mode="json"))
        if self._events:
            self._events.publish(
                "message.distributed",
                {"message_id": message_id, "recipient_id": recipient_id, "sender_id": record.sender_id},
            )
        return True

    # ------------------------------------------------------------------
    # Offline queue
    # ------------------------------------------------------------------
    def deliver_pending(self, user_id: str) -> int:
        """Re-emit queued messages after a recipient reconnects."""
        entries = self._queue.peek(user_id)
        delivered = 0
        for entry in entries:
            envelope = dict(entry.envelope)
            envelope["pending"] = True
            ok = self._transport.send_to_user(
                user_id, "message:new", {"message": envelope, "outgoing": False, "pending": True}
            )
            if not ok:
                break
            self._register_inflight_raw(
                message_id=entry.message_id,
                sender_id=entry.sender_id,
                recipient_id=user_id,
                conversation_id=entry.conversation_id,
                queued=True,
                expires_at=entry.expires_at,
            )
            delivered += 1
        if delivered:
            logger.info("Delivered %d pending message(s) to %s", delivered, user_id)
        return delivered

    def expire_pending(self) -> int:
        now = self._clock()
        expired = self._queue.expire(now)
        for entry in expired:
            update = DeliveryUpdate(
                message_id=entry.message_id,
                conversation_id=entry.conversation_id,
                recipient_id=entry.user_id,
                status=DeliveryStatus.FAILED,
                error="Le message a expiré avant la reconnexion du destinataire.",
            )
            self._transport.send_to_user(entry.sender_id, "message:status", update.model_dump(mode="json"))
            with self._lock:
                self._inflight.pop(entry.message_id, None)
        if expired:
            logger.info("Expired %d pending message(s)", len(expired))
        return len(expired)

    def cleanup_inflight(self) -> int:
        """Mark messages that were never acknowledged as failed."""
        now = self._clock()
        stale: list[_Inflight] = []
        with self._lock:
            for message_id, record in list(self._inflight.items()):
                if now >= record.expires_at:
                    stale.append(record)
                    self._inflight.pop(message_id, None)
        for record in stale:
            update = DeliveryUpdate(
                message_id=record.message_id,
                conversation_id=record.conversation_id,
                recipient_id=record.recipient_id,
                status=DeliveryStatus.FAILED,
                error="Accusé de réception non reçu.",
            )
            self._transport.send_to_user(record.sender_id, "message:status", update.model_dump(mode="json"))
        return len(stale)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _register_inflight(
        self, envelope: MessageEnvelope, recipient_id: str, *, queued: bool, ttl_seconds: float | None = None
    ) -> None:
        ttl = ttl_seconds if ttl_seconds is not None else self._inflight_ttl
        self._register_inflight_raw(
            message_id=envelope.message_id,
            sender_id=envelope.sender_id,
            recipient_id=recipient_id,
            conversation_id=envelope.conversation_id,
            queued=queued,
            expires_at=self._clock() + ttl,
        )

    def _register_inflight_raw(
        self,
        *,
        message_id: str,
        sender_id: str,
        recipient_id: str,
        conversation_id: str,
        queued: bool,
        expires_at: float,
    ) -> None:
        with self._lock:
            self._inflight[message_id] = _Inflight(
                message_id=message_id,
                sender_id=sender_id,
                recipient_id=recipient_id,
                conversation_id=conversation_id,
                queued=queued,
                created_at=self._clock(),
                expires_at=expires_at,
            )

    def _echo_to_sender(self, envelope: MessageEnvelope, recipient_id: str) -> None:
        self._transport.send_to_user(
            envelope.sender_id,
            "message:new",
            {
                "message": envelope.to_wire(),
                "outgoing": True,
                "recipient_id": recipient_id,
                "pending": False,
            },
        )

    def _send_status(
        self,
        envelope: MessageEnvelope,
        recipient_id: str,
        status: DeliveryStatus,
        *,
        queued: bool = False,
        error: str | None = None,
    ) -> None:
        update = DeliveryUpdate(
            message_id=envelope.message_id,
            conversation_id=envelope.conversation_id,
            recipient_id=recipient_id,
            status=status,
            queued=queued,
            error=error,
        )
        self._transport.send_to_user(
            envelope.sender_id, "message:status", update.model_dump(mode="json")
        )

    def stats(self) -> dict[str, Any]:
        with self._lock:
            inflight = len(self._inflight)
        return {"inflight": inflight, "queue": self._queue.stats()}

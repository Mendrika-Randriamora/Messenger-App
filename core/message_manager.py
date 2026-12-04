"""Business logic for public, private, multi-recipient and reply messages."""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from typing import Callable

from pydantic import ValidationError as PydanticValidationError

from config.constants import RateLimitError, ValidationError
from config.settings import Settings
from core.delivery_manager import DeliveryManager
from core.event_manager import EventManager
from core.file_manager import FileManager
from core.user_manager import UserManager
from models.conversation import ConversationIdFactory
from models.message import (
    MessageEnvelope,
    MessageScope,
    SendMessageRequest,
    ShareFileRequest,
)
from models.user import User
from security.rate_limiter import SlidingWindowRateLimiter

logger = logging.getLogger(__name__)


class MessageManager:
    def __init__(
        self,
        *,
        settings: Settings,
        users: UserManager,
        delivery: DeliveryManager,
        files: FileManager,
        rate_limiter: SlidingWindowRateLimiter,
        is_known_user: Callable[[str], bool],
        event_manager: EventManager | None = None,
    ) -> None:
        self._settings = settings
        self._users = users
        self._delivery = delivery
        self._files = files
        self._limiter = rate_limiter
        self._is_known_user = is_known_user
        self._events = event_manager

    # ------------------------------------------------------------------
    def send_message(self, sender: User, payload: dict) -> list[MessageEnvelope]:
        request = self._parse(SendMessageRequest, payload)
        self._enforce_rate_limit(sender)

        body = request.body
        if len(body) > self._settings.max_message_length:
            raise ValidationError(
                f"Le message dépasse la limite de {self._settings.max_message_length} caractères."
            )

        if request.scope == MessageScope.PUBLIC:
            envelope = self._build_envelope(
                sender=sender,
                scope=MessageScope.PUBLIC,
                conversation_id=ConversationIdFactory.public(),
                recipient_ids=[],
                body=body,
                reply_to=request.reply_to,
            )
            self._delivery.publish_public(envelope)
            return [envelope]

        recipients = self._validate_recipients(sender, request.recipient_ids)
        envelopes: list[MessageEnvelope] = []
        for recipient_id in recipients:
            envelope = self._build_envelope(
                sender=sender,
                scope=MessageScope.PRIVATE,
                conversation_id=ConversationIdFactory.private(sender.id, recipient_id),
                recipient_ids=[recipient_id],
                body=body,
                reply_to=request.reply_to,
            )
            self._delivery.submit_private(envelope)
            envelopes.append(envelope)
        return envelopes

    # ------------------------------------------------------------------
    def share_file(self, sender: User, payload: dict) -> list[MessageEnvelope]:
        request = self._parse(ShareFileRequest, payload)
        self._enforce_rate_limit(sender)

        caption = (request.caption or "").strip()
        if len(caption) > self._settings.max_message_length:
            raise ValidationError(
                f"Le message d'accompagnement dépasse {self._settings.max_message_length} caractères."
            )

        stored = self._files.require_owned(request.attachment_id, sender.id)

        if request.scope == MessageScope.PUBLIC:
            online_ids = [user.id for user in self._users.all_users() if user.id != sender.id]
            self._files.register_recipients(stored.attachment_id, online_ids, public=True)
            ref = self._files.build_ref(stored.attachment_id, "public")
            envelope = self._build_envelope(
                sender=sender,
                scope=MessageScope.PUBLIC,
                conversation_id=ConversationIdFactory.public(),
                recipient_ids=[],
                body=caption,
                reply_to=request.reply_to,
                attachment=ref,
            )
            self._delivery.publish_public(envelope)
            return [envelope]

        recipients = self._validate_recipients(sender, request.recipient_ids)
        self._files.register_recipients(stored.attachment_id, recipients)
        envelopes: list[MessageEnvelope] = []
        for recipient_id in recipients:
            ref = self._files.build_ref(stored.attachment_id, recipient_id)
            envelope = self._build_envelope(
                sender=sender,
                scope=MessageScope.PRIVATE,
                conversation_id=ConversationIdFactory.private(sender.id, recipient_id),
                recipient_ids=[recipient_id],
                body=caption,
                reply_to=request.reply_to,
                attachment=ref,
            )
            self._delivery.submit_private(envelope)
            envelopes.append(envelope)
        return envelopes

    # ------------------------------------------------------------------
    def _validate_recipients(self, sender: User, recipient_ids: list[str]) -> list[str]:
        unique: list[str] = []
        for recipient_id in recipient_ids:
            if recipient_id == sender.id:
                continue
            if recipient_id not in unique:
                unique.append(recipient_id)

        if not unique:
            raise ValidationError("Sélectionnez au moins un destinataire différent de vous-même.")
        if len(unique) > self._settings.max_recipients_per_message:
            raise ValidationError(
                f"Vous ne pouvez pas envoyer à plus de {self._settings.max_recipients_per_message} destinataires."
            )

        for recipient_id in unique:
            if self._users.get(recipient_id) is None and not self._is_known_user(recipient_id):
                raise ValidationError(
                    "Destinataire introuvable. Il s'est peut-être déconnecté.",
                    code="recipient_not_found",
                )
        return unique

    def _build_envelope(
        self,
        *,
        sender: User,
        scope: MessageScope,
        conversation_id: str,
        recipient_ids: list[str],
        body: str,
        reply_to,
        attachment=None,
    ) -> MessageEnvelope:
        envelope = MessageEnvelope(
            message_id=f"msg_{uuid.uuid4().hex}",
            conversation_id=conversation_id,
            scope=scope,
            sender_id=sender.id,
            sender_name=sender.display_name,
            recipient_ids=recipient_ids,
            body=body,
            reply_to=reply_to,
            attachment=attachment,
            created_at=datetime.now(timezone.utc),
        )
        if self._events:
            self._events.publish(
                "message.created",
                {
                    "message_id": envelope.message_id,
                    "conversation_id": conversation_id,
                    "scope": scope.value,
                    "sender_id": sender.id,
                    "recipients": recipient_ids,
                },
            )
        return envelope

    def _enforce_rate_limit(self, sender: User) -> None:
        key = f"messages:{sender.id}"
        allowed = self._limiter.allow(
            key,
            limit=self._settings.rate_limit_messages_per_minute,
            window_seconds=60.0,
        )
        if not allowed:
            retry = self._limiter.retry_after(key, window_seconds=60.0)
            raise RateLimitError(
                f"Trop de messages envoyés. Réessayez dans {max(1, int(retry))} seconde(s)."
            )

    @staticmethod
    def _parse(model, payload: dict):
        try:
            return model.model_validate(payload)
        except PydanticValidationError as exc:
            first = exc.errors()[0] if exc.errors() else {}
            message = str(first.get("msg", "Données invalides."))
            message = message.replace("Value error, ", "").replace("Assertion failed, ", "")
            raise ValidationError(message) from exc

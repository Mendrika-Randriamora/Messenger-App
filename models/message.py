"""Message models and validation for every network payload."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from config.constants import MAX_EXCERPT_LENGTH, MAX_REPLY_ID_LENGTH
from models.attachment import AttachmentRef
from models.user import NetworkCapability


class MessageScope(str, Enum):
    PUBLIC = "public"
    PRIVATE = "private"


class DeliveryStatus(str, Enum):
    SENT = "sent"
    DISTRIBUTED = "distributed"
    FAILED = "failed"


class ReplyRef(BaseModel):
    """Reference to the message a user is replying to."""

    message_id: str = Field(min_length=1, max_length=MAX_REPLY_ID_LENGTH)
    author_name: str = Field(min_length=1, max_length=64)
    excerpt: str = Field(min_length=1, max_length=MAX_EXCERPT_LENGTH)

    @field_validator("excerpt")
    @classmethod
    def _clean_excerpt(cls, value: str) -> str:
        return " ".join(value.split())[:MAX_EXCERPT_LENGTH]


class BaseOutgoingRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    client_ref: str = Field(min_length=1, max_length=80)
    scope: MessageScope
    recipient_ids: list[str] = Field(default_factory=list, max_length=500)
    caption: str | None = Field(default=None, max_length=2_000)
    reply_to: ReplyRef | None = None

    @field_validator("client_ref")
    @classmethod
    def _clean_client_ref(cls, value: str) -> str:
        return value.strip()[:80]

    @field_validator("recipient_ids")
    @classmethod
    def _dedupe_recipients(cls, value: list[str]) -> list[str]:
        seen: set[str] = set()
        result: list[str] = []
        for item in value:
            candidate = str(item).strip()
            if candidate and candidate not in seen:
                seen.add(candidate)
                result.append(candidate)
        return result

    @model_validator(mode="after")
    def _check_scope(self) -> "BaseOutgoingRequest":
        if self.scope == MessageScope.PRIVATE and not self.recipient_ids:
            raise ValueError("Un message privé nécessite au moins un destinataire.")
        if self.scope == MessageScope.PUBLIC:
            self.recipient_ids = []
        return self


class SendMessageRequest(BaseOutgoingRequest):
    body: Annotated[str, Field(min_length=1, max_length=100_000)]

    @field_validator("body")
    @classmethod
    def _clean_body(cls, value: str) -> str:
        value = value.replace("\x00", "").strip()
        if not value:
            raise ValueError("Le message est vide.")
        return value

    @model_validator(mode="after")
    def _check_body(self) -> "SendMessageRequest":
        if self.reply_to and self.scope == MessageScope.PRIVATE and not self.recipient_ids:
            raise ValueError("Destinataire manquant.")
        return self


class ShareFileRequest(BaseOutgoingRequest):
    attachment_id: str = Field(min_length=8, max_length=128)


class MessageEnvelope(BaseModel):
    """Message payload delivered to clients."""

    message_id: str
    conversation_id: str
    scope: MessageScope
    sender_id: str
    sender_name: str
    recipient_ids: list[str] = Field(default_factory=list)
    body: str = ""
    reply_to: ReplyRef | None = None
    attachment: AttachmentRef | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    pending: bool = False

    def to_wire(self) -> dict:
        return self.model_dump(mode="json")


class DeliveryUpdate(BaseModel):
    """Per-recipient receipt update sent back to the sender."""

    message_id: str
    conversation_id: str
    recipient_id: str
    status: DeliveryStatus
    queued: bool = False
    error: str | None = None
    at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ServerReady(BaseModel):
    user: "PublicUser"
    users: list["PublicUser"]
    capabilities: list[NetworkCapability]
    server_name: str
    server_capabilities: list[str]
    protocols: dict
    limits: dict


# Re-export to avoid a circular import in type checkers.
from models.user import PublicUser  # noqa: E402  (used by ServerReady)

ServerReady.model_rebuild()

"""Attachment models (temporary files only, never persisted to a database)."""

from __future__ import annotations

import os
from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field


class AttachmentKind(str, Enum):
    IMAGE = "image"
    AUDIO = "audio"
    VIDEO = "video"
    ARCHIVE = "archive"
    DOCUMENT = "document"
    TEXT = "text"
    OTHER = "other"


class TransferAccess(BaseModel):
    """Ephemeral credentials for FTPS/SFTP retrieval of a shared file."""

    protocol: str
    host: str
    port: int
    username: str
    password: str
    remote_path: str
    expires_at: datetime


class AttachmentRef(BaseModel):
    """Attachment description sent inside a message."""

    attachment_id: str
    filename: str
    size: int
    mime_type: str
    kind: AttachmentKind
    sha256: str
    download_url: str
    inline: bool = False
    expires_at: datetime | None = None
    sftp: TransferAccess | None = None
    ftps: TransferAccess | None = None


class AttachmentMeta(BaseModel):
    """Server-side attachment metadata (path is deliberately not exposed)."""

    attachment_id: str
    filename: str
    stored_name: str
    size: int
    mime_type: str
    kind: AttachmentKind
    sha256: str
    uploader_id: str
    created_at: datetime
    expires_at: datetime
    caption: str | None = None

    @property
    def extension(self) -> str:
        return os.path.splitext(self.filename)[1].lower().lstrip(".")

    def to_ref(self, download_url: str, *, inline: bool = False) -> AttachmentRef:
        return AttachmentRef(
            attachment_id=self.attachment_id,
            filename=self.filename,
            size=self.size,
            mime_type=self.mime_type,
            kind=self.kind,
            sha256=self.sha256,
            download_url=download_url,
            inline=inline,
            expires_at=self.expires_at,
        )


class UploadResult(BaseModel):
    attachment: AttachmentRef
    transfer_plan: "object | None" = None

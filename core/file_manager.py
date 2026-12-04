"""Temporary file storage, validation, signed downloads and cleanup.

Files live only under ``storage/tmp`` with random names.  User-provided names
are used for display only and are never used as filesystem paths.  A background
sweeper (started by the server manager) removes expired files, while downloads
are streamed and tracked so a file is deleted once every private recipient has
retrieved it (configurable).
"""

from __future__ import annotations

import hashlib
import logging
import threading
import time
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import BinaryIO

from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from config.constants import FileValidationError, NotFoundError
from config.settings import Settings
from core.event_manager import EventManager
from models.attachment import (
    AttachmentKind,
    AttachmentMeta,
    AttachmentRef,
    TransferAccess,
)
from security.file_validator import is_inline_safe, sanitize_filename, validate_upload

logger = logging.getLogger(__name__)

_UPLOAD_CHUNK = 1024 * 1024
_HEAD_SIZE = 8192


class FileAccessProvider(ABC):
    """FTPS/SFTP account provisioning contract used by the storage layer."""

    protocol: str = "unknown"

    @abstractmethod
    def is_available(self) -> bool: ...

    @abstractmethod
    def provision(
        self,
        *,
        attachment_id: str,
        filename: str,
        source_path: Path,
        owner_id: str,
        recipient_id: str,
        expires_at: datetime,
    ) -> TransferAccess | None: ...

    @abstractmethod
    def revoke(self, attachment_id: str) -> None: ...


@dataclass
class StoredFile:
    attachment_id: str
    filename: str
    stored_name: str
    path: Path
    size: int
    mime_type: str
    kind: AttachmentKind
    sha256: str
    uploader_id: str
    created_at: datetime
    expires_at: datetime
    is_public: bool = False
    recipients: set[str] = field(default_factory=set)
    downloads: dict[str, int] = field(default_factory=dict)
    ready_for_deletion: bool = False
    active_downloads: int = 0

    def to_meta(self) -> AttachmentMeta:
        return AttachmentMeta(
            attachment_id=self.attachment_id,
            filename=self.filename,
            stored_name=self.stored_name,
            size=self.size,
            mime_type=self.mime_type,
            kind=self.kind,
            sha256=self.sha256,
            uploader_id=self.uploader_id,
            created_at=self.created_at,
            expires_at=self.expires_at,
        )

    def is_expired(self, now: datetime | None = None) -> bool:
        now = now or datetime.now(timezone.utc)
        return now >= self.expires_at


class FileManager:
    def __init__(
        self,
        *,
        settings: Settings,
        event_manager: EventManager | None = None,
        access_providers: list[FileAccessProvider] | None = None,
    ) -> None:
        self._settings = settings
        self._events = event_manager
        self._providers = list(access_providers or [])
        self._files: dict[str, StoredFile] = {}
        self._lock = threading.RLock()
        self._serializer = URLSafeTimedSerializer(settings.secret_key, salt="pm-file-download")
        self._temp = settings.temp_path
        self._temp.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Access providers (FTPS/SFTP)
    # ------------------------------------------------------------------
    def add_access_provider(self, provider: FileAccessProvider) -> None:
        self._providers.append(provider)

    def providers(self) -> list[FileAccessProvider]:
        return list(self._providers)

    # ------------------------------------------------------------------
    # Upload
    # ------------------------------------------------------------------
    def save_upload(
        self,
        stream: BinaryIO,
        filename: str,
        uploader_id: str,
        *,
        declared_mime: str | None = None,  # kept for audit; never trusted
    ) -> StoredFile:
        del declared_mime
        safe_name = sanitize_filename(filename)
        attachment_id = f"att_{uuid.uuid4().hex}"
        stored_name = uuid.uuid4().hex
        part_path = self._temp / f"{stored_name}.part"
        final_path = self._temp / f"{stored_name}.bin"

        sha = hashlib.sha256()
        total = 0
        head = b""
        max_bytes = self._settings.max_file_size_bytes

        try:
            with open(part_path, "wb") as handle:
                while True:
                    chunk = stream.read(_UPLOAD_CHUNK)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise FileValidationError(
                            f"Fichier trop volumineux (maximum {self._settings.max_file_size_mb} Mo)."
                        )
                    if len(head) < _HEAD_SIZE:
                        head += chunk[: _HEAD_SIZE - len(head)]
                    sha.update(chunk)
                    handle.write(chunk)

            validated = validate_upload(safe_name, total, head, self._settings)

            with self._lock:
                used = sum(item.size for item in self._files.values())
                if used + total > self._settings.max_total_storage_bytes:
                    raise FileValidationError(
                        "Le quota de stockage temporaire du serveur est atteint. Réessayez plus tard."
                    )

            part_path.replace(final_path)
            now = datetime.now(timezone.utc)
            stored = StoredFile(
                attachment_id=attachment_id,
                filename=validated.filename,
                stored_name=stored_name,
                path=final_path,
                size=total,
                mime_type=validated.mime_type,
                kind=validated.kind,
                sha256=sha.hexdigest(),
                uploader_id=uploader_id,
                created_at=now,
                expires_at=now + timedelta(seconds=self._settings.file_retention_seconds),
            )
            with self._lock:
                self._files[attachment_id] = stored
            if self._events:
                self._events.publish(
                    "file.stored",
                    {"attachment_id": attachment_id, "size": total, "uploader_id": uploader_id},
                )
            logger.info("Stored upload %s (%s, %d bytes)", attachment_id, validated.filename, total)
            return stored
        except Exception:
            for path in (part_path, final_path):
                try:
                    path.unlink(missing_ok=True)
                except OSError:  # pragma: no cover - defensive
                    pass
            raise

    # ------------------------------------------------------------------
    # Lookup
    # ------------------------------------------------------------------
    def get(self, attachment_id: str) -> StoredFile | None:
        with self._lock:
            return self._files.get(attachment_id)

    def require(self, attachment_id: str) -> StoredFile:
        stored = self.get(attachment_id)
        if stored is None:
            raise NotFoundError("Fichier introuvable ou expiré.")
        if stored.is_expired():
            self.delete(attachment_id)
            raise NotFoundError("Fichier expiré.")
        return stored

    def require_owned(self, attachment_id: str, uploader_id: str) -> StoredFile:
        stored = self.require(attachment_id)
        if stored.uploader_id != uploader_id:
            raise NotFoundError("Fichier introuvable.")
        return stored

    # ------------------------------------------------------------------
    # Sharing
    # ------------------------------------------------------------------
    def register_recipients(self, attachment_id: str, recipient_ids: list[str], *, public: bool = False) -> StoredFile:
        stored = self.require(attachment_id)
        with self._lock:
            stored.recipients.update(recipient_ids)
            stored.is_public = stored.is_public or public
            if public:
                stored.ready_for_deletion = False
        return stored

    def build_ref(self, attachment_id: str, recipient_id: str) -> AttachmentRef:
        stored = self.require(attachment_id)
        token = self.create_download_token(attachment_id, recipient_id)
        path = f"/api/files/{attachment_id}/download?token={token}"
        ref = stored.to_meta().to_ref(self._absolute_url(path), inline=is_inline_safe(stored.mime_type, stored.kind))

        if not stored.is_public:
            for provider in self._providers:
                try:
                    if not provider.is_available():
                        continue
                    access = provider.provision(
                        attachment_id=attachment_id,
                        filename=stored.filename,
                        source_path=stored.path,
                        owner_id=stored.uploader_id,
                        recipient_id=recipient_id,
                        expires_at=stored.expires_at,
                    )
                    if access is None:
                        continue
                    if access.protocol == "sftp":
                        ref.sftp = access
                    elif access.protocol in {"ftps", "ftp"}:
                        ref.ftps = access
                except Exception:
                    logger.exception("Could not provision %s access for %s", provider.protocol, attachment_id)
        return ref

    # ------------------------------------------------------------------
    # Signed download tokens
    # ------------------------------------------------------------------
    def create_download_token(self, attachment_id: str, recipient_id: str) -> str:
        return self._serializer.dumps({"fid": attachment_id, "sub": recipient_id})

    def verify_download_token(self, token: str) -> dict | None:
        try:
            data = self._serializer.loads(token, max_age=self._settings.file_retention_seconds + 120)
        except SignatureExpired:
            return None
        except BadSignature:
            return None
        if not isinstance(data, dict) or "fid" not in data or "sub" not in data:
            return None
        return data

    def authorize_download(self, attachment_id: str, recipient_id: str, token: str) -> StoredFile:
        payload = self.verify_download_token(token)
        if payload is None or payload.get("fid") != attachment_id:
            raise NotFoundError("Lien de téléchargement invalide ou expiré.")
        subject = str(payload.get("sub"))
        stored = self.require(attachment_id)
        if recipient_id == stored.uploader_id:
            # The uploader owns the temporary file and may always preview it,
            # even though the token embedded in the recipient envelope was
            # signed for that recipient.
            return stored
        if subject == "public":
            if not stored.is_public:
                raise NotFoundError("Lien de téléchargement invalide.")
        elif subject != recipient_id:
            raise NotFoundError("Lien de téléchargement invalide.")
        elif recipient_id not in stored.recipients and recipient_id != stored.uploader_id:
            raise NotFoundError("Vous n'êtes pas destinataire de ce fichier.")
        return stored

    # ------------------------------------------------------------------
    # Download accounting / lifecycle
    # ------------------------------------------------------------------
    def begin_download(self, stored: StoredFile) -> None:
        with self._lock:
            stored.active_downloads += 1

    def end_download(self, stored: StoredFile, user_id: str, *, completed: bool) -> None:
        with self._lock:
            stored.active_downloads = max(0, stored.active_downloads - 1)
            if not completed:
                return
            stored.downloads[user_id] = stored.downloads.get(user_id, 0) + 1
            if stored.active_downloads == 0 and self._all_downloaded(stored):
                stored.ready_for_deletion = True

    def mark_downloaded(self, attachment_id: str, user_id: str) -> None:
        stored = self.get(attachment_id)
        if stored is None:
            return
        with self._lock:
            stored.downloads[user_id] = stored.downloads.get(user_id, 0) + 1
            if self._all_downloaded(stored):
                stored.ready_for_deletion = True

    def _all_downloaded(self, stored: StoredFile) -> bool:
        if not self._settings.delete_after_download:
            return False
        if stored.is_public or not stored.recipients:
            return False
        if stored.uploader_id in stored.recipients and len(stored.recipients) == 1:
            return False
        return stored.recipients.issubset(set(stored.downloads))

    def delete(self, attachment_id: str) -> bool:
        with self._lock:
            stored = self._files.pop(attachment_id, None)
        if stored is None:
            return False
        try:
            stored.path.unlink(missing_ok=True)
        except OSError:
            logger.exception("Could not delete temporary file %s", stored.path)
        for provider in self._providers:
            try:
                provider.revoke(attachment_id)
            except Exception:
                logger.exception("Could not revoke transfer access for %s", attachment_id)
        if self._events:
            self._events.publish("file.deleted", {"attachment_id": attachment_id})
        return True

    def cleanup(self, now: datetime | None = None) -> dict[str, int]:
        now = now or datetime.now(timezone.utc)
        with self._lock:
            candidates = [
                attachment_id
                for attachment_id, stored in self._files.items()
                if stored.is_expired(now)
                or (stored.ready_for_deletion and stored.active_downloads == 0)
            ]
        deleted = 0
        for attachment_id in candidates:
            stored = self.get(attachment_id)
            if stored is None:
                continue
            if stored.active_downloads > 0:
                continue
            if self.delete(attachment_id):
                deleted += 1
        if deleted:
            logger.info("Cleaned up %d temporary file(s)", deleted)
        return {"deleted": deleted, "remaining": len(self._files)}

    # ------------------------------------------------------------------
    def stats(self) -> dict:
        with self._lock:
            files = list(self._files.values())
        return {
            "files": len(files),
            "bytes": sum(item.size for item in files),
            "max_bytes": self._settings.max_total_storage_bytes,
            "max_file_bytes": self._settings.max_file_size_bytes,
        }

    def _absolute_url(self, path: str) -> str:
        base = self._settings.public_base_url.strip().rstrip("/")
        return f"{base}{path}" if base else path

    def retention_seconds(self) -> int:
        return self._settings.file_retention_seconds

    def now(self) -> datetime:
        return datetime.now(timezone.utc)

    def wait_time(self) -> float:  # pragma: no cover - utility for scripts
        return max(0.0, min(1.0, self._settings.file_retention_seconds / 10))

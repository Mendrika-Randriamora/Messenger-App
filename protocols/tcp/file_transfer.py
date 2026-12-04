"""Chunked, resumable and integrity-checked TCP file transfer."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import socket
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from config.settings import Settings
from protocols.tcp.frame import (
    Frame,
    FrameType,
    TcpProtocolError,
    TransferCancelled,
    new_transfer_id,
    normalize_transfer_id,
    read_frame,
    write_frame,
)
from security.file_validator import FileValidationError, sanitize_filename, validate_upload

logger = logging.getLogger(__name__)

ProgressCallback = Callable[[int, int], None]


@dataclass
class TransferResult:
    ok: bool
    transfer_id: str
    bytes_transferred: int = 0
    sha256: str = ""
    saved_path: Path | None = None
    resumed: bool = False
    cancelled: bool = False
    error: str | None = None
    metadata: dict = field(default_factory=dict)


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _safe_destination(directory: Path, filename: str) -> Path:
    safe = sanitize_filename(filename)
    directory.mkdir(parents=True, exist_ok=True)
    candidate = directory / safe
    if not candidate.resolve().is_relative_to(directory.resolve()):
        raise FileValidationError("Chemin de destination invalide.")
    if not candidate.exists():
        return candidate
    stem = candidate.stem
    suffix = candidate.suffix
    counter = 2
    while True:
        alternative = directory / f"{stem} ({counter}){suffix}"
        if not alternative.exists():
            return alternative
        counter += 1


class TcpFileTransfer:
    """Sender and receiver implementations of the PMT1 protocol."""

    def __init__(self, settings: Settings, *, chunk_size: int | None = None) -> None:
        self.settings = settings
        self.chunk_size = chunk_size or settings.tcp_chunk_size

    # ------------------------------------------------------------------
    # Sender
    # ------------------------------------------------------------------
    def send(
        self,
        sock: socket.socket,
        path: Path,
        *,
        sender_name: str,
        transfer_id: str | None = None,
        on_progress: ProgressCallback | None = None,
        cancel_event: threading.Event | None = None,
        metadata: dict | None = None,
    ) -> TransferResult:
        path = Path(path)
        if not path.is_file():
            return TransferResult(False, normalize_transfer_id(transfer_id), error="Fichier introuvable.")
        size = path.stat().st_size
        if size <= 0:
            return TransferResult(False, normalize_transfer_id(transfer_id), error="Fichier vide.")
        if size > self.settings.max_file_size_bytes:
            return TransferResult(
                False,
                normalize_transfer_id(transfer_id),
                error=f"Fichier trop volumineux (max {self.settings.max_file_size_mb} Mo).",
            )

        tid = normalize_transfer_id(transfer_id)
        digest = _file_sha256(path)
        hello = {
            "filename": path.name,
            "size": size,
            "sha256": digest,
            "sender": sender_name,
            "chunk_size": self.chunk_size,
            "meta": metadata or {},
        }
        write_frame(sock, Frame.json(FrameType.HELLO, tid, hello))

        ack_frame = read_frame(sock)
        if ack_frame.frame_type in {FrameType.RESULT, FrameType.ERROR}:
            try:
                reason = str(ack_frame.json_payload().get("error") or "Transfert refusé.")
            except TcpProtocolError:
                reason = "Transfert refusé par le destinataire."
            return TransferResult(False, tid, error=reason)
        if ack_frame.frame_type != FrameType.HELLO_ACK:
            return TransferResult(False, tid, error="Réponse d'acceptation invalide.")
        ack = ack_frame.json_payload()
        if not ack.get("accepted"):
            return TransferResult(False, tid, error=str(ack.get("reason") or "Transfert refusé."))
        offset = int(ack.get("offset") or 0)
        if offset < 0 or offset > size:
            return TransferResult(False, tid, error="Décalage de reprise invalide.")

        transferred = offset
        sequence = 0
        resumed = offset > 0
        if on_progress:
            on_progress(transferred, size)

        try:
            with open(path, "rb") as handle:
                handle.seek(offset)
                while True:
                    if cancel_event is not None and cancel_event.is_set():
                        write_frame(sock, Frame.json(FrameType.CANCEL, tid, {"reason": "cancelled"}))
                        return TransferResult(False, tid, transferred, digest, cancelled=True, error="Transfert annulé.")
                    chunk = handle.read(self.chunk_size)
                    if not chunk:
                        break
                    write_frame(
                        sock,
                        Frame(FrameType.CHUNK, tid, sequence=sequence, payload=chunk),
                    )
                    sequence += 1
                    transferred += len(chunk)
                    if on_progress:
                        on_progress(transferred, size)

            write_frame(
                sock,
                Frame.json(
                    FrameType.COMPLETE,
                    tid,
                    {"sha256": digest, "size": size, "chunks": sequence},
                ),
            )

            while True:
                frame = read_frame(sock)
                if frame.frame_type == FrameType.CHUNK_ACK:
                    continue
                if frame.frame_type == FrameType.RESULT:
                    result = frame.json_payload()
                    if result.get("ok"):
                        return TransferResult(
                            True,
                            tid,
                            bytes_transferred=size,
                            sha256=digest,
                            resumed=resumed,
                            metadata=metadata or {},
                        )
                    return TransferResult(
                        False,
                        tid,
                        transferred,
                        digest,
                        resumed=resumed,
                        error=str(result.get("error") or "Transfert refusé par le destinataire."),
                    )
                if frame.frame_type == FrameType.ERROR:
                    return TransferResult(
                        False, tid, transferred, digest, resumed=resumed, error="Erreur du destinataire."
                    )
                raise TcpProtocolError(f"Unexpected frame {frame.frame_type}")

        except (ConnectionError, socket.timeout, OSError) as exc:
            logger.warning("TCP send interrupted for %s: %s", tid, exc)
            return TransferResult(
                False,
                tid,
                transferred,
                digest,
                resumed=resumed,
                error="Connexion interrompue. Le transfert peut être repris avec le même identifiant.",
            )

    # ------------------------------------------------------------------
    # Receiver
    # ------------------------------------------------------------------
    def receive(
        self,
        sock: socket.socket,
        *,
        destination: Path,
        default_sender: str = "inconnu",
        on_progress: ProgressCallback | None = None,
        cancel_event: threading.Event | None = None,
    ) -> TransferResult:
        destination = Path(destination)
        destination.mkdir(parents=True, exist_ok=True)
        transfer_id = "0" * 16
        try:
            first = read_frame(sock)
            transfer_id = first.transfer_id
            if first.frame_type == FrameType.CANCEL:
                return TransferResult(False, transfer_id, cancelled=True, error="Transfert annulé.")
            if first.frame_type != FrameType.HELLO:
                raise TcpProtocolError("Expected HELLO frame")

            hello = first.json_payload()
            filename = sanitize_filename(str(hello.get("filename", "")))
            size = int(hello.get("size") or 0)
            sha256 = str(hello.get("sha256") or "").lower()
            sender = str(hello.get("sender") or default_sender)[:64]
            raw_meta = hello.get("meta")
            metadata: dict = {}
            if isinstance(raw_meta, dict) and len(raw_meta) <= 32:
                for key, value in raw_meta.items():
                    if isinstance(key, str) and len(key) <= 64:
                        text = str(value)
                        if len(text) <= 512:
                            metadata[key] = text

            if size <= 0 or size > self.settings.max_file_size_bytes:
                return self._reject(sock, transfer_id, "Taille de fichier refusée.")
            if len(sha256) != 64 or any(char not in "0123456789abcdef" for char in sha256):
                return self._reject(sock, transfer_id, "Empreinte SHA-256 invalide.")

            part_path = destination / f".pm-{transfer_id}.part"
            meta_path = destination / f".pm-{transfer_id}.json"
            offset = self._resume_offset(part_path, meta_path, filename, size, sha256)
            resumed = offset > 0

            write_frame(
                sock,
                Frame.json(
                    FrameType.HELLO_ACK,
                    transfer_id,
                    {"accepted": True, "offset": offset, "filename": filename},
                ),
            )
            self._write_meta(meta_path, filename, size, sha256, sender)
            if on_progress:
                on_progress(offset, size)

            mode = "ab" if resumed else "wb"
            received = offset
            expected_sequence = 0
            with open(part_path, mode) as handle:
                while True:
                    if cancel_event is not None and cancel_event.is_set():
                        handle.close()
                        self._discard(part_path, meta_path)
                        write_frame(sock, Frame.json(FrameType.RESULT, transfer_id, {"ok": False, "error": "annulé"}))
                        return TransferResult(False, transfer_id, received, cancelled=True, error="Transfert annulé.", metadata=metadata)
                    frame = read_frame(sock)
                    if frame.frame_type == FrameType.CHUNK:
                        if frame.sequence < expected_sequence:
                            continue  # duplicated frame after a resumed connection
                        handle.write(frame.payload)
                        received += len(frame.payload)
                        expected_sequence = frame.sequence + 1
                        if received > size:
                            raise TcpProtocolError("Received more bytes than declared")
                        if on_progress:
                            on_progress(received, size)
                        if expected_sequence % 32 == 0:
                            write_frame(
                                sock,
                                Frame.json(FrameType.CHUNK_ACK, transfer_id, {"received": received}),
                            )
                        continue
                    if frame.frame_type == FrameType.COMPLETE:
                        break
                    if frame.frame_type == FrameType.CANCEL:
                        handle.close()
                        self._discard(part_path, meta_path)
                        return TransferResult(False, transfer_id, received, cancelled=True, error="Transfert annulé par l'expéditeur.", metadata=metadata)
                    if frame.frame_type == FrameType.ERROR:
                        handle.close()
                        self._discard(part_path, meta_path)
                        return TransferResult(False, transfer_id, received, error="Erreur de l'expéditeur.")
                    raise TcpProtocolError(f"Unexpected frame {frame.frame_type}")

            if received != size:
                self._write_meta(meta_path, filename, size, sha256, sender)
                write_frame(
                    sock,
                    Frame.json(
                        FrameType.RESULT,
                        transfer_id,
                        {"ok": False, "error": f"Transfert incomplet ({received}/{size})."},
                    ),
                )
                return TransferResult(False, transfer_id, received, resumed=resumed, error="Transfert incomplet.")

            actual = _file_sha256(part_path)
            if actual != sha256:
                self._discard(part_path, meta_path)
                write_frame(
                    sock,
                    Frame.json(
                        FrameType.RESULT,
                        transfer_id,
                        {"ok": False, "error": "Échec de la vérification SHA-256."},
                    ),
                )
                return TransferResult(False, transfer_id, received, error="Intégrité du fichier invalide.")

            with open(part_path, "rb") as handle:
                head = handle.read(8192)
            try:
                validated = validate_upload(filename, received, head, self.settings)
            except FileValidationError as exc:
                self._discard(part_path, meta_path)
                write_frame(
                    sock,
                    Frame.json(FrameType.RESULT, transfer_id, {"ok": False, "error": str(exc)}),
                )
                return TransferResult(False, transfer_id, received, error=str(exc))

            final_path = _safe_destination(destination, validated.filename)
            os.replace(part_path, final_path)
            meta_path.unlink(missing_ok=True)
            write_frame(
                sock,
                Frame.json(
                    FrameType.RESULT,
                    transfer_id,
                    {"ok": True, "received": received, "sha256": actual, "filename": final_path.name},
                ),
            )
            logger.info(
                "TCP transfer %s completed: %s (%d bytes, resumed=%s)",
                transfer_id,
                final_path.name,
                received,
                resumed,
            )
            return TransferResult(
                True,
                transfer_id,
                bytes_transferred=received,
                sha256=actual,
                saved_path=final_path,
                resumed=resumed,
                metadata=metadata,
            )
        except (ConnectionError, socket.timeout, OSError, TcpProtocolError, json.JSONDecodeError) as exc:
            logger.warning("TCP receive interrupted for %s: %s", transfer_id, exc)
            return TransferResult(False, transfer_id, error=f"Transfert interrompu : {exc}")

    # ------------------------------------------------------------------
    def _resume_offset(
        self, part_path: Path, meta_path: Path, filename: str, size: int, sha256: str
    ) -> int:
        if not part_path.exists() or not meta_path.exists():
            return 0
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return 0
        if (
            meta.get("filename") != filename
            or int(meta.get("size") or 0) != size
            or meta.get("sha256") != sha256
        ):
            return 0
        offset = part_path.stat().st_size
        return offset if 0 < offset < size else 0

    def _write_meta(self, meta_path: Path, filename: str, size: int, sha256: str, sender: str) -> None:
        try:
            meta_path.write_text(
                json.dumps(
                    {
                        "filename": filename,
                        "size": size,
                        "sha256": sha256,
                        "sender": sender,
                        "updated_at": time.time(),
                    }
                ),
                encoding="utf-8",
            )
        except OSError:
            logger.debug("Could not write resume metadata", exc_info=True)

    @staticmethod
    def _discard(*paths: Path) -> None:
        for path in paths:
            try:
                path.unlink(missing_ok=True)
            except OSError:  # pragma: no cover - Windows locking edge case
                logger.debug("Could not remove %s", path)

    def _reject(self, sock: socket.socket, transfer_id: str, reason: str) -> TransferResult:
        try:
            write_frame(sock, Frame.json(FrameType.RESULT, transfer_id, {"ok": False, "error": reason}))
        except OSError:
            pass
        return TransferResult(False, transfer_id, error=reason)


def connect_with_timeout(host: str, port: int, timeout: float) -> socket.socket:
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    return sock


def new_hex_id() -> str:
    return uuid.uuid4().hex[:16]

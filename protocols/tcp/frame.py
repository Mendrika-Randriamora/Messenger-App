"""Documented binary framing for direct TCP file transfers.

Frame layout (network byte order, big endian):

    offset  size  field
    0       4     magic          b"PMT1"
    4       1     version        1
    5       1     frame type     see FrameType
    6       2     flags          reserved, 0
    8       4     payload length uint32
    12      16    transfer id    16 ASCII hex characters
    28      8     sequence       uint64 (chunk index, 0 for control frames)
    36      N     payload

Control payloads are UTF-8 JSON.  CHUNK payloads are raw file bytes.
"""

from __future__ import annotations

import json
import socket
import struct
from dataclasses import dataclass
from enum import IntEnum
from typing import Any

MAGIC = b"PMT1"
VERSION = 1
HEADER = struct.Struct("!4sBBHI16sQ")
HEADER_SIZE = HEADER.size
TRANSFER_ID_SIZE = 16
MAX_CONTROL_PAYLOAD = 1 * 1024 * 1024
MAX_CHUNK_PAYLOAD = 8 * 1024 * 1024


class FrameType(IntEnum):
    HELLO = 1
    HELLO_ACK = 2
    CHUNK = 3
    CHUNK_ACK = 4
    COMPLETE = 5
    RESULT = 6
    CANCEL = 7
    ERROR = 8


class TcpProtocolError(Exception):
    """Framing or protocol violation."""


class TransferCancelled(Exception):
    """Local cancellation requested."""


@dataclass(frozen=True)
class Frame:
    frame_type: FrameType
    transfer_id: str
    sequence: int = 0
    payload: bytes = b""
    flags: int = 0

    def encode(self) -> bytes:
        payload = self.payload
        if len(payload) > MAX_CHUNK_PAYLOAD:
            raise TcpProtocolError("Frame payload too large")
        transfer_bytes = self.transfer_id.encode("ascii", "replace")[:TRANSFER_ID_SIZE].ljust(
            TRANSFER_ID_SIZE, b"0"
        )
        header = HEADER.pack(
            MAGIC,
            VERSION,
            int(self.frame_type),
            self.flags,
            len(payload),
            transfer_bytes,
            self.sequence,
        )
        return header + payload

    @classmethod
    def json(
        cls,
        frame_type: FrameType,
        transfer_id: str,
        payload: dict[str, Any],
        *,
        sequence: int = 0,
    ) -> "Frame":
        return cls(
            frame_type=frame_type,
            transfer_id=transfer_id,
            sequence=sequence,
            payload=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        )

    def json_payload(self) -> dict[str, Any]:
        try:
            data = json.loads(self.payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise TcpProtocolError("Invalid JSON control payload") from exc
        if not isinstance(data, dict):
            raise TcpProtocolError("Control payload must be a JSON object")
        return data


def recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        try:
            chunk = sock.recv(remaining)
        except socket.timeout as exc:
            raise TcpProtocolError("Timed out while waiting for data") from exc
        if not chunk:
            raise ConnectionError("Peer closed the connection")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_frame(sock: socket.socket) -> Frame:
    header = recv_exact(sock, HEADER_SIZE)
    magic, version, frame_type, flags, payload_length, transfer_raw, sequence = HEADER.unpack(header)
    if magic != MAGIC:
        raise TcpProtocolError("Invalid magic number")
    if version != VERSION:
        raise TcpProtocolError(f"Unsupported protocol version {version}")
    if payload_length > MAX_CHUNK_PAYLOAD:
        raise TcpProtocolError("Declared payload length exceeds limit")
    try:
        kind = FrameType(frame_type)
    except ValueError as exc:
        raise TcpProtocolError(f"Unknown frame type {frame_type}") from exc
    if kind not in {FrameType.CHUNK} and payload_length > MAX_CONTROL_PAYLOAD:
        raise TcpProtocolError("Control frame payload too large")
    transfer_id = transfer_raw.decode("ascii", "replace")
    payload = recv_exact(sock, payload_length) if payload_length else b""
    return Frame(kind, transfer_id, sequence=sequence, payload=payload, flags=flags)


def write_frame(sock: socket.socket, frame: Frame) -> None:
    sock.sendall(frame.encode())


def new_transfer_id() -> str:
    import uuid

    return uuid.uuid4().hex[:TRANSFER_ID_SIZE]


def normalize_transfer_id(value: str | None) -> str:
    if not value:
        return new_transfer_id()
    cleaned = "".join(char for char in str(value) if char in "0123456789abcdefABCDEF")
    return cleaned.lower()[:TRANSFER_ID_SIZE].ljust(TRANSFER_ID_SIZE, "0")

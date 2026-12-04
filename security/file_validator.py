"""File name sanitisation and real-content validation.

Security goals:
* never trust the browser supplied name or content type;
* reject executable/script content regardless of its extension;
* refuse mismatches between the announced extension and the actual bytes;
* guarantee that only raster images are served inline (SVG is always a
  download), which neutralises stored-XSS attempts.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path

from config.constants import MAX_FILENAME_LENGTH
from config.settings import Settings
from config.constants import FileValidationError
from models.attachment import AttachmentKind

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_WINDOWS_RESERVED = {
    "con",
    "prn",
    "aux",
    "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
}

# Extensions that are never accepted, even inside an archive-style name.
DANGEROUS_EXTENSIONS = {
    "exe", "com", "scr", "pif", "msi", "msp", "cpl", "dll", "sys", "drv",
    "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "wsf", "wsh", "hta", "lnk",
    "jar", "class", "sh", "bash", "zsh", "fish", "py", "pyc", "pyo", "rb",
    "pl", "php", "phtml", "asp", "aspx", "jsp", "jspx", "cgi", "apk", "dmg",
    "app", "deb", "rpm", "wasm", "html", "htm", "xhtml", "shtml", "svgz",
}

# Extension -> canonical MIME type.
MIME_BY_EXTENSION: dict[str, str] = {
    "pdf": "application/pdf",
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "gif": "image/gif",
    "webp": "image/webp",
    "svg": "image/svg+xml",
    "bmp": "image/bmp",
    "ico": "image/x-icon",
    "tif": "image/tiff",
    "tiff": "image/tiff",
    "heic": "image/heic",
    "mp3": "audio/mpeg",
    "wav": "audio/wav",
    "ogg": "audio/ogg",
    "oga": "audio/ogg",
    "opus": "audio/opus",
    "flac": "audio/flac",
    "m4a": "audio/mp4",
    "aac": "audio/aac",
    "mp4": "video/mp4",
    "avi": "video/x-msvideo",
    "mkv": "video/x-matroska",
    "webm": "video/webm",
    "mov": "video/quicktime",
    "zip": "application/zip",
    "rar": "application/vnd.rar",
    "7z": "application/x-7z-compressed",
    "tar": "application/x-tar",
    "gz": "application/gzip",
    "txt": "text/plain",
    "log": "text/plain",
    "csv": "text/csv",
    "md": "text/markdown",
    "json": "application/json",
    "xml": "application/xml",
    "yaml": "application/yaml",
    "yml": "application/yaml",
    "rtf": "application/rtf",
    "doc": "application/msword",
    "xls": "application/vnd.ms-excel",
    "ppt": "application/vnd.ms-powerpoint",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "odt": "application/vnd.oasis.opendocument.text",
    "ods": "application/vnd.oasis.opendocument.spreadsheet",
    "odp": "application/vnd.oasis.opendocument.presentation",
    "epub": "application/epub+zip",
}

IMAGE_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp", "svg", "bmp", "ico", "tif", "tiff", "heic"}
AUDIO_EXTENSIONS = {"mp3", "wav", "ogg", "oga", "opus", "flac", "m4a", "aac"}
VIDEO_EXTENSIONS = {"mp4", "avi", "mkv", "webm", "mov"}
ARCHIVE_EXTENSIONS = {"zip", "rar", "7z", "tar", "gz"}
TEXT_EXTENSIONS = {"txt", "log", "csv", "md", "json", "xml", "yaml", "yml"}

_INLINE_SAFE_MIMES = {
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
    "image/bmp",
    "audio/mpeg",
    "audio/wav",
    "audio/ogg",
    "audio/opus",
    "audio/flac",
    "audio/mp4",
    "audio/aac",
    "video/mp4",
    "video/webm",
    "video/ogg",
}

# Extension -> accepted "families" detected from magic bytes.
EXPECTED_FAMILIES: dict[str, set[str]] = {
    "pdf": {"pdf"},
    "png": {"png"},
    "jpg": {"jpeg"},
    "jpeg": {"jpeg"},
    "gif": {"gif"},
    "webp": {"webp"},
    "svg": {"svg", "text"},
    "bmp": {"bmp"},
    "ico": {"ico"},
    "tif": {"tiff"},
    "tiff": {"tiff"},
    "heic": {"heic"},
    "mp3": {"mp3"},
    "wav": {"wav"},
    "ogg": {"ogg"},
    "oga": {"ogg"},
    "opus": {"ogg"},
    "flac": {"flac"},
    "m4a": {"mp4"},
    "aac": {"aac"},
    "mp4": {"mp4"},
    "mov": {"mp4"},
    "avi": {"avi"},
    "mkv": {"matroska"},
    "webm": {"matroska"},
    "zip": {"zip"},
    "rar": {"rar"},
    "7z": {"7z"},
    "gz": {"gzip"},
    "docx": {"zip"},
    "xlsx": {"zip"},
    "pptx": {"zip"},
    "odt": {"zip"},
    "ods": {"zip"},
    "odp": {"zip"},
    "epub": {"zip"},
    "doc": {"ole"},
    "xls": {"ole"},
    "ppt": {"ole"},
}

_FAMILY_LABEL = {
    "elf": "exécutable ELF",
    "pe": "exécutable Windows",
    "macho": "exécutable macOS",
    "java": "bytecode Java",
    "wasm": "module WebAssembly",
    "script": "script exécutable",
    "html": "document HTML",
}


@dataclass(frozen=True)
class ValidatedFile:
    filename: str
    extension: str
    mime_type: str
    kind: AttachmentKind
    detected_family: str | None

    @property
    def inline_safe(self) -> bool:
        return self.mime_type in _INLINE_SAFE_MIMES


def sanitize_filename(raw_name: str) -> str:
    """Strip any path component and dangerous characters from a file name."""
    if raw_name is None:
        raise FileValidationError("Nom de fichier manquant.")

    # Both separators: a Windows client may send "C:\\tmp\\evil.txt".
    candidate = str(raw_name).replace("\\", "/").split("/")[-1]
    candidate = unicodedata.normalize("NFC", candidate)
    candidate = _CONTROL_CHARS.sub("", candidate).strip().strip(".")
    candidate = " ".join(candidate.split())

    if not candidate or candidate in {".", ".."}:
        raise FileValidationError("Nom de fichier invalide.")

    stem = Path(candidate).stem
    if stem.lower() in _WINDOWS_RESERVED:
        candidate = f"_{candidate}"

    if len(candidate) > MAX_FILENAME_LENGTH:
        extension = Path(candidate).suffix
        keep = MAX_FILENAME_LENGTH - len(extension)
        candidate = candidate[:keep] + extension

    if not candidate:
        raise FileValidationError("Nom de fichier invalide après nettoyage.")
    return candidate


def extension_of(filename: str) -> str:
    return Path(filename).suffix.lower().lstrip(".")


def detect_magic(head: bytes) -> tuple[str | None, str | None]:
    """Return ``(mime, family)`` derived from the first bytes of a file.

    ``None`` means "no known signature" (plain text, CSV, ...).
    """
    data = head[:8192]
    if not data:
        return None, None

    # --- Executables and scripts (always rejected) ---------------------
    if data.startswith(b"\x7fELF"):
        return "application/x-elf", "elf"
    if data.startswith(b"MZ"):
        return "application/x-msdownload", "pe"
    if data.startswith(b"\xfe\xed\xfa\xce") or data.startswith(b"\xce\xfa\xed\xfe") or data.startswith(
        b"\xfe\xed\xfa\xcf"
    ) or data.startswith(b"\xcf\xfa\xed\xfe"):
        return "application/x-mach-binary", "macho"
    if data.startswith(b"\x00asm"):
        return "application/wasm", "wasm"
    if data.startswith(b"#!"):
        return "text/x-script", "script"
    if data.startswith(b"\xca\xfe\xba\xbe"):
        return "application/java-vm", "java"

    stripped = data.lstrip().lower()
    if stripped.startswith(b"<!doctype html") or stripped.startswith(b"<html") or stripped.startswith(b"<head"):
        return "text/html", "html"
    if stripped.startswith(b"<svg") or (stripped.startswith(b"<?xml") and b"<svg" in stripped):
        return "image/svg+xml", "svg"

    # --- Documents ------------------------------------------------------
    if data.startswith(b"%PDF-"):
        return "application/pdf", "pdf"
    if data.startswith(b"PK\x03\x04") or data.startswith(b"PK\x05\x06") or data.startswith(b"PK\x07\x08"):
        return "application/zip", "zip"
    if data.startswith(b"Rar!\x1a\x07\x00") or data.startswith(b"Rar!\x1a\x07\x01\x00"):
        return "application/vnd.rar", "rar"
    if data.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "application/x-7z-compressed", "7z"
    if data.startswith(b"\x1f\x8b\x08"):
        return "application/gzip", "gzip"
    if data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "application/x-ole-storage", "ole"

    # --- Images ---------------------------------------------------------
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png", "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg", "jpeg"
    if data.startswith(b"GIF87a") or data.startswith(b"GIF89a"):
        return "image/gif", "gif"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp", "webp"
    if data.startswith(b"BM"):
        return "image/bmp", "bmp"
    if data.startswith(b"\x00\x00\x01\x00"):
        return "image/x-icon", "ico"
    if data.startswith(b"II*\x00") or data.startswith(b"MM\x00*"):
        return "image/tiff", "tiff"

    # --- Audio / video --------------------------------------------------
    if data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        return "audio/wav", "wav"
    if data[:4] == b"RIFF" and data[8:12] == b"AVI ":
        return "video/x-msvideo", "avi"
    if data.startswith(b"OggS"):
        return "application/ogg", "ogg"
    if data.startswith(b"fLaC"):
        return "audio/flac", "flac"
    if data.startswith(b"ID3"):
        return "audio/mpeg", "mp3"
    if len(data) >= 2 and data[0] == 0xFF and data[1] in {0xFB, 0xF3, 0xF2, 0xF4, 0xFA}:
        return "audio/mpeg", "mp3"
    if data.startswith(b"\x1a\x45\xdf\xa3"):
        return "video/x-matroska", "matroska"
    if data[4:8] == b"ftyp":
        brand = data[8:12].lower()
        if brand in {b"heic", b"heix", b"mif1", b"msf1"}:
            return "image/heic", "heic"
        if brand in {b"m4a ", b"m4b ", b"f4a "}:
            return "audio/mp4", "mp4"
        return "video/mp4", "mp4"
    if data.startswith(b"ADTS") or (len(data) >= 2 and data[0] == 0xFF and (data[1] & 0xF0) == 0xF0):
        return "audio/aac", "aac"

    return None, None


def classify_kind(extension: str, mime_type: str) -> AttachmentKind:
    if extension in IMAGE_EXTENSIONS or mime_type.startswith("image/"):
        return AttachmentKind.IMAGE
    if extension in AUDIO_EXTENSIONS or mime_type.startswith("audio/"):
        return AttachmentKind.AUDIO
    if extension in VIDEO_EXTENSIONS or mime_type.startswith("video/"):
        return AttachmentKind.VIDEO
    if extension in ARCHIVE_EXTENSIONS:
        return AttachmentKind.ARCHIVE
    if extension in TEXT_EXTENSIONS or mime_type.startswith("text/"):
        return AttachmentKind.TEXT
    if extension in {"docx", "xlsx", "pptx", "pdf", "doc", "xls", "ppt", "odt", "ods", "odp", "rtf", "epub"}:
        return AttachmentKind.DOCUMENT
    return AttachmentKind.OTHER


def validate_upload(filename: str, size: int, head: bytes, settings: Settings) -> ValidatedFile:
    """Validate size, name and real content of an upload."""
    safe_name = sanitize_filename(filename)
    extension = extension_of(safe_name)

    if size <= 0:
        raise FileValidationError("Le fichier est vide.")
    if size > settings.max_file_size_bytes:
        raise FileValidationError(
            f"Fichier trop volumineux (maximum {settings.max_file_size_mb} Mo)."
        )
    if not extension:
        raise FileValidationError("Le fichier doit avoir une extension.")

    blocked = DANGEROUS_EXTENSIONS | settings.extra_blocked_extensions
    if extension in blocked:
        raise FileValidationError(f"L'extension .{extension} n'est pas autorisée pour des raisons de sécurité.")

    mime, family = detect_magic(head)

    # Executable / active content is rejected no matter the extension.
    if family in _FAMILY_LABEL:
        raise FileValidationError(
            f"Contenu interdit : {_FAMILY_LABEL[family]} détecté (extension .{extension})."
        )
    if mime == "text/html":
        raise FileValidationError("Les fichiers HTML sont interdits (risque d'injection).")

    expected = EXPECTED_FAMILIES.get(extension)
    if expected and family is not None and family not in expected:
        raise FileValidationError(
            f"Le contenu réel du fichier ne correspond pas à l'extension .{extension}."
        )
    if expected and family is None:
        raise FileValidationError(
            f"Le contenu du fichier n'est pas un .{extension} valide."
        )

    final_mime = MIME_BY_EXTENSION.get(extension) or mime or "application/octet-stream"
    if extension in {"txt", "csv", "md", "json", "xml", "yaml", "yml", "log"} and mime is None:
        final_mime = MIME_BY_EXTENSION.get(extension, "text/plain")

    kind = classify_kind(extension, final_mime)
    return ValidatedFile(
        filename=safe_name,
        extension=extension,
        mime_type=final_mime,
        kind=kind,
        detected_family=family,
    )


def is_inline_safe(mime_type: str, kind: AttachmentKind) -> bool:
    if kind not in {AttachmentKind.IMAGE, AttachmentKind.AUDIO, AttachmentKind.VIDEO}:
        return False
    return mime_type in _INLINE_SAFE_MIMES

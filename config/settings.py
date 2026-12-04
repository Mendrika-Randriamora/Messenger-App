"""Application configuration.

All runtime configuration is loaded from environment variables and/or a `.env`
file.  Nothing secret is hard-coded: when ``SECRET_KEY`` is not provided the
application generates an ephemeral key and warns the operator (sessions are
invalidated on restart, which is acceptable for an in-memory messenger).
"""

from __future__ import annotations

import secrets
from functools import lru_cache
from pathlib import Path
from typing import Any

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[1]


class Settings(BaseSettings):
    """Typed, validated application settings."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
        env_ignore_empty=True,
    )

    # --- Application -------------------------------------------------------
    app_name: str = "Python Messenger"
    environment: str = "development"
    debug: bool = False
    host: str = "0.0.0.0"
    port: int = Field(default=8080, ge=0, le=65535)
    secret_key: str = ""
    public_base_url: str = ""
    allowed_origins: str = ""
    trust_proxy_headers: bool = False
    cookie_secure: bool = False

    # --- Logging -----------------------------------------------------------
    log_level: str = "INFO"
    log_dir: str = "logs"
    log_file: str = "messenger.log"

    # --- Sessions ----------------------------------------------------------
    session_ttl_seconds: int = Field(default=43_200, ge=60)

    # --- Messaging limits --------------------------------------------------
    max_message_length: int = Field(default=8_000, ge=1, le=1_000_000)
    max_recipients_per_message: int = Field(default=50, ge=1, le=500)
    max_username_length: int = Field(default=32, ge=2, le=64)
    rate_limit_messages_per_minute: int = Field(default=120, ge=1)
    rate_limit_logins_per_minute: int = Field(default=20, ge=1)
    rate_limit_socket_events_per_10s: int = Field(default=80, ge=1)
    max_connections_per_ip: int = Field(default=20, ge=1)
    rate_limit_commands_per_window: int = Field(default=1, ge=1)
    rate_limit_commands_window_seconds: float = Field(default=2.0, gt=0)

    # --- Offline (RAM) queue ----------------------------------------------
    pending_ttl_seconds: int = Field(default=86_400, ge=1)
    pending_max_per_user: int = Field(default=200, ge=1)
    pending_max_bytes_per_user: int = Field(default=5_000_000, ge=1_000)
    pending_max_total_bytes: int = Field(default=100_000_000, ge=1_000)
    pending_sweep_interval_seconds: int = Field(default=30, ge=1)

    # --- Temporary file storage -------------------------------------------
    storage_dir: str = "storage"
    max_file_size_mb: int = Field(default=100, ge=1, le=10_240)
    max_total_storage_mb: int = Field(default=2_048, ge=1)
    file_retention_seconds: int = Field(default=3_600, ge=10)
    delete_after_download: bool = True
    max_simultaneous_transfers: int = Field(default=4, ge=1)
    max_uploads_per_user: int = Field(default=3, ge=1)
    allowed_extensions: str = ""
    blocked_extensions: str = ""

    # --- TLS ---------------------------------------------------------------
    ssl_enabled: bool = False
    tls_cert_file: str = ""
    tls_key_file: str = ""

    # --- TCP direct file transfers ----------------------------------------
    tcp_file_enabled: bool = True
    tcp_file_host: str = "0.0.0.0"
    tcp_file_port: int = Field(default=9100, ge=0, le=65535)
    tcp_file_advertise_host: str = ""
    tcp_chunk_size: int = Field(default=65_536, ge=1_024, le=4_194_304)
    tcp_transfer_timeout_seconds: int = Field(default=30, ge=1)

    # --- FTPS --------------------------------------------------------------
    ftp_enabled: bool = True
    ftp_host: str = "0.0.0.0"
    ftp_port: int = Field(default=2121, ge=0, le=65535)
    ftp_tls_enabled: bool = True
    ftp_allow_plain: bool = False
    ftp_passive_ports: str = "61000-61020"
    ftp_advertise_host: str = ""
    ftp_max_sessions: int = Field(default=50, ge=1)

    # --- SFTP --------------------------------------------------------------
    sftp_enabled: bool = True
    sftp_host: str = "0.0.0.0"
    sftp_port: int = Field(default=2222, ge=0, le=65535)
    sftp_advertise_host: str = ""
    sftp_host_key: str = "storage/keys/sftp_host_key"

    # --- UDP discovery -----------------------------------------------------
    udp_discovery_enabled: bool = True
    udp_discovery_port: int = Field(default=9999, ge=1, le=65535)
    udp_broadcast_address: str = "255.255.255.255"
    udp_broadcast_interval_seconds: int = Field(default=0, ge=0)
    udp_scan_timeout_seconds: float = Field(default=2.0, gt=0, le=30)

    # --- Socket.IO ---------------------------------------------------------
    websocket_ping_interval: int = Field(default=25, ge=5)
    websocket_ping_timeout: int = Field(default=60, ge=5)
    verbose_socketio_logs: bool = False

    # --- Firebase (commandes ESP32 : /set-led, /check-status) --------------
    firebase_key_path: str = ""
    firebase_database_url: str = ""

    # ------------------------------------------------------------------
    # Validators
    # ------------------------------------------------------------------
    @field_validator("log_level")
    @classmethod
    def _validate_log_level(cls, value: str) -> str:
        level = value.strip().upper()
        allowed = {"CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "NOTSET"}
        if level not in allowed:
            raise ValueError(f"LOG_LEVEL must be one of {sorted(allowed)}")
        return level

    @field_validator("environment")
    @classmethod
    def _validate_environment(cls, value: str) -> str:
        value = value.strip().lower()
        if value not in {"development", "production", "test"}:
            raise ValueError("ENVIRONMENT must be development, production or test")
        return value

    @field_validator("ftp_passive_ports")
    @classmethod
    def _validate_passive_ports(cls, value: str) -> str:
        start, end = _parse_port_range(value)
        if start > end:
            raise ValueError("FTP_PASSIVE_PORTS range start must be <= end")
        return f"{start}-{end}"

    # ------------------------------------------------------------------
    # Derived paths and values
    # ------------------------------------------------------------------
    @property
    def project_root(self) -> Path:
        return PROJECT_ROOT

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    @property
    def is_test(self) -> bool:
        return self.environment == "test"

    def _resolve_path(self, value: str | Path) -> Path:
        path = Path(value).expanduser()
        if not path.is_absolute():
            path = self.project_root / path
        return path.resolve()

    @property
    def storage_path(self) -> Path:
        return self._resolve_path(self.storage_dir)

    @property
    def temp_path(self) -> Path:
        return self.storage_path / "tmp"

    @property
    def ftp_root_path(self) -> Path:
        return self.storage_path / "ftp"

    @property
    def sftp_root_path(self) -> Path:
        return self.storage_path / "sftp"

    @property
    def keys_path(self) -> Path:
        return self.storage_path / "keys"

    @property
    def log_path(self) -> Path:
        return self._resolve_path(self.log_dir)

    @property
    def sftp_host_key_path(self) -> Path:
        return self._resolve_path(self.sftp_host_key)

    @property
    def tls_cert_path(self) -> Path | None:
        return self._resolve_path(self.tls_cert_file) if self.tls_cert_file else None

    @property
    def tls_key_path(self) -> Path | None:
        return self._resolve_path(self.tls_key_file) if self.tls_key_file else None

    @property
    def max_file_size_bytes(self) -> int:
        return self.max_file_size_mb * 1024 * 1024

    @property
    def max_total_storage_bytes(self) -> int:
        return self.max_total_storage_mb * 1024 * 1024

    @property
    def allowed_origins_list(self) -> list[str]:
        return [item.strip() for item in self.allowed_origins.split(",") if item.strip()]

    @property
    def extra_allowed_extensions(self) -> set[str]:
        return {
            item.strip().lower().lstrip(".")
            for item in self.allowed_extensions.split(",")
            if item.strip()
        }

    @property
    def extra_blocked_extensions(self) -> set[str]:
        return {
            item.strip().lower().lstrip(".")
            for item in self.blocked_extensions.split(",")
            if item.strip()
        }

    @property
    def ftp_passive_port_range(self) -> tuple[int, int]:
        return _parse_port_range(self.ftp_passive_ports)

    def ensure_directories(self) -> None:
        for path in (
            self.storage_path,
            self.temp_path,
            self.ftp_root_path,
            self.sftp_root_path,
            self.keys_path,
            self.log_path,
        ):
            path.mkdir(parents=True, exist_ok=True)

    def finalize(self) -> "Settings":
        """Ensure directories exist and a usable secret key is available."""
        self.ensure_directories()
        if not self.secret_key:
            # Ephemeral secret: sessions do not survive a restart, which is
            # consistent with the "no persistent history" requirement.
            self.secret_key = secrets.token_hex(32)
        return self

    def public_dict(self) -> dict[str, Any]:
        """Non-secret settings safe to expose to the browser."""
        return {
            "app_name": self.app_name,
            "environment": self.environment,
            "max_file_size_mb": self.max_file_size_mb,
            "max_message_length": self.max_message_length,
            "max_recipients_per_message": self.max_recipients_per_message,
            "max_username_length": self.max_username_length,
            "file_retention_seconds": self.file_retention_seconds,
            "session_ttl_seconds": self.session_ttl_seconds,
            "websocket_ping_interval": self.websocket_ping_interval,
            "websocket_ping_timeout": self.websocket_ping_timeout,
        }


def _parse_port_range(value: str) -> tuple[int, int]:
    raw = str(value).strip()
    if "-" in raw:
        first, second = raw.split("-", 1)
        try:
            return int(first), int(second)
        except ValueError as exc:  # pragma: no cover - defensive
            raise ValueError("Invalid FTP passive port range") from exc
    try:
        port = int(raw)
    except ValueError as exc:
        raise ValueError("Invalid FTP passive port range") from exc
    return port, port


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide settings singleton."""
    return Settings().finalize()

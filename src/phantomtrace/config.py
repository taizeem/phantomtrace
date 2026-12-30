"""Application configuration, loaded from environment variables and .env."""

from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]


class Settings(BaseSettings):
    """Validated, read-only settings. Variables use the PHANTOMTRACE_ prefix."""

    model_config = SettingsConfigDict(
        env_prefix="PHANTOMTRACE_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="forbid",
        frozen=True,
    )

    environment: Literal["development", "test", "production"] = "development"
    log_level: LogLevel = "INFO"
    log_format: Literal["json", "console"] = "console"
    data_dir: Path = Path("data")
    queue_max_size: int = Field(default=10_000, ge=1, le=1_000_000)
    tcp_max_connections: int = Field(default=50_000, ge=1, le=1_000_000)
    tcp_idle_timeout: int = Field(default=300, ge=1)  # seconds
    tcp_handshake_timeout: int = Field(default=30, ge=1)
    tcp_closed_linger: int = Field(default=30, ge=0)
    stream_max_bytes: int = Field(default=1_048_576, ge=0)  # per direction
    stream_max_pending_bytes: int = Field(default=262_144, ge=0)
    stream_max_total_bytes: int = Field(default=268_435_456, ge=0)
    flow_max_entries: int = Field(default=100_000, ge=1, le=1_000_000)
    flow_idle_timeout: int = Field(default=60, ge=1)  # seconds
    flow_active_timeout: int = Field(default=1800, ge=1)
    anomaly_window_seconds: int = Field(default=60, ge=1)
    anomaly_min_history: int = Field(default=10, ge=3, le=60)  # windows
    anomaly_threshold: float = Field(default=6.0, gt=0)
    anomaly_min_bytes: int = Field(default=1_000_000, ge=0)
    db_host: str = "127.0.0.1"
    db_port: int = Field(default=5432, ge=1, le=65535)
    db_name: str = "phantomtrace"
    db_user: str = "phantomtrace"
    db_password: SecretStr | None = None  # never printed or logged
    db_reader_password: SecretStr | None = None  # for the read-only account
    redis_host: str = "127.0.0.1"
    redis_port: int = Field(default=6379, ge=1, le=65535)
    redis_password: SecretStr | None = None
    redis_channel: str = "phantomtrace:events"
    api_host: str = "127.0.0.1"
    api_port: int = Field(default=8080, ge=1, le=65535)
    api_token: SecretStr | None = None  # at least 32 characters
    api_allowed_hosts: list[str] = ["127.0.0.1", "localhost"]
    api_allowed_origins: list[str] = ["http://localhost:5173"]


def load_settings() -> Settings:
    """Build a fresh Settings object; raises ValidationError on bad input."""
    return Settings()

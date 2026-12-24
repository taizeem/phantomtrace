"""Application configuration, loaded from environment variables and .env."""

from pathlib import Path
from typing import Literal

from pydantic import Field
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


def load_settings() -> Settings:
    """Build a fresh Settings object; raises ValidationError on bad input."""
    return Settings()

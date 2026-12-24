from pathlib import Path

import pytest
from pydantic import ValidationError

from phantomtrace.config import load_settings


def test_defaults() -> None:
    settings = load_settings()

    assert settings.log_level == "INFO"
    assert settings.queue_max_size == 10_000


def test_environment_overrides_env_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    (tmp_path / ".env").write_text("PHANTOMTRACE_LOG_LEVEL=ERROR\n")
    assert load_settings().log_level == "ERROR"

    monkeypatch.setenv("PHANTOMTRACE_LOG_LEVEL", "DEBUG")
    assert load_settings().log_level == "DEBUG"


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("PHANTOMTRACE_LOG_LEVEL", "LOUD"),
        ("PHANTOMTRACE_QUEUE_MAX_SIZE", "0"),
        ("PHANTOMTRACE_QUEUE_MAX_SIZE", "many"),
    ],
)
def test_invalid_values_are_rejected(
    monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    monkeypatch.setenv(name, value)

    with pytest.raises(ValidationError):
        load_settings()


def test_unknown_key_in_env_file_is_rejected(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("PHANTOMTRACE_LOG_LEVL=DEBUG\n")

    with pytest.raises(ValidationError):
        load_settings()


def test_settings_are_immutable() -> None:
    settings = load_settings()

    with pytest.raises(ValidationError):
        settings.log_level = "DEBUG"  # type: ignore[misc]

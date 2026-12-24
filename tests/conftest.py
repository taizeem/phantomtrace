"""Shared fixtures: every test runs isolated from the developer's settings."""

import logging
import os
from collections.abc import Iterator
from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def isolated_environment(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> Iterator[None]:
    for name in list(os.environ):
        if name.startswith("PHANTOMTRACE_"):
            monkeypatch.delenv(name)
    monkeypatch.chdir(tmp_path)  # so a real .env file is never read
    yield
    logging.getLogger("phantomtrace").handlers.clear()

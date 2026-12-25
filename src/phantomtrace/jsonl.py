"""Write records as JSON Lines: one JSON object per line."""

import json
import os
from collections.abc import Mapping
from pathlib import Path


class JsonLinesWriter:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        # O_EXCL: never overwrite earlier records. 0o600: owner only.
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        self._file = os.fdopen(descriptor, "w", encoding="utf-8")

    def write(self, record: Mapping[str, object]) -> None:
        self._file.write(json.dumps(dict(record)) + "\n")

    def close(self) -> None:
        self._file.close()

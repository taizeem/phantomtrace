"""Write reconstructed streams to disk, readable only by the owner."""

import os
from pathlib import Path

from phantomtrace.reassembly.reassembler import ReconstructedConnection


class StreamExporter:
    def __init__(self, directory: Path) -> None:
        # exist_ok=False: never mix with, or overwrite, earlier evidence.
        directory.mkdir(mode=0o700, parents=True, exist_ok=False)
        self.directory = directory
        self._count = 0

    def write(self, result: ReconstructedConnection) -> None:
        self._count += 1
        for side, stream in (("client", result.client), ("server", result.server)):
            if not stream.data:
                continue
            # Names come from our counter, never from network data.
            path = self.directory / f"{self._count:05d}_{side}.bin"
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(stream.data)

"""Reassemble one direction of a TCP connection."""

import hashlib
from bisect import insort
from dataclasses import dataclass

from phantomtrace.tracking.tracker import seq_add, seq_diff

_MAX_AHEAD = 2**24  # ignore segments absurdly far beyond the stream position
_MAX_PENDING_SEGMENTS = 1024


@dataclass(frozen=True, slots=True)
class StreamResult:
    data: bytes  # stored bytes, possibly only the start of the stream
    total_bytes: int  # bytes reconstructed, including any not stored
    sha256: str  # over all reconstructed bytes
    gaps: tuple[tuple[int, int], ...]  # (offset, length) never captured
    conflicts: int  # overlaps that carried different bytes
    rejected: int  # segments too far ahead to be believable
    truncated: bool  # True if `data` does not hold everything


class StreamBuffer:
    """Puts segments in order. Where they overlap, the first copy wins.

    Offsets count from the start of the stream, so they never wrap around.
    """

    def __init__(self, max_bytes: int, max_pending: int) -> None:
        self.max_bytes = max_bytes
        self.max_pending = max_pending
        self.origin: int | None = None  # sequence number of offset 0
        self._data = bytearray()
        self._hash = hashlib.sha256()
        self._pending: list[tuple[int, bytes]] = []  # out of order, sorted
        self._pending_bytes = 0
        self._position = 0  # offset of the next byte wanted
        self._total = 0
        self._gaps: list[tuple[int, int]] = []
        self._conflicts = 0
        self._rejected = 0

    @property
    def buffered(self) -> int:
        """Bytes currently held in memory."""
        return len(self._data) + self._pending_bytes

    def set_origin(self, seq: int) -> None:
        if self.origin is None:
            self.origin = seq

    def add(self, seq: int, data: bytes) -> None:
        if not data:
            return
        self.set_origin(seq)
        assert self.origin is not None
        expected = seq_add(self.origin, self._position)
        start = self._position + seq_diff(seq, expected)

        if start - self._position > _MAX_AHEAD:
            self._rejected += 1
            return
        if start < 0:  # begins before the stream does
            data, start = data[-start:], 0
        if start < self._position:  # partly or wholly delivered already
            seen = self._position - start
            self._compare_delivered(start, data[:seen])
            data, start = data[seen:], self._position
        if not data:
            return

        self._store_pending(start, data)
        self._deliver_ready()
        while (
            self._pending_bytes > self.max_pending
            or len(self._pending) > _MAX_PENDING_SEGMENTS
        ):
            self._skip_gap()

    def finish(self) -> StreamResult:
        """Deliver whatever is left, recording the holes, and summarise."""
        while self._pending:
            self._skip_gap()
        return StreamResult(
            data=bytes(self._data),
            total_bytes=self._total,
            sha256=self._hash.hexdigest(),
            gaps=tuple(self._gaps),
            conflicts=self._conflicts,
            rejected=self._rejected,
            truncated=len(self._data) < self._total,
        )

    def _compare_delivered(self, start: int, data: bytes) -> None:
        """Check a repeat against stored bytes (only possible without gaps)."""
        if self._gaps:
            return
        stored = self._data[start : start + len(data)]
        if stored != data[: len(stored)]:
            self._conflicts += 1

    def _store_pending(self, start: int, data: bytes) -> None:
        """Keep only the parts of `data` that we do not already hold."""
        pieces: list[tuple[int, bytes]] = []
        for other_start, other in self._pending:
            end, other_end = start + len(data), other_start + len(other)
            if other_end <= start or other_start >= end:
                continue
            low, high = max(start, other_start), min(end, other_end)
            if (
                data[low - start : high - start]
                != (other[low - other_start : high - other_start])
            ):
                self._conflicts += 1
            if start < other_start:
                pieces.append((start, data[: other_start - start]))
            data, start = data[high - start :], high
            if not data:
                break
        if data:
            pieces.append((start, data))
        for piece in pieces:
            insort(self._pending, piece)
            self._pending_bytes += len(piece[1])

    def _deliver_ready(self) -> None:
        while self._pending and self._pending[0][0] == self._position:
            _, data = self._pending.pop(0)
            self._pending_bytes -= len(data)
            self._position += len(data)
            self._total += len(data)
            self._hash.update(data)
            room = max(self.max_bytes - len(self._data), 0)
            # Once anything is left out, store nothing more: no hidden holes.
            if len(self._data) == self._total - len(data):
                self._data += data[:room]

    def _skip_gap(self) -> None:
        """Give up on missing bytes and continue with what we have."""
        next_start = self._pending[0][0]
        self._gaps.append((self._position, next_start - self._position))
        self._position = next_start
        self._deliver_ready()

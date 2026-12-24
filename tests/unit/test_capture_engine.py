import asyncio
import threading
from collections.abc import Iterator

import pytest

from phantomtrace.capture.engine import CaptureEngine
from phantomtrace.capture.models import RawPacket
from phantomtrace.capture.sources import CaptureError


class FakeSource:
    """An in-memory source, so engine tests need no files or privileges."""

    def __init__(
        self, count: int, *, lossy: bool = False, error: Exception | None = None
    ) -> None:
        self.count = count
        self.lossy = lossy
        self.error = error
        self.kernel_dropped: int | None = None

    def packets(self, stop: threading.Event) -> Iterator[RawPacket]:
        for index in range(self.count):
            yield RawPacket(index, b"x", 1, 1)
        if self.error:
            raise self.error


def test_all_packets_arrive_in_order_through_a_tiny_queue() -> None:
    seen: list[int] = []
    engine = CaptureEngine(FakeSource(2_000), queue_max_size=5)

    stats = asyncio.run(engine.run(lambda p: seen.append(p.timestamp_ns)))

    assert seen == list(range(2_000))
    assert stats.dropped == 0


def test_lossy_source_drops_and_counts_when_queue_is_full() -> None:
    engine = CaptureEngine(FakeSource(100, lossy=True), queue_max_size=10)
    # Fill the queue before anything consumes it, so the result is predictable.
    engine._read()

    assert engine.stats.received == 100
    assert engine.stats.dropped == 90


def test_limit_stops_early() -> None:
    engine = CaptureEngine(FakeSource(1_000), queue_max_size=10)

    stats = asyncio.run(engine.run(lambda p: None, limit=3))

    assert stats.delivered == 3


def test_source_error_reaches_the_caller() -> None:
    source = FakeSource(1, error=CaptureError("broken"))
    engine = CaptureEngine(source, queue_max_size=10)

    with pytest.raises(CaptureError, match="broken"):
        asyncio.run(engine.run(lambda p: None))

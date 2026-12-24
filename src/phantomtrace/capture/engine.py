"""Move packets from a blocking source into asyncio through a bounded queue."""

import asyncio
import logging
import queue
import threading
from collections.abc import Callable

from phantomtrace.capture.models import CaptureStats, RawPacket
from phantomtrace.capture.sources import PacketSource

logger = logging.getLogger(__name__)

PacketHandler = Callable[[RawPacket], None]

_BATCH_SIZE = 500
_IDLE_SLEEP = 0.01


class CaptureEngine:
    """Run one capture. Create a new engine for each run."""

    def __init__(self, source: PacketSource, queue_max_size: int) -> None:
        self.source = source
        self.stats = CaptureStats()
        self._queue: queue.Queue[RawPacket] = queue.Queue(maxsize=queue_max_size)
        self._stop = threading.Event()
        self._error: Exception | None = None

    def stop(self) -> None:
        """Ask the capture to finish."""
        self._stop.set()

    async def run(
        self,
        handler: PacketHandler,
        *,
        limit: int | None = None,
        duration: float | None = None,
    ) -> CaptureStats:
        loop = asyncio.get_running_loop()
        deadline = None if duration is None else loop.time() + duration
        reader = threading.Thread(target=self._read, name="capture", daemon=True)
        reader.start()

        try:
            while not self._stop.is_set():
                if deadline is not None and loop.time() >= deadline:
                    break
                # Check this BEFORE draining, so late packets are not missed.
                finished = not reader.is_alive()
                handled = self._drain(handler, limit)
                if limit is not None and self.stats.delivered >= limit:
                    break
                if finished and self._queue.empty():
                    break
                # Always yield, so other tasks and signal handlers can run.
                await asyncio.sleep(0 if handled else _IDLE_SLEEP)
        finally:
            self._stop.set()
            await asyncio.to_thread(reader.join, 2.0)
            self.stats.kernel_dropped = self.source.kernel_dropped

        if self._error is not None:
            raise self._error
        logger.info(
            "capture finished",
            extra={"received": self.stats.received, "dropped": self.stats.dropped},
        )
        return self.stats

    def _drain(self, handler: PacketHandler, limit: int | None) -> int:
        """Handle up to one batch of queued packets."""
        handled = 0
        while handled < _BATCH_SIZE:
            if limit is not None and self.stats.delivered >= limit:
                break
            try:
                packet = self._queue.get_nowait()
            except queue.Empty:
                break
            handler(packet)
            self.stats.delivered += 1
            handled += 1
        return handled

    def _read(self) -> None:
        """Producer: runs in its own thread."""
        try:
            for packet in self.source.packets(self._stop):
                self.stats.received += 1
                self._enqueue(packet)
        except Exception as error:  # handed to run(), which re-raises it
            self._error = error

    def _enqueue(self, packet: RawPacket) -> None:
        if self.source.lossy:
            try:
                self._queue.put_nowait(packet)
            except queue.Full:
                self.stats.dropped += 1
            return
        # A file can wait, so block until there is room or we are stopped.
        while not self._stop.is_set():
            try:
                self._queue.put(packet, timeout=0.1)
                return
            except queue.Full:
                continue

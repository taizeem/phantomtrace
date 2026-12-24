"""Live loopback test. Skipped unless the process may open raw sockets."""

import asyncio
import socket
import threading

import pytest

from phantomtrace.capture.engine import CaptureEngine
from phantomtrace.capture.models import RawPacket
from phantomtrace.capture.sources import LiveSource

MARKER = b"phantomtrace-live-test"


def _can_capture() -> bool:
    try:
        socket.socket(socket.AF_PACKET, socket.SOCK_RAW).close()
    except (AttributeError, PermissionError):
        return False
    return True


@pytest.mark.skipif(not _can_capture(), reason="needs root or CAP_NET_RAW")
def test_captures_a_loopback_datagram() -> None:
    source = LiveSource("lo")
    engine = CaptureEngine(source, queue_max_size=1_000)
    seen: list[RawPacket] = []

    def send() -> None:
        assert source.ready.wait(5)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            sender.sendto(MARKER, ("127.0.0.1", 9999))

    def handle(packet: RawPacket) -> None:
        if MARKER in packet.data:
            seen.append(packet)
            engine.stop()

    sender_thread = threading.Thread(target=send)
    sender_thread.start()
    asyncio.run(engine.run(handle, duration=5))
    sender_thread.join()

    assert seen

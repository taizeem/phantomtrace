import threading
from pathlib import Path

import pytest
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap, wrpcapng

from phantomtrace.capture.sources import CaptureError, PcapFileSource


def _frame() -> Ether:
    frame = (
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src="192.0.2.1", dst="192.0.2.2")
        / UDP(sport=1111, dport=2222)
        / b"hello"
    )
    frame.time = 1_700_000_000.25
    return frame


@pytest.mark.parametrize("writer", [wrpcap, wrpcapng])
def test_bytes_and_timestamp_are_preserved(writer: object, tmp_path: Path) -> None:
    path = tmp_path / "sample.pcap"
    frame = _frame()
    assert callable(writer)
    writer(str(path), [frame])

    [packet] = list(PcapFileSource(path).packets(threading.Event()))

    assert packet.data == bytes(frame)
    assert packet.timestamp_ns == 1_700_000_000_250_000_000
    assert packet.link_type == 1
    assert packet.wire_length == len(bytes(frame))


@pytest.mark.parametrize("content", [None, b"", b"this is not a capture file"])
def test_missing_or_invalid_file(content: bytes | None, tmp_path: Path) -> None:
    path = tmp_path / "bad.pcap"
    if content is not None:
        path.write_bytes(content)

    with pytest.raises(CaptureError):
        list(PcapFileSource(path).packets(threading.Event()))

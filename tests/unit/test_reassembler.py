from phantomtrace.parsing.models import IPInfo, ParsedPacket, TCPInfo
from phantomtrace.reassembly.reassembler import (
    ReconstructedConnection,
    StreamReassembler,
)
from phantomtrace.tracking.tracker import ConnectionTracker


def packet(
    flags: str, seq: int, ack: int = 0, data: bytes = b"", *, reply: bool = False
) -> ParsedPacket:
    client, server = ("192.0.2.1", 40000), ("192.0.2.2", 80)
    source, target = (server, client) if reply else (client, server)
    return ParsedPacket(
        timestamp_ns=0,
        wire_length=60,
        ip=IPInfo(4, source[0], target[0], 6, 64),
        tcp=TCPInfo(source[1], target[1], seq, ack, flags, 1000),
        payload=data,
    )


def run(
    reassembler: StreamReassembler, *packets: ParsedPacket
) -> list[ReconstructedConnection]:
    tracker = ConnectionTracker()
    results = []
    for item in packets:
        results += reassembler.process(item, tracker.process(item))
    return results + reassembler.close_all(tracker.flush())


CONVERSATION = (
    packet("S", 100),
    packet("SA", 500, 101, reply=True),
    packet("A", 101, 501),
    packet("PA", 101, 501, b"ping"),
    packet("PA", 501, 105, b"pong", reply=True),
    packet("FA", 105, 505),
    packet("FA", 505, 106, reply=True),
    packet("A", 106, 506),
    packet("PA", 101, 506, b"ping"),  # late retransmission after close
)


def test_both_directions_are_rebuilt_and_memory_released() -> None:
    reassembler = StreamReassembler()

    [result] = run(reassembler, *CONVERSATION)

    assert (result.client.data, result.server.data) == (b"ping", b"pong")
    assert len(reassembler) == 0
    assert reassembler.total_buffered == 0


def test_global_memory_budget_stops_storage_but_not_counting() -> None:
    reassembler = StreamReassembler(max_total_bytes=0)

    [result] = run(reassembler, *CONVERSATION)

    assert result.client.data == b""
    assert result.client.total_bytes == 4
    assert result.client.truncated

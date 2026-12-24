from phantomtrace.parsing.models import IPInfo, ParsedPacket, TCPInfo
from phantomtrace.tracking.models import ConnectionEvent, State
from phantomtrace.tracking.tracker import ConnectionTracker, seq_diff

CLIENT, SERVER = "192.0.2.1", "192.0.2.2"


def packet(
    flags: str,
    seq: int,
    ack: int = 0,
    data: bytes = b"",
    *,
    reply: bool = False,
    port: int = 40000,
    at: float = 0.0,
) -> ParsedPacket:
    src, dst = (SERVER, CLIENT) if reply else (CLIENT, SERVER)
    sport, dport = (80, port) if reply else (port, 80)
    return ParsedPacket(
        timestamp_ns=int(at * 1_000_000_000),
        wire_length=60,
        ip=IPInfo(4, src, dst, 6, 64),
        tcp=TCPInfo(sport, dport, seq, ack, flags, 1000),
        payload=data,
    )


def feed(tracker: ConnectionTracker, *packets: ParsedPacket) -> list[ConnectionEvent]:
    return [event for p in packets for event in tracker.process(p)]


def handshake(client_isn: int = 100, server_isn: int = 500) -> list[ParsedPacket]:
    return [
        packet("S", client_isn),
        packet("SA", server_isn, (client_isn + 1) % 2**32, reply=True),
        packet("A", (client_isn + 1) % 2**32, (server_isn + 1) % 2**32),
    ]


def test_handshake_and_orderly_close() -> None:
    tracker = ConnectionTracker()

    events = feed(
        tracker,
        *handshake(),
        packet("FA", 101, 501),
        packet("FA", 501, 102, reply=True),
        packet("A", 102, 502),
    )

    assert [e.kind for e in events] == ["opened", "established", "closed"]
    assert events[-1].reason == "fin"
    assert events[-1].connection.state == State.CLOSED


def test_one_fin_leaves_connection_half_closed() -> None:
    tracker = ConnectionTracker()

    events = feed(tracker, *handshake(), packet("FA", 101, 501))

    assert events[-1].connection.state == State.CLOSING


def test_wrong_ack_does_not_establish() -> None:
    tracker = ConnectionTracker()

    feed(
        tracker,
        packet("S", 100),
        packet("SA", 500, 101, reply=True),
        packet("A", 101, 9999),
    )

    assert tracker.stats["established"] == 0


def test_sequence_numbers_wrap_around() -> None:
    tracker = ConnectionTracker()

    events = feed(
        tracker,
        *handshake(client_isn=2**32 - 1),
        packet("PA", 0, 501, b"abc"),
    )

    assert events[1].kind == "established"
    assert events[1].connection.client_side.retransmissions == 0
    assert seq_diff(2, 2**32 - 3) == 5


def test_retransmission_is_counted() -> None:
    tracker = ConnectionTracker()
    data = packet("PA", 101, 501, b"abc")

    events = feed(tracker, *handshake(), data, data)

    assert events[0].connection.client_side.retransmissions == 1


def test_refused_connection_is_reset() -> None:
    tracker = ConnectionTracker()

    events = feed(tracker, packet("S", 100), packet("RA", 0, 101, reply=True))

    assert events[-1].reason == "reset"


def test_implausible_reset_is_ignored() -> None:
    tracker = ConnectionTracker()

    events = feed(tracker, *handshake(), packet("R", 1_000_000_000))

    assert events[-1].kind == "established"
    assert tracker.stats["ignored_reset"] == 1


def test_midstream_pickup() -> None:
    tracker = ConnectionTracker()

    [event] = feed(tracker, packet("PA", 5000, 7000, b"data"))

    assert event.connection.state == State.MIDSTREAM


def test_late_ack_after_close_does_not_open_a_new_connection() -> None:
    tracker = ConnectionTracker()
    feed(tracker, packet("S", 100), packet("RA", 0, 101, reply=True))

    assert feed(tracker, packet("A", 101, 1, at=1)) == []
    assert tracker.stats["opened"] == 1


def test_port_reuse_starts_a_new_connection() -> None:
    tracker = ConnectionTracker()
    feed(tracker, packet("S", 100), packet("RA", 0, 101, reply=True))

    events = feed(tracker, packet("S", 9000, at=1))

    assert [e.kind for e in events] == ["opened"]
    assert len(tracker) == 1


def test_unanswered_syn_times_out() -> None:
    tracker = ConnectionTracker(handshake_timeout=5)
    feed(tracker, packet("S", 100))

    events = feed(tracker, packet("S", 1, port=50000, at=10))

    assert [(e.kind, e.reason) for e in events] == [("closed", "idle"), ("opened", "")]


def test_table_is_bounded_during_a_syn_flood() -> None:
    tracker = ConnectionTracker(max_connections=100)

    feed(tracker, *(packet("S", 1, port=port) for port in range(1000, 2000)))

    assert len(tracker) == 100
    assert tracker.stats["evicted"] == 900


def test_flush_reports_open_connections() -> None:
    tracker = ConnectionTracker()
    feed(tracker, *handshake())

    [event] = tracker.flush()

    assert event.reason == "shutdown"
    assert len(tracker) == 0

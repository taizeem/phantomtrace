from phantomtrace.flows.models import Flow
from phantomtrace.flows.summary import TrafficSummary
from phantomtrace.flows.table import FlowTable
from phantomtrace.parsing.models import IPInfo, ParsedPacket, TCPInfo, UDPInfo


def udp(*, reply: bool = False, port: int = 5000, at: float = 0) -> ParsedPacket:
    src, dst = ("192.0.2.1", port), ("192.0.2.2", 53)
    if reply:
        src, dst = dst, src
    return ParsedPacket(
        timestamp_ns=int(at * 1_000_000_000),
        wire_length=200 if reply else 100,
        ip=IPInfo(4, src[0], dst[0], 17, 64),
        udp=UDPInfo(src[1], dst[1]),
    )


def tcp(flags: str, *, reply: bool = False, at: float = 0) -> ParsedPacket:
    src, dst = ("192.0.2.1", 40000), ("192.0.2.2", 80)
    if reply:
        src, dst = dst, src
    return ParsedPacket(
        timestamp_ns=int(at * 1_000_000_000),
        wire_length=60,
        ip=IPInfo(4, src[0], dst[0], 6, 64),
        tcp=TCPInfo(src[1], dst[1], 1, 1, flags, 1000),
    )


def feed(table: FlowTable, *packets: ParsedPacket) -> list[Flow]:
    return [flow for item in packets for flow in table.process(item)]


def test_both_directions_form_one_flow() -> None:
    table = FlowTable()
    feed(table, udp(), udp(reply=True, at=2))

    [flow] = table.flush()

    assert flow.initiator == ("192.0.2.1", 5000)
    assert (flow.packets_out, flow.packets_in) == (1, 1)
    assert (flow.bytes_out, flow.bytes_in) == (100, 200)
    assert flow.duration_seconds == 2


def test_syn_ack_seen_first_identifies_the_initiator() -> None:
    table = FlowTable()
    feed(table, tcp("SA", reply=True))

    [flow] = table.flush()

    assert flow.initiator == ("192.0.2.1", 40000)


def test_idle_and_active_timeouts() -> None:
    idle = feed(FlowTable(idle_timeout=10), udp(), udp(at=11))
    active = feed(
        FlowTable(idle_timeout=10, active_timeout=15),
        *(udp(at=second) for second in range(0, 20, 5)),
        udp(at=20),
    )

    assert [f.end_reason for f in idle] == ["idle"]
    assert [f.end_reason for f in active] == ["active"]


def test_new_syn_after_reset_starts_a_new_flow() -> None:
    table = FlowTable()

    ended = feed(table, tcp("S"), tcp("RA", reply=True), tcp("S", at=1))

    assert [f.end_reason for f in ended] == ["reused"]
    assert len(table) == 1


def test_table_size_is_bounded() -> None:
    table = FlowTable(max_flows=10)

    ended = feed(table, *(udp(port=port) for port in range(1000, 1050)))

    assert len(table) == 10
    assert len(ended) == 40


def test_summary_totals_and_bounded_keys() -> None:
    summary = TrafficSummary(max_keys=4)
    for index in range(10):
        address = (f"192.0.2.{index}", 1000)
        flow = Flow(17, address, ("198.51.100.1", 53), 0, 0, bytes_out=index + 1)
        summary.add(flow)

    assert summary.flows == 10
    assert summary.service_bytes["udp/53"] == 55
    assert summary.host_bytes["198.51.100.1"] == 55
    assert len(summary.host_bytes) <= 4

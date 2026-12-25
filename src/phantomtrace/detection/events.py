"""Turn analysis objects into the flat events that rules inspect."""

from phantomtrace.flows.models import Flow
from phantomtrace.parsing.models import ParsedPacket
from phantomtrace.reassembly.reassembler import ReconstructedConnection

Event = dict[str, object]


def _addresses(src: tuple[str, int], dst: tuple[str, int]) -> Event:
    return {"src_ip": src[0], "src_port": src[1], "dst_ip": dst[0], "dst_port": dst[1]}


def packet_events(packet: ParsedPacket) -> list[tuple[str, Event]]:
    ip = packet.ip
    if ip is None:
        return []
    ports = packet.tcp or packet.udp
    base = _addresses(
        (ip.src, ports.src_port if ports else 0),
        (ip.dst, ports.dst_port if ports else 0),
    )
    flags = packet.tcp.flags if packet.tcp else ""
    events = [("packet", {**base, "protocol": ip.protocol, "tcp_flags": flags})]

    dns = packet.dns
    if dns and dns.query_name is not None:
        name = dns.query_name.lower()
        events.append(
            (
                "dns",
                {
                    **base,
                    "query_name": name,
                    "query_length": len(name),
                    "query_type": dns.query_type or 0,
                    "is_response": dns.is_response,
                },
            )
        )
    return events


def flow_event(flow: Flow) -> Event:
    return {
        **_addresses(flow.initiator, flow.responder),
        "protocol": flow.protocol,
        "bytes_out": flow.bytes_out,
        "bytes_in": flow.bytes_in,
        "packets_out": flow.packets_out,
        "packets_in": flow.packets_in,
        "duration_seconds": flow.duration_seconds,
    }


def stream_events(result: ReconstructedConnection) -> list[tuple[Event, str]]:
    """One event per direction that carried data, with its SHA-256."""
    conn = result.connection
    events = []
    for source, target, stream in (
        (conn.client, conn.server, result.client),
        (conn.server, conn.client, result.server),
    ):
        if stream.total_bytes:
            event = {
                **_addresses(source, target),
                "bytes": stream.total_bytes,
                "conflicts": stream.conflicts,
                "gaps": len(stream.gaps),
                "data": stream.data,
            }
            events.append((event, stream.sha256))
    return events

"""Run the layer parsers in order. Bad input never raises to the caller."""

from phantomtrace.capture.models import RawPacket
from phantomtrace.parsing import link, network, transport
from phantomtrace.parsing.dns import parse_dns
from phantomtrace.parsing.models import ParsedPacket, ParseError

_DNS_PORT = 53

_TRANSPORTS = {
    transport.PROTO_TCP: transport.parse_tcp,
    transport.PROTO_UDP: transport.parse_udp,
    transport.PROTO_ICMP: transport.parse_icmp,
    transport.PROTO_ICMPV6: transport.parse_icmp,
}


def parse_packet(raw: RawPacket) -> ParsedPacket:
    """Decode as far as possible; record the first problem in `error`."""
    packet = ParsedPacket(raw.timestamp_ns, raw.wire_length)
    packet.truncated = raw.wire_length > len(raw.data)
    try:
        _decode(raw, packet)
    except ParseError as error:
        packet.error = str(error)
    return packet


def _decode(raw: RawPacket, packet: ParsedPacket) -> None:
    data = link.parse_link(raw.link_type, raw.data, packet)

    if packet.ethertype == link.ETHERTYPE_ARP:
        packet.arp = link.parse_arp(data)
        return
    if packet.ethertype == link.ETHERTYPE_IPV4:
        data = network.parse_ipv4(data, packet)
    elif packet.ethertype == link.ETHERTYPE_IPV6:
        data = network.parse_ipv6(data, packet)
    else:
        packet.payload = data
        return

    ip = packet.ip
    assert ip is not None  # both IP parsers set it or raise
    handler = _TRANSPORTS.get(ip.protocol)
    # Later fragments start mid-datagram: there is no transport header.
    if handler is None or ip.fragment_offset:
        packet.payload = data
        return
    packet.payload = handler(data, packet)

    # DNS over UDP only; DNS over TCP needs stream reconstruction (Phase 05).
    udp = packet.udp
    if udp and _DNS_PORT in (udp.src_port, udp.dst_port) and not ip.more_fragments:
        packet.dns = parse_dns(packet.payload)

"""Layer 3: IPv4 and IPv6."""

import socket
import struct

from phantomtrace.parsing.models import IPInfo, ParsedPacket, ParseError

_IPV6_EXTENSIONS = {0, 43, 60}  # hop-by-hop, routing, destination options
_IPV6_FRAGMENT = 44


def parse_ipv4(data: bytes, packet: ParsedPacket) -> bytes:
    if len(data) < 20:
        raise ParseError("short IPv4 header")
    version, header_length = data[0] >> 4, (data[0] & 0x0F) * 4
    if version != 4 or header_length < 20 or header_length > len(data):
        raise ParseError("invalid IPv4 header")

    total_length, _, fragment, ttl, protocol = struct.unpack_from("!HHHBB", data, 2)
    # Offloading can leave total_length as 0 on captured outgoing packets.
    if total_length == 0:
        total_length = len(data)
    if total_length < header_length:
        raise ParseError("invalid IPv4 total length")
    packet.truncated |= total_length > len(data)

    packet.ip = IPInfo(
        version=4,
        src=socket.inet_ntoa(data[12:16]),
        dst=socket.inet_ntoa(data[16:20]),
        protocol=protocol,
        ttl=ttl,
        fragment_offset=(fragment & 0x1FFF) * 8,
        more_fragments=bool(fragment & 0x2000),
    )
    # Slicing by total_length removes Ethernet padding.
    return data[header_length:total_length]


def parse_ipv6(data: bytes, packet: ParsedPacket) -> bytes:
    if len(data) < 40 or data[0] >> 4 != 6:
        raise ParseError("invalid IPv6 header")
    payload_length, next_header, hop_limit = struct.unpack_from("!HBB", data, 4)
    end = 40 + payload_length
    packet.truncated |= end > len(data)
    body = data[40:end]

    offset, more = 0, False
    while next_header in _IPV6_EXTENSIONS or next_header == _IPV6_FRAGMENT:
        if len(body) < 8:
            raise ParseError("short IPv6 extension header")
        if next_header == _IPV6_FRAGMENT:
            (field,) = struct.unpack_from("!H", body, 2)
            offset, more = field & 0xFFF8, bool(field & 1)
            length = 8
        else:
            length = (body[1] + 1) * 8
        if length > len(body):
            raise ParseError("IPv6 extension header overruns packet")
        next_header, body = body[0], body[length:]
        if offset:  # later fragments carry no further headers
            break

    packet.ip = IPInfo(
        version=6,
        src=socket.inet_ntop(socket.AF_INET6, data[8:24]),
        dst=socket.inet_ntop(socket.AF_INET6, data[24:40]),
        protocol=next_header,
        ttl=hop_limit,
        fragment_offset=offset,
        more_fragments=more,
    )
    return body

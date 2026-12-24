"""Layer 4: TCP, UDP and ICMP."""

import struct

from phantomtrace.parsing.models import (
    ICMPInfo,
    ParsedPacket,
    ParseError,
    TCPInfo,
    UDPInfo,
)

PROTO_ICMP = 1
PROTO_TCP = 6
PROTO_UDP = 17
PROTO_ICMPV6 = 58

_TCP_FLAGS = "FSRPAUEC"  # ordered from the lowest bit to the highest


def parse_tcp(data: bytes, packet: ParsedPacket) -> bytes:
    if len(data) < 20:
        raise ParseError("short TCP header")
    src, dst, seq, ack, offset, bits, window = struct.unpack_from("!HHIIBBH", data)
    header_length = (offset >> 4) * 4
    if header_length < 20 or header_length > len(data):
        raise ParseError("invalid TCP header length")
    flags = "".join(name for i, name in enumerate(_TCP_FLAGS) if bits & (1 << i))
    packet.tcp = TCPInfo(src, dst, seq, ack, flags, window)
    return data[header_length:]


def parse_udp(data: bytes, packet: ParsedPacket) -> bytes:
    if len(data) < 8:
        raise ParseError("short UDP header")
    src, dst, length = struct.unpack_from("!HHH", data)
    if length < 8:
        raise ParseError("invalid UDP length")
    # A first fragment legitimately holds less than the full datagram.
    packet.truncated |= length > len(data)
    packet.udp = UDPInfo(src, dst)
    return data[8:length]


def parse_icmp(data: bytes, packet: ParsedPacket) -> bytes:
    if len(data) < 4:
        raise ParseError("short ICMP header")
    packet.icmp = ICMPInfo(type=data[0], code=data[1])
    return data[4:]

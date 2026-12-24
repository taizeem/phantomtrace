"""Layer 2: Ethernet, VLAN tags, Linux cooked capture and ARP."""

import socket
import struct

from phantomtrace.parsing.models import ARPInfo, ParsedPacket, ParseError

LINK_ETHERNET = 1
LINK_RAW_IP = 101
LINK_LINUX_SLL = 113

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_ARP = 0x0806
ETHERTYPE_IPV6 = 0x86DD
_VLAN_TYPES = (0x8100, 0x88A8)


def format_mac(raw: bytes) -> str:
    return raw.hex(":")


def parse_link(link_type: int, data: bytes, packet: ParsedPacket) -> bytes:
    """Fill in layer 2 fields and return the bytes that follow."""
    if link_type == LINK_ETHERNET:
        if len(data) < 14:
            raise ParseError("short Ethernet header")
        dst, src, ethertype = struct.unpack_from("!6s6sH", data)
        packet.dst_mac, packet.src_mac = format_mac(dst), format_mac(src)
        offset = 14
    elif link_type == LINK_LINUX_SLL:
        if len(data) < 16:
            raise ParseError("short Linux cooked header")
        (ethertype,) = struct.unpack_from("!H", data, 14)
        offset = 16
    elif link_type == LINK_RAW_IP:
        if not data:
            raise ParseError("empty raw IP packet")
        packet.ethertype = ETHERTYPE_IPV6 if data[0] >> 4 == 6 else ETHERTYPE_IPV4
        return data
    else:
        raise ParseError(f"unsupported link type {link_type}")

    while ethertype in _VLAN_TYPES:
        if len(data) < offset + 4:
            raise ParseError("short VLAN tag")
        tag, ethertype = struct.unpack_from("!HH", data, offset)
        packet.vlan_ids += (tag & 0x0FFF,)
        offset += 4

    packet.ethertype = ethertype
    return data[offset:]


def parse_arp(data: bytes) -> ARPInfo:
    if len(data) < 28:
        raise ParseError("short ARP message")
    hardware, protocol, hlen, plen, operation = struct.unpack_from("!HHBBH", data)
    if (hardware, protocol, hlen, plen) != (1, ETHERTYPE_IPV4, 6, 4):
        raise ParseError("unsupported ARP format")
    return ARPInfo(
        operation=operation,
        sender_mac=format_mac(data[8:14]),
        sender_ip=socket.inet_ntoa(data[14:18]),
        target_ip=socket.inet_ntoa(data[24:28]),
    )

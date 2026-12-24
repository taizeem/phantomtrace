"""Typed results produced by the parser."""

from dataclasses import dataclass


class ParseError(Exception):
    """The bytes do not form a valid header."""


@dataclass(frozen=True, slots=True)
class ARPInfo:
    operation: int  # 1 request, 2 reply
    sender_mac: str
    sender_ip: str
    target_ip: str


@dataclass(frozen=True, slots=True)
class IPInfo:
    version: int
    src: str
    dst: str
    protocol: int  # 1 ICMP, 6 TCP, 17 UDP, 58 ICMPv6
    ttl: int  # called "hop limit" in IPv6
    fragment_offset: int = 0
    more_fragments: bool = False


@dataclass(frozen=True, slots=True)
class TCPInfo:
    src_port: int
    dst_port: int
    seq: int
    ack: int
    flags: str  # letters from "FSRPAUEC"
    window: int


@dataclass(frozen=True, slots=True)
class UDPInfo:
    src_port: int
    dst_port: int


@dataclass(frozen=True, slots=True)
class ICMPInfo:
    type: int
    code: int


@dataclass(frozen=True, slots=True)
class DNSInfo:
    transaction_id: int
    is_response: bool
    response_code: int
    query_name: str | None
    query_type: int | None


@dataclass(slots=True)
class ParsedPacket:
    """Everything understood about one frame. Missing layers stay None."""

    timestamp_ns: int
    wire_length: int
    src_mac: str | None = None
    dst_mac: str | None = None
    ethertype: int | None = None
    vlan_ids: tuple[int, ...] = ()
    arp: ARPInfo | None = None
    ip: IPInfo | None = None
    tcp: TCPInfo | None = None
    udp: UDPInfo | None = None
    icmp: ICMPInfo | None = None
    dns: DNSInfo | None = None
    payload: bytes = b""  # data after the last header we decoded
    truncated: bool = False
    error: str | None = None

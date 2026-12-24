import pytest
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrHopByHop
from scapy.layers.l2 import ARP, Dot1Q, Ether

from phantomtrace.capture.models import RawPacket
from phantomtrace.parsing.models import ParsedPacket
from phantomtrace.parsing.parser import parse_packet

ETHER = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
IP4 = IP(src="192.0.2.1", dst="192.0.2.2")


def parse(frame: object, link_type: int = 1) -> ParsedPacket:
    data = bytes(frame)  # type: ignore[call-overload]
    return parse_packet(RawPacket(0, data, link_type, len(data)))


def test_tcp() -> None:
    packet = parse(ETHER / IP4 / TCP(sport=1234, dport=80, flags="SA", seq=7) / b"hi")

    assert packet.error is None
    assert packet.ip and packet.ip.src == "192.0.2.1"
    assert packet.tcp
    assert (packet.tcp.src_port, packet.tcp.dst_port) == (1234, 80)
    assert (packet.tcp.flags, packet.tcp.seq) == ("SA", 7)
    assert packet.payload == b"hi"


def test_ethernet_padding_is_not_payload() -> None:
    frame = bytes(ETHER / IP4 / TCP()) + b"\x00" * 6

    assert parse(frame).payload == b""


def test_vlan_and_dns() -> None:
    packet = parse(
        ETHER
        / Dot1Q(vlan=42)
        / IP4
        / UDP(sport=5000, dport=53)
        / DNS(id=9, qd=DNSQR(qname="example.com", qtype="AAAA"))
    )

    assert packet.vlan_ids == (42,)
    assert packet.dns
    assert packet.dns.query_name == "example.com"
    assert (packet.dns.transaction_id, packet.dns.query_type) == (9, 28)


def test_ipv6_with_extension_header() -> None:
    packet = parse(
        ETHER
        / IPv6(src="2001:db8::1", dst="2001:db8::2")
        / IPv6ExtHdrHopByHop()
        / UDP(sport=1, dport=2)
        / b"x"
    )

    assert packet.ip and packet.ip.src == "2001:db8::1"
    assert packet.udp and packet.udp.dst_port == 2
    assert packet.payload == b"x"


def test_arp_icmp_and_raw_ip() -> None:
    arp = parse(ETHER / ARP(psrc="192.0.2.1", pdst="192.0.2.2"))
    icmp = parse(IP4 / ICMP(), link_type=101)

    assert arp.arp and arp.arp.target_ip == "192.0.2.2"
    assert icmp.icmp and icmp.icmp.type == 8


def test_later_fragment_has_no_transport_header() -> None:
    packet = parse(ETHER / IP(proto=17, frag=10) / (b"A" * 32))

    assert packet.udp is None
    assert packet.ip and packet.ip.fragment_offset == 80


@pytest.mark.parametrize(
    "question",
    [
        b"\xc0\x0c",  # pointer to itself
        b"\x01a\xc0\x0c",  # pointer back to the same name
        b"\x3fabc",  # label longer than the data
    ],
)
def test_malicious_dns_names_are_rejected(question: bytes) -> None:
    header = b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"

    packet = parse(ETHER / IP4 / UDP(dport=53) / (header + question))

    assert packet.udp is not None  # earlier layers are kept
    assert packet.dns is None
    assert packet.error


def test_control_characters_in_dns_names_are_escaped() -> None:
    message = b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    message += b"\x04a\x1b.b\x00\x00\x01\x00\x01"

    packet = parse(ETHER / IP4 / UDP(dport=53) / message)

    assert packet.dns and packet.dns.query_name == "a\\027\\046b"

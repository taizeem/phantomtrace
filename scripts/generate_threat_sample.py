"""Write traffic that should trigger alerts to a pcap file. Nothing is sent."""

import argparse
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet
from scapy.utils import PcapWriter

ETHER = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")


def ip(src: str, dst: str) -> Packet:
    return ETHER / IP(src=src, dst=dst)


def threat_frames() -> list[bytes]:
    scanner, client, server = "192.0.2.66", "192.0.2.10", "192.0.2.20"
    # A port scan: 25 connection attempts to different ports.
    frames = [
        ip(scanner, server) / TCP(sport=50000, dport=port, flags="S")
        for port in range(1000, 1025)
    ]
    # An answered Telnet session.
    frames += [
        ip(client, server) / TCP(sport=40000, dport=23, flags="S", seq=1),
        ip(server, client) / TCP(sport=23, dport=40000, flags="SA", seq=9, ack=2),
        ip(client, server) / TCP(sport=40000, dport=23, flags="A", seq=2, ack=10),
    ]
    # A very long DNS name.
    name = ".".join(["a" * 40] * 3) + ".example.com"
    frames.append(
        ip(client, server) / UDP(sport=5353, dport=53) / DNS(qd=DNSQR(qname=name))
    )
    # The same IP address claimed by two different MAC addresses.
    frames += [
        ETHER / ARP(op=2, hwsrc=mac, psrc="192.0.2.1", pdst=client)
        for mac in ("02:00:00:00:00:aa", "02:00:00:00:00:bb")
    ]
    return [bytes(frame) for frame in frames]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    args.output.parent.mkdir(parents=True, exist_ok=True)
    frames = threat_frames()
    with PcapWriter(str(args.output), linktype=1) as writer:
        writer.write_header(None)
        for index, frame in enumerate(frames):
            writer.write_packet(frame, sec=1_700_000_000, usec=index * 1000)
    print(f"wrote {len(frames)} packets to {args.output}")


if __name__ == "__main__":
    main()

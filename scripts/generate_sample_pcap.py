"""Write synthetic traffic to a pcap file. Nothing is sent on the network."""

import argparse
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.utils import PcapWriter


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("-n", "--count", type=int, default=100)
    args = parser.parse_args()

    # 192.0.2.0/24 is reserved for documentation and examples.
    ether = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    base = ether / IP(src="192.0.2.10", dst="192.0.2.20")
    frames = [
        bytes(base / TCP(sport=40000, dport=80, flags="S")),
        bytes(base / UDP(sport=40001, dport=9999) / b"phantomtrace"),
        bytes(base / UDP(sport=40002, dport=53) / DNS(qd=DNSQR(qname="example.com"))),
        bytes(
            ether / ARP(hwsrc="02:00:00:00:00:01", psrc="192.0.2.10", pdst="192.0.2.20")
        ),
    ]

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with PcapWriter(str(args.output), linktype=1) as writer:
        writer.write_header(None)
        for index in range(args.count):
            writer.write_packet(
                frames[index % len(frames)], sec=1_700_000_000, usec=index % 1_000_000
            )
    print(f"wrote {args.count} packets to {args.output}")


if __name__ == "__main__":
    main()

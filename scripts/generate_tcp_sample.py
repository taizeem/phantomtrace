"""Write synthetic TCP conversations to a pcap file. Nothing is sent."""

import argparse
from pathlib import Path

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.utils import PcapWriter

CLIENT, SERVER = "192.0.2.10", "192.0.2.20"


def segment(
    sport: int,
    dport: int,
    flags: str,
    seq: int,
    ack: int = 0,
    data: bytes = b"",
    *,
    reply: bool = False,
) -> bytes:
    src, dst = (SERVER, CLIENT) if reply else (CLIENT, SERVER)
    if reply:
        sport, dport = dport, sport
    frame = (
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src=src, dst=dst)
        / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack)
        / data
    )
    return bytes(frame)


def conversations() -> list[bytes]:
    return [
        # 1. A complete connection: handshake, request, response, close.
        segment(40000, 80, "S", 100),
        segment(40000, 80, "SA", 500, 101, reply=True),
        segment(40000, 80, "A", 101, 501),
        segment(40000, 80, "PA", 101, 501, b"hello"),
        segment(40000, 80, "PA", 501, 106, b"world!", reply=True),
        segment(40000, 80, "FA", 106, 507),
        segment(40000, 80, "FA", 507, 107, reply=True),
        segment(40000, 80, "A", 107, 508),
        # 2. A refused connection.
        segment(40001, 81, "S", 900),
        segment(40001, 81, "RA", 0, 901, reply=True),
        # 3. A SYN that is never answered.
        segment(40002, 82, "S", 1200),
    ]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    args.output.parent.mkdir(parents=True, exist_ok=True)
    frames = conversations()
    with PcapWriter(str(args.output), linktype=1) as writer:
        writer.write_header(None)
        for index, frame in enumerate(frames):
            writer.write_packet(frame, sec=1_700_000_000, usec=index * 1000)
    print(f"wrote {len(frames)} packets to {args.output}")


if __name__ == "__main__":
    main()

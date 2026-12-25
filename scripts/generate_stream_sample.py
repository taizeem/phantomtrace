"""Write one messy TCP conversation to a pcap file. Nothing is sent."""

import argparse
from pathlib import Path

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.utils import PcapWriter

CLIENT, SERVER = ("192.0.2.10", 40000), ("192.0.2.20", 80)


def segment(
    flags: str, seq: int, ack: int = 0, data: bytes = b"", *, reply: bool = False
) -> bytes:
    source, target = (SERVER, CLIENT) if reply else (CLIENT, SERVER)
    frame = (
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src=source[0], dst=target[0])
        / TCP(sport=source[1], dport=target[1], flags=flags, seq=seq, ack=ack)
        / data
    )
    return bytes(frame)


def conversation() -> list[bytes]:
    return [
        segment("S", 100),
        segment("SA", 500, 101, reply=True),
        segment("A", 101, 501),
        # "GET /index HTTP/1.0\r\n\r\n", delivered badly on purpose.
        segment("PA", 111, 501, b" HTTP/1.0\r\n"),  # arrives early
        segment("PA", 101, 501, b"GET /index"),
        segment("PA", 101, 501, b"GET /admin"),  # same place, different bytes
        segment("PA", 122, 501, b"\r\n"),
        segment("PA", 501, 124, b"HTTP/1.0 200 OK\r\n\r\nhello", reply=True),
        segment("FA", 124, 525),
        segment("FA", 525, 125, reply=True),
        segment("A", 125, 526),
    ]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    args.output.parent.mkdir(parents=True, exist_ok=True)
    frames = conversation()
    with PcapWriter(str(args.output), linktype=1) as writer:
        writer.write_header(None)
        for index, frame in enumerate(frames):
            writer.write_packet(frame, sec=1_700_000_000, usec=index * 1000)
    print(f"wrote {len(frames)} packets to {args.output}")


if __name__ == "__main__":
    main()

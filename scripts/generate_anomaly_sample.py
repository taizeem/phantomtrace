"""Write 16 minutes of synthetic traffic with four anomalies. Nothing is sent."""

import argparse
import random
import string
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import PcapWriter

START = 1_700_000_040  # the beginning of a minute
ETHER = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")


def udp(src: str, dst: str, size: int, sport: int = 40000) -> bytes:
    ip = IP(src=src, dst=dst)
    return bytes(ETHER / ip / UDP(sport=sport, dport=9999) / (b"x" * size))


def syn(src: str, dst: str, sport: int) -> bytes:
    ip = IP(src=src, dst=dst)
    return bytes(ETHER / ip / TCP(sport=sport, dport=443, flags="S", seq=sport))


def query(src: str, name: str) -> bytes:
    ip = IP(src=src, dst="192.0.2.53")
    return bytes(ETHER / ip / UDP(sport=5000, dport=53) / DNS(qd=DNSQR(qname=name)))


def traffic() -> list[tuple[float, bytes]]:
    rng = random.Random(8)  # fixed seed: the same file every time
    frames: list[tuple[float, bytes]] = []

    # A workstation behaving normally for 15 minutes, at irregular times.
    for minute in range(15):
        for _ in range(rng.randint(3, 6)):
            at = minute * 60 + rng.uniform(0, 59)
            frames.append((at, udp("192.0.2.10", "192.0.2.20", rng.randint(100, 900))))
        at = minute * 60 + rng.uniform(0, 59)
        frames.append((at, syn("192.0.2.10", "192.0.2.20", 41000 + minute)))

    # Minute 16: the same host sends far more data, to many more peers.
    frames += [
        (900 + i * 0.02, udp("192.0.2.10", "198.51.100.9", 1400)) for i in range(1000)
    ]
    frames += [
        (930 + i * 0.1, udp("192.0.2.10", f"203.0.113.{i}", 20)) for i in range(30)
    ]

    # A second host connects out every 30 seconds, almost exactly.
    frames += [
        (i * 30 + rng.uniform(0, 0.5), syn("192.0.2.66", "198.51.100.7", 42000 + i))
        for i in range(12)
    ]

    # A third host asks for many random-looking names.
    alphabet = string.ascii_lowercase + string.digits
    for i in range(12):
        label = "".join(rng.choice(alphabet) for _ in range(32))
        frames.append((600 + i, query("192.0.2.77", f"{label}.example.net")))

    return sorted(frames)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    args.output.parent.mkdir(parents=True, exist_ok=True)
    frames = traffic()
    with PcapWriter(str(args.output), linktype=1) as writer:
        writer.write_header(None)
        for offset, frame in frames:
            seconds, fraction = divmod(offset, 1)
            writer.write_packet(
                frame, sec=START + int(seconds), usec=int(fraction * 1_000_000)
            )
    print(f"wrote {len(frames)} packets to {args.output}")


if __name__ == "__main__":
    main()

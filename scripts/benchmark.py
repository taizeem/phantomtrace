"""Measure analysis throughput on synthetic traffic, without any disk or network."""

import argparse
from time import perf_counter

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether

from phantomtrace.capture.models import RawPacket
from phantomtrace.config import Settings
from phantomtrace.detection.rules import load_rules
from phantomtrace.pipeline import AnalysisPipeline


def connections(count: int) -> list[RawPacket]:
    """`count` connections of four packets each, spread over time."""
    ether = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    client, server = "192.0.2.10", "192.0.2.20"
    out = ether / IP(src=client, dst=server)
    back = ether / IP(src=server, dst=client)
    template = [
        bytes(out / TCP(sport=1, dport=443, flags="S", seq=100)),
        bytes(back / TCP(sport=443, dport=1, flags="SA", seq=500, ack=101)),
        bytes(out / TCP(sport=1, dport=443, flags="A", seq=101, ack=501)),
        bytes(out / TCP(sport=1, dport=443, flags="PA", seq=101, ack=501)
              / (b"x" * 200)),
    ]  # fmt: skip
    packets = []
    for index in range(count):
        port = (1024 + index % 60_000).to_bytes(2, "big")
        for step, frame in enumerate(template):
            data = bytearray(frame)
            # Ethernet (14) + IPv4 (20): the TCP ports start at byte 34.
            start = 36 if step == 1 else 34
            data[start : start + 2] = port
            when = index * 1_000_000 + step
            packets.append(RawPacket(when, bytes(data), 1, len(data)))
    return packets


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-n", "--connections", type=int, default=25_000)
    args = parser.parse_args()

    packets = connections(args.connections)
    pipeline = AnalysisPipeline(Settings(), load_rules())
    slowest = 0.0
    started = perf_counter()
    for packet in packets:
        before = perf_counter()
        pipeline.handle(packet)
        slowest = max(slowest, perf_counter() - before)
    elapsed = perf_counter() - started

    print(f"packets={len(packets)} seconds={elapsed:.2f}")
    print(f"packets_per_second={len(packets) / elapsed:,.0f}")
    print(f"slowest_packet_ms={slowest * 1000:.1f}")


if __name__ == "__main__":
    main()

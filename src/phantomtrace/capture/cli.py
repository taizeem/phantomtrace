"""The `phantomtrace capture` command."""

import argparse
import asyncio
import signal
import sys
from datetime import UTC, datetime
from pathlib import Path

from phantomtrace.capture.engine import CaptureEngine
from phantomtrace.capture.models import CaptureStats, RawPacket
from phantomtrace.capture.sources import (
    CaptureError,
    LiveSource,
    PacketSource,
    PcapFileSource,
)
from phantomtrace.config import Settings


def positive_int(text: str) -> int:
    value = int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("must be greater than 0")
    return value


def add_arguments(parser: argparse.ArgumentParser) -> None:
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("-r", "--read", type=Path, help="pcap or pcapng file")
    source.add_argument("-i", "--interface", help="live interface, e.g. lo")
    parser.add_argument("-f", "--filter", help="BPF filter (live only)")
    parser.add_argument("-c", "--count", type=positive_int, help="stop after N")
    parser.add_argument("-d", "--duration", type=positive_int, help="seconds")
    parser.add_argument("-q", "--quiet", action="store_true", help="summary only")


def format_packet(packet: RawPacket) -> str:
    when = datetime.fromtimestamp(packet.timestamp_ns / 1e9, tz=UTC)
    return (
        f"{when.isoformat(timespec='microseconds')}  "
        f"link={packet.link_type} len={packet.wire_length}"
    )


async def _capture(engine: CaptureEngine, args: argparse.Namespace) -> CaptureStats:
    # Turn Ctrl+C into a clean stop so the summary is still printed.
    asyncio.get_running_loop().add_signal_handler(signal.SIGINT, engine.stop)

    def handle(packet: RawPacket) -> None:
        if not args.quiet:
            print(format_packet(packet))

    return await engine.run(handle, limit=args.count, duration=args.duration)


def run(args: argparse.Namespace, settings: Settings) -> int:
    if args.filter and args.read:
        print("error: --filter works only with --interface", file=sys.stderr)
        return 2

    source: PacketSource
    if args.read:
        source = PcapFileSource(args.read)
    else:
        source = LiveSource(args.interface, args.filter)

    engine = CaptureEngine(source, settings.queue_max_size)
    try:
        stats = asyncio.run(_capture(engine, args))
    except CaptureError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    kernel = "n/a" if stats.kernel_dropped is None else stats.kernel_dropped
    print(
        f"received={stats.received} delivered={stats.delivered} "
        f"dropped={stats.dropped} kernel_dropped={kernel}"
    )
    return 0

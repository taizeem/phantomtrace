"""The `phantomtrace capture` command."""

import argparse
import asyncio
import signal
import sys
from collections.abc import Mapping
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
from phantomtrace.parsing.summary import format_summary
from phantomtrace.pipeline import Analysis, AnalysisPipeline
from phantomtrace.reassembly.export import StreamExporter
from phantomtrace.reassembly.reassembler import ReconstructedConnection
from phantomtrace.tracking.models import ConnectionEvent, Endpoint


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
    parser.add_argument("-q", "--quiet", action="store_true", help="hide packets")
    parser.add_argument(
        "-C", "--connections", action="store_true", help="show TCP connections"
    )
    parser.add_argument(
        "-S", "--streams", action="store_true", help="show reconstructed streams"
    )
    parser.add_argument(
        "--extract", type=Path, metavar="DIR", help="save payloads to a new directory"
    )


def format_endpoint(endpoint: Endpoint) -> str:
    address, port = endpoint
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


def format_event(event: ConnectionEvent) -> str:
    conn = event.connection
    client, server = format_endpoint(conn.client), format_endpoint(conn.server)
    text = f"  * {event.kind:<11} {client} -> {server}"
    if event.kind == "closed":
        seconds = (conn.last_seen_ns - conn.first_seen_ns) / 1e9
        sent, got = conn.client_side.payload_bytes, conn.server_side.payload_bytes
        text += f" reason={event.reason} sent={sent} got={got} secs={seconds:.3f}"
    return text


def format_stream(result: ReconstructedConnection) -> str:
    conn = result.connection
    client, server = format_endpoint(conn.client), format_endpoint(conn.server)
    lines = []
    for source, target, stream in (
        (client, server, result.client),
        (server, client, result.server),
    ):
        if not stream.total_bytes:
            continue
        lines.append(
            f"  ~ stream      {source} -> {target} bytes={stream.total_bytes} "
            f"gaps={len(stream.gaps)} conflicts={stream.conflicts} "
            f"truncated={stream.truncated}\n"
            f"                sha256={stream.sha256}"
        )
    return "\n".join(lines)


def report(
    result: Analysis, args: argparse.Namespace, exporter: StreamExporter | None
) -> None:
    if result.packet and not args.quiet:
        print(format_summary(result.packet))
    if args.connections:
        for event in result.events:
            print(format_event(event))
    for stream in result.streams:
        if args.streams:
            print(format_stream(stream))
        if exporter:
            exporter.write(stream)


async def _capture(
    engine: CaptureEngine,
    args: argparse.Namespace,
    pipeline: AnalysisPipeline,
    exporter: StreamExporter | None,
) -> CaptureStats:
    # Turn Ctrl+C into a clean stop so the summary is still printed.
    asyncio.get_running_loop().add_signal_handler(signal.SIGINT, engine.stop)

    def handle(raw: RawPacket) -> None:
        report(pipeline.handle(raw), args, exporter)

    return await engine.run(handle, limit=args.count, duration=args.duration)


def _format_counts(counts: Mapping[str, int]) -> str:
    return " ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "none"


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
    pipeline = AnalysisPipeline(settings)
    try:
        exporter = StreamExporter(args.extract) if args.extract else None
        stats = asyncio.run(_capture(engine, args, pipeline, exporter))
        report(pipeline.flush(), args, exporter)
    except (CaptureError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    kernel = "n/a" if stats.kernel_dropped is None else stats.kernel_dropped
    print(
        f"received={stats.received} delivered={stats.delivered} "
        f"dropped={stats.dropped} kernel_dropped={kernel}"
    )
    print("protocols:", _format_counts(pipeline.protocols))
    print("connections:", _format_counts(pipeline.tracker.stats))
    return 0

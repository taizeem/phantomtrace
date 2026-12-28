"""The `phantomtrace capture` command."""

import argparse
import asyncio
import signal
import sys
from contextlib import closing
from pathlib import Path
from time import time_ns

import psycopg
import redis

from phantomtrace import __version__
from phantomtrace.capture.engine import CaptureEngine
from phantomtrace.capture.models import CaptureStats, RawPacket
from phantomtrace.capture.output import Reporter, format_counts, format_top
from phantomtrace.capture.sources import (
    CaptureError,
    LiveSource,
    PacketSource,
    PcapFileSource,
)
from phantomtrace.config import Settings
from phantomtrace.detection.rules import Rule, RuleError, load_rules
from phantomtrace.forensics.recorder import Recorder, file_sha256
from phantomtrace.forensics.store import EvidenceError, EvidenceStore
from phantomtrace.pipeline import AnalysisPipeline
from phantomtrace.realtime.publisher import EventPublisher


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
    parser.add_argument("-F", "--flows", action="store_true", help="show flows")
    parser.add_argument(
        "--flows-out", type=Path, metavar="FILE", help="save flows as JSON Lines"
    )
    parser.add_argument(
        "--top", type=positive_int, metavar="N", help="show the N busiest"
    )
    parser.add_argument(
        "--rules",
        type=Path,
        action="append",
        default=[],
        metavar="FILE",
        help="extra TOML rule file (may be repeated)",
    )
    parser.add_argument(
        "--alerts-out", type=Path, metavar="FILE", help="save alerts as JSON Lines"
    )
    parser.add_argument(
        "--case", metavar="NAME", help="store evidence in the database as a new case"
    )
    parser.add_argument(
        "--publish", action="store_true", help="send live events to the API"
    )


async def _capture(
    engine: CaptureEngine,
    args: argparse.Namespace,
    pipeline: AnalysisPipeline,
    reporter: Reporter,
    recorder: Recorder | None,
    publisher: EventPublisher | None,
) -> CaptureStats:
    # Turn Ctrl+C into a clean stop so the summary is still printed.
    asyncio.get_running_loop().add_signal_handler(signal.SIGINT, engine.stop)

    def handle(raw: RawPacket) -> None:
        result = pipeline.handle(raw)
        reporter.report(result)
        if recorder:
            recorder.record(result)
        if publisher:  # after recording, so announced alerts are already saved
            publisher.publish(result, pipeline.protocols)

    return await engine.run(handle, limit=args.count, duration=args.duration)


def _start_case(
    store: EvidenceStore, args: argparse.Namespace, rules: list[Rule]
) -> Recorder:
    source = str(args.read) if args.read else f"interface {args.interface}"
    digest = file_sha256(args.read) if args.read else None
    writer = store.create_case(args.case, source, digest)
    # Record how the analysis was done, so it can be repeated.
    writer.add(
        "run",
        time_ns(),
        {
            "version": __version__,
            "source": source,
            "source_sha256": digest,
            "filter": args.filter,
            "rules": [rule.model_dump() for rule in rules],
        },
    )
    return Recorder(writer)


def run(args: argparse.Namespace, settings: Settings) -> int:
    if args.filter and args.read:
        print("error: --filter works only with --interface", file=sys.stderr)
        return 2

    try:
        rules = load_rules(args.rules)
    except RuleError as error:
        print(f"rule error: {error}", file=sys.stderr)
        return 2

    source: PacketSource
    if args.read:
        source = PcapFileSource(args.read)
    else:
        source = LiveSource(args.interface, args.filter)

    engine = CaptureEngine(source, settings.queue_max_size)
    pipeline = AnalysisPipeline(settings, rules)
    store: EvidenceStore | None = None
    recorder: Recorder | None = None
    publisher: EventPublisher | None = None
    try:
        if args.publish:
            publisher = EventPublisher(settings, args.case)
        if args.case:
            store = EvidenceStore(settings)  # fail before capturing anything
            recorder = _start_case(store, args, rules)
        with closing(Reporter(args)) as reporter:
            stats = asyncio.run(
                _capture(engine, args, pipeline, reporter, recorder, publisher)
            )
            final = pipeline.flush()
            reporter.report(final)
            if recorder:
                recorder.record(final)
                recorder.finish(stats)
                writer = recorder.writer
                print(f"case {writer.name} sealed: head={writer.head}")
            if publisher:
                publisher.publish(final, pipeline.protocols)
                publisher.finish(stats, pipeline.protocols)
                print(f"published={publisher.published} failed={publisher.failed}")
    except (
        CaptureError,
        EvidenceError,
        psycopg.Error,
        redis.RedisError,
        OSError,
    ) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    finally:
        if store:
            store.close()

    kernel = "n/a" if stats.kernel_dropped is None else stats.kernel_dropped
    print(
        f"received={stats.received} delivered={stats.delivered} "
        f"dropped={stats.dropped} kernel_dropped={kernel}"
    )
    print("protocols:", format_counts(pipeline.protocols))
    print("connections:", format_counts(pipeline.tracker.stats))
    print("alerts:", format_counts(pipeline.alerts))
    if args.top:
        print(format_top(pipeline.traffic, args.top))
    return 0

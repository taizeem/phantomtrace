"""Connect the analysis stages, independently of any user interface."""

from collections import Counter
from dataclasses import dataclass

from phantomtrace.capture.models import RawPacket
from phantomtrace.config import Settings
from phantomtrace.parsing.models import ParsedPacket
from phantomtrace.parsing.parser import parse_packet
from phantomtrace.parsing.summary import protocol_name
from phantomtrace.reassembly.reassembler import (
    ReconstructedConnection,
    StreamReassembler,
)
from phantomtrace.tracking.models import ConnectionEvent
from phantomtrace.tracking.tracker import ConnectionTracker


@dataclass(frozen=True, slots=True)
class Analysis:
    packet: ParsedPacket | None  # None for the final flush
    events: list[ConnectionEvent]
    streams: list[ReconstructedConnection]


class AnalysisPipeline:
    def __init__(self, settings: Settings) -> None:
        self.protocols: Counter[str] = Counter()
        self.tracker = ConnectionTracker(
            max_connections=settings.tcp_max_connections,
            idle_timeout=settings.tcp_idle_timeout,
            handshake_timeout=settings.tcp_handshake_timeout,
            closed_linger=settings.tcp_closed_linger,
        )
        self.reassembler = StreamReassembler(
            max_stream_bytes=settings.stream_max_bytes,
            max_pending_bytes=settings.stream_max_pending_bytes,
            max_total_bytes=settings.stream_max_total_bytes,
        )

    def handle(self, raw: RawPacket) -> Analysis:
        packet = parse_packet(raw)
        self.protocols[protocol_name(packet)] += 1
        if packet.error:
            self.protocols["errors"] += 1
        events = self.tracker.process(packet)
        streams = self.reassembler.process(packet, events)
        return Analysis(packet, events, streams)

    def flush(self) -> Analysis:
        """Call once when input ends."""
        events = self.tracker.flush()
        return Analysis(None, events, self.reassembler.close_all(events))

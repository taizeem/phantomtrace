"""Connect the analysis stages, independently of any user interface."""

from collections import Counter
from dataclasses import dataclass

from phantomtrace.capture.models import RawPacket
from phantomtrace.config import Settings
from phantomtrace.parsing.models import ParsedPacket
from phantomtrace.parsing.parser import parse_packet
from phantomtrace.parsing.summary import protocol_name
from phantomtrace.tracking.models import ConnectionEvent
from phantomtrace.tracking.tracker import ConnectionTracker


@dataclass(frozen=True, slots=True)
class Analysis:
    packet: ParsedPacket
    events: list[ConnectionEvent]


class AnalysisPipeline:
    def __init__(self, settings: Settings) -> None:
        self.protocols: Counter[str] = Counter()
        self.tracker = ConnectionTracker(
            max_connections=settings.tcp_max_connections,
            idle_timeout=settings.tcp_idle_timeout,
            handshake_timeout=settings.tcp_handshake_timeout,
            closed_linger=settings.tcp_closed_linger,
        )

    def handle(self, raw: RawPacket) -> Analysis:
        packet = parse_packet(raw)
        self.protocols[protocol_name(packet)] += 1
        if packet.error:
            self.protocols["errors"] += 1
        return Analysis(packet, self.tracker.process(packet))

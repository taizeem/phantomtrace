"""Connect the analysis stages, independently of any user interface."""

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass

from phantomtrace.anomaly.engine import AnomalyEngine
from phantomtrace.anomaly.volume import VolumeMonitor
from phantomtrace.capture.models import RawPacket
from phantomtrace.config import Settings
from phantomtrace.detection.engine import DetectionEngine
from phantomtrace.detection.models import Alert
from phantomtrace.detection.rules import Rule
from phantomtrace.flows.models import Flow
from phantomtrace.flows.summary import TrafficSummary
from phantomtrace.flows.table import FlowTable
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
    flows: list[Flow]
    alerts: list[Alert]


class AnalysisPipeline:
    def __init__(self, settings: Settings, rules: Sequence[Rule]) -> None:
        self.detection = DetectionEngine(rules)
        self.alerts: Counter[str] = Counter()  # by severity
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
        self.flows = FlowTable(
            max_flows=settings.flow_max_entries,
            idle_timeout=settings.flow_idle_timeout,
            active_timeout=settings.flow_active_timeout,
        )
        self.traffic = TrafficSummary()
        self.anomaly = AnomalyEngine(
            VolumeMonitor(
                window_seconds=settings.anomaly_window_seconds,
                min_history=settings.anomaly_min_history,
                threshold=settings.anomaly_threshold,
                min_bytes=settings.anomaly_min_bytes,
            )
        )

    def handle(self, raw: RawPacket) -> Analysis:
        packet = parse_packet(raw)
        self.protocols[protocol_name(packet)] += 1
        if packet.error:
            self.protocols["errors"] += 1
        events = self.tracker.process(packet)
        streams = self.reassembler.process(packet, events)
        flows = self.flows.process(packet)
        return self._result(packet, events, streams, flows)

    def flush(self) -> Analysis:
        """Call once when input ends."""
        events = self.tracker.flush()
        streams = self.reassembler.close_all(events)
        return self._result(None, events, streams, self.flows.flush())

    def _result(
        self,
        packet: ParsedPacket | None,
        events: list[ConnectionEvent],
        streams: list[ReconstructedConnection],
        flows: list[Flow],
    ) -> Analysis:
        for flow in flows:
            self.traffic.add(flow)
        alerts = self.detection.process(packet, streams, flows)
        # No packet means input has ended: judge the unfinished windows.
        alerts += self.anomaly.process(packet) if packet else self.anomaly.flush()
        self.alerts.update(alert.severity for alert in alerts)
        return Analysis(packet, events, streams, flows, alerts)

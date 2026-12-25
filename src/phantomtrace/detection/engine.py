"""Evaluate rules, plus the one check that needs its own state."""

from collections import OrderedDict, defaultdict
from collections.abc import Sequence
from itertools import count

from phantomtrace.detection.events import (
    Event,
    flow_event,
    packet_events,
    stream_events,
)
from phantomtrace.detection.models import Alert
from phantomtrace.detection.rules import Rule
from phantomtrace.detection.window import Cooldown, SlidingWindow
from phantomtrace.flows.models import Flow
from phantomtrace.parsing.models import ParsedPacket
from phantomtrace.reassembly.reassembler import ReconstructedConnection

_MAX_ARP_ENTRIES = 10_000


class DetectionEngine:
    def __init__(self, rules: Sequence[Rule]) -> None:
        self._rules: defaultdict[str, list[Rule]] = defaultdict(list)
        for rule in rules:
            self._rules[rule.on].append(rule)
        self._window = SlidingWindow()
        self._cooldown = Cooldown()
        self._sequence = count()  # makes every event distinct when counting
        self._arp: OrderedDict[str, str] = OrderedDict()  # IP -> MAC

    def process(
        self,
        packet: ParsedPacket | None,
        streams: list[ReconstructedConnection],
        flows: list[Flow],
    ) -> list[Alert]:
        alerts: list[Alert] = []
        if packet:
            alerts += self._check_arp(packet)
            for kind, event in packet_events(packet):
                alerts += self._evaluate(kind, event, packet.timestamp_ns)
        for flow in flows:
            alerts += self._evaluate("flow", flow_event(flow), flow.last_ns)
        for result in streams:
            when = result.connection.last_seen_ns
            for event, digest in stream_events(result):
                alerts += self._evaluate("stream", event, when, sha256=digest)
        return alerts

    def _evaluate(
        self, kind: str, event: Event, now: int, **extra: object
    ) -> list[Alert]:
        alerts = []
        for rule in self._rules.get(kind, []):
            if not all(condition.matches(event) for condition in rule.match):
                continue
            key = (rule.id, *(event[name] for name in rule.group_by))
            # Evidence names what matched, but never copies payload data.
            names = [c.field for c in rule.match] + rule.group_by
            hidden = ("data", "src_ip", "dst_ip")  # payload, or shown already
            evidence = {n: event[n] for n in names if n not in hidden} | extra

            limit = rule.threshold
            if limit:
                value = (
                    event[limit.distinct] if limit.distinct else next(self._sequence)
                )
                seen = self._window.add(
                    key, value, now, limit.window_seconds, limit.count
                )
                if seen < limit.count:
                    continue
                evidence["count"] = seen
                if limit.distinct:  # the last value alone would mislead
                    evidence.pop(limit.distinct, None)

            if self._cooldown.allow(key, now, rule.cooldown_seconds):
                alerts.append(
                    Alert(
                        timestamp_ns=now,
                        rule_id=rule.id,
                        title=rule.title,
                        severity=rule.severity,
                        source=str(event["src_ip"]),
                        target=str(event["dst_ip"]),
                        evidence=evidence,
                    )
                )
        return alerts

    def _check_arp(self, packet: ParsedPacket) -> list[Alert]:
        """Report an IP address that moves to a different MAC address."""
        arp = packet.arp
        if arp is None or arp.sender_ip == "0.0.0.0":
            return []
        previous = self._arp.get(arp.sender_ip)
        self._arp[arp.sender_ip] = arp.sender_mac
        self._arp.move_to_end(arp.sender_ip)
        if len(self._arp) > _MAX_ARP_ENTRIES:
            self._arp.popitem(last=False)

        if previous is None or previous == arp.sender_mac:
            return []
        key = ("arp-address-change", arp.sender_ip)
        if not self._cooldown.allow(key, packet.timestamp_ns, 60):
            return []
        return [
            Alert(
                timestamp_ns=packet.timestamp_ns,
                rule_id="arp-address-change",
                title="IP address moved to a different MAC",
                severity="high",
                source=arp.sender_ip,
                target=arp.target_ip,
                evidence={"old_mac": previous, "new_mac": arp.sender_mac},
            )
        ]

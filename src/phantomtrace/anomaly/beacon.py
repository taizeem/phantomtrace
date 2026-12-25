"""Spot connections that repeat at suspiciously regular intervals."""

from collections import OrderedDict, deque
from itertools import pairwise
from statistics import fmean, pstdev

from phantomtrace.detection.models import Alert
from phantomtrace.detection.window import Cooldown
from phantomtrace.parsing.models import ParsedPacket

_NS = 1_000_000_000
_MAX_KEYS = 10_000
_SAMPLES = 20
_MIN_SAMPLES = 8
_MIN_INTERVAL = 5.0  # seconds
_MAX_VARIATION = 0.1  # standard deviation divided by the mean


class BeaconMonitor:
    def __init__(self) -> None:
        self._starts: OrderedDict[tuple[str, str, int], deque[int]] = OrderedDict()
        self._cooldown = Cooldown()

    def process(self, packet: ParsedPacket) -> list[Alert]:
        ip, tcp = packet.ip, packet.tcp
        # Only new connection attempts: SYN without ACK.
        if ip is None or tcp is None or "S" not in tcp.flags or "A" in tcp.flags:
            return []
        key = (ip.src, ip.dst, tcp.dst_port)
        times = self._starts.setdefault(key, deque(maxlen=_SAMPLES))
        self._starts.move_to_end(key)
        if len(self._starts) > _MAX_KEYS:
            self._starts.popitem(last=False)

        now = packet.timestamp_ns
        if times and now - times[-1] < _NS:  # a retransmitted or parallel SYN
            return []
        times.append(now)
        if len(times) < _MIN_SAMPLES:
            return []

        gaps = [(later - earlier) / _NS for earlier, later in pairwise(times)]
        mean = fmean(gaps)
        variation = pstdev(gaps) / mean
        if mean < _MIN_INTERVAL or variation > _MAX_VARIATION:
            return []
        if not self._cooldown.allow(key, now, 3600):
            return []
        return [
            Alert(
                timestamp_ns=now,
                rule_id="anomaly-beacon",
                title="Connections repeat at regular intervals",
                severity="low",
                source=ip.src,
                target=ip.dst,
                evidence={
                    "dst_port": tcp.dst_port,
                    "interval_seconds": round(mean, 1),
                    "variation": round(variation, 3),
                    "samples": len(times),
                },
            )
        ]

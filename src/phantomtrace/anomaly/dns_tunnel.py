"""Spot many random-looking subdomains, a sign of data carried inside DNS."""

from collections import Counter
from math import log2

from phantomtrace.detection.models import Alert
from phantomtrace.detection.window import Cooldown, SlidingWindow
from phantomtrace.parsing.models import ParsedPacket

_MIN_LENGTH = 20
_MIN_ENTROPY = 3.5  # bits per character
_UNIQUE_NAMES = 10
_WINDOW_SECONDS = 60


def entropy(text: str) -> float:
    """Shannon entropy: higher means the characters are less predictable."""
    if not text:
        return 0.0
    total = len(text)
    return -sum(n / total * log2(n / total) for n in Counter(text).values())


class DnsTunnelMonitor:
    def __init__(self) -> None:
        self._window = SlidingWindow()
        self._cooldown = Cooldown()

    def process(self, packet: ParsedPacket) -> list[Alert]:
        ip, dns = packet.ip, packet.dns
        if ip is None or dns is None or dns.is_response or not dns.query_name:
            return []
        labels = dns.query_name.lower().split(".")
        # A simplification: treats the last two labels as the registered domain.
        parent, prefix = ".".join(labels[-2:]), "".join(labels[:-2])
        if len(prefix) < _MIN_LENGTH or entropy(prefix) < _MIN_ENTROPY:
            return []

        key = (ip.src, parent)
        now = packet.timestamp_ns
        seen = self._window.add(key, prefix, now, _WINDOW_SECONDS, _UNIQUE_NAMES)
        if seen < _UNIQUE_NAMES or not self._cooldown.allow(key, now, 600):
            return []
        return [
            Alert(
                timestamp_ns=now,
                rule_id="anomaly-dns-tunnel",
                title="Many random-looking subdomains of one domain",
                severity="medium",
                source=ip.src,
                target=parent,
                evidence={"unique_names": seen, "window_seconds": _WINDOW_SECONDS},
            )
        ]

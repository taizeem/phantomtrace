"""Compare each host's activity per time window with its own history."""

from collections import OrderedDict, deque
from dataclasses import dataclass, field
from statistics import median

from phantomtrace.detection.models import Alert
from phantomtrace.parsing.models import ParsedPacket

_NS = 1_000_000_000
_MAX_HOSTS = 10_000
_MAX_PEERS = 1_000
_HISTORY = 60  # active windows remembered per host and feature


def robust_score(value: float, history: list[float]) -> tuple[float, float]:
    """How far above typical `value` is. Returns (score, median).

    The median and MAD are barely moved by a few extreme values.
    """
    middle = median(history)
    mad = median(abs(item - middle) for item in history)
    # 1.4826 makes MAD comparable to a standard deviation. The other two
    # terms stop a perfectly steady host from making any change look huge.
    scale = max(1.4826 * mad, 0.1 * middle, 1.0)
    return (value - middle) / scale, middle


@dataclass(slots=True)
class _Window:
    bytes_sent: int = 0
    connections: int = 0
    dns_queries: int = 0
    peers: set[str] = field(default_factory=set)

    def features(self) -> dict[str, int]:
        return {
            "bytes_sent": self.bytes_sent,
            "peers": len(self.peers),
            "connections": self.connections,
            "dns_queries": self.dns_queries,
        }


@dataclass(slots=True)
class _Host:
    current: _Window | None = None
    history: dict[str, deque[float]] = field(default_factory=dict)


class VolumeMonitor:
    def __init__(
        self,
        *,
        window_seconds: int = 60,
        min_history: int = 10,
        threshold: float = 6.0,
        min_bytes: int = 1_000_000,
    ) -> None:
        self.window_seconds = window_seconds
        self.min_history = min_history
        self.threshold = threshold
        # Below these, a change is too small to matter however unusual.
        self.floors = {
            "bytes_sent": min_bytes,
            "peers": 20,
            "connections": 50,
            "dns_queries": 100,
        }
        self._hosts: OrderedDict[str, _Host] = OrderedDict()
        self._window_index: int | None = None

    def process(self, packet: ParsedPacket) -> list[Alert]:
        ip = packet.ip
        if ip is None:
            return []
        alerts: list[Alert] = []
        index = packet.timestamp_ns // (self.window_seconds * _NS)
        if self._window_index is None:
            self._window_index = index
        elif index > self._window_index:  # late packets join the current window
            alerts = self.flush()
            self._window_index = index

        host = self._hosts.setdefault(ip.src, _Host())
        self._hosts.move_to_end(ip.src)
        if len(self._hosts) > _MAX_HOSTS:
            self._hosts.popitem(last=False)
        window = host.current = host.current or _Window()

        window.bytes_sent += packet.wire_length
        if len(window.peers) < _MAX_PEERS:
            window.peers.add(ip.dst)
        tcp = packet.tcp
        if tcp and "S" in tcp.flags and "A" not in tcp.flags:
            window.connections += 1
        if packet.dns and not packet.dns.is_response:
            window.dns_queries += 1
        return alerts

    def flush(self) -> list[Alert]:
        """Judge the open windows, then add them to each host's history."""
        if self._window_index is None:
            return []
        start_ns = self._window_index * self.window_seconds * _NS
        alerts = []
        for address, host in self._hosts.items():
            if host.current is None:
                continue
            for name, value in host.current.features().items():
                history = host.history.setdefault(name, deque(maxlen=_HISTORY))
                if len(history) >= self.min_history and value >= self.floors[name]:
                    score, typical = robust_score(value, list(history))
                    if score >= self.threshold:
                        alerts.append(
                            self._alert(address, name, value, typical, score, start_ns)
                        )
                history.append(value)
            host.current = None
        return alerts

    def _alert(
        self,
        address: str,
        name: str,
        value: int,
        typical: float,
        score: float,
        start_ns: int,
    ) -> Alert:
        return Alert(
            timestamp_ns=start_ns,
            rule_id=f"anomaly-{name.replace('_', '-')}",
            title=f"Unusually high {name.replace('_', ' ')} for this host",
            severity="medium",
            source=address,
            target="*",
            evidence={
                "observed": value,
                "typical": typical,
                "score": round(score, 1),
                "window_seconds": self.window_seconds,
            },
        )

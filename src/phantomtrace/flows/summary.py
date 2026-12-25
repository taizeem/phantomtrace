"""Running totals over finished flows: top hosts and services."""

from collections import Counter

from phantomtrace.flows.models import Flow

_PROTOCOL_NAMES = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmpv6"}


def protocol_label(number: int) -> str:
    return _PROTOCOL_NAMES.get(number, str(number))


class TrafficSummary:
    """Totals are exact until `max_keys` is exceeded, then approximate."""

    def __init__(self, max_keys: int = 20_000) -> None:
        self.max_keys = max_keys
        self.flows = 0
        self.host_bytes: Counter[str] = Counter()
        self.service_bytes: Counter[str] = Counter()

    def add(self, flow: Flow) -> None:
        self.flows += 1
        for address, _ in (flow.initiator, flow.responder):
            self.host_bytes[address] += flow.total_bytes
        service = protocol_label(flow.protocol)
        if flow.responder[1]:
            service += f"/{flow.responder[1]}"
        self.service_bytes[service] += flow.total_bytes
        self.host_bytes = self._prune(self.host_bytes)
        self.service_bytes = self._prune(self.service_bytes)

    def _prune(self, counts: Counter[str]) -> Counter[str]:
        if len(counts) <= self.max_keys:
            return counts
        return Counter(dict(counts.most_common(self.max_keys // 2)))

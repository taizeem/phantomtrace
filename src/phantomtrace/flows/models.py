"""The flow record."""

from dataclasses import dataclass, field
from datetime import UTC, datetime

Endpoint = tuple[str, int]  # (IP address, port); port is 0 if there is none
FlowKey = tuple[tuple[int, ...], int, Endpoint, Endpoint]


def iso_time(timestamp_ns: int) -> str:
    return datetime.fromtimestamp(timestamp_ns / 1e9, tz=UTC).isoformat()


@dataclass(slots=True)
class Flow:
    """Traffic between two endpoints using one protocol."""

    protocol: int
    initiator: Endpoint
    responder: Endpoint
    first_ns: int
    last_ns: int
    vlan_ids: tuple[int, ...] = ()
    packets_out: int = 0  # initiator to responder
    packets_in: int = 0
    bytes_out: int = 0  # bytes on the wire, headers included
    bytes_in: int = 0
    tcp_flags: set[str] = field(default_factory=set)
    fin_from: set[Endpoint] = field(default_factory=set)
    dns_names: set[str] = field(default_factory=set)
    end_reason: str = ""  # idle, active, reused, evicted or shutdown

    @property
    def total_bytes(self) -> int:
        return self.bytes_out + self.bytes_in

    @property
    def duration_seconds(self) -> float:
        return (self.last_ns - self.first_ns) / 1e9

    @property
    def tcp_finished(self) -> bool:
        return "R" in self.tcp_flags or len(self.fin_from) == 2

    def to_dict(self) -> dict[str, object]:
        return {
            "protocol": self.protocol,
            "initiator_ip": self.initiator[0],
            "initiator_port": self.initiator[1],
            "responder_ip": self.responder[0],
            "responder_port": self.responder[1],
            "vlan_ids": list(self.vlan_ids),
            "start": iso_time(self.first_ns),
            "end": iso_time(self.last_ns),
            "duration_seconds": self.duration_seconds,
            "packets_out": self.packets_out,
            "packets_in": self.packets_in,
            "bytes_out": self.bytes_out,
            "bytes_in": self.bytes_in,
            "tcp_flags": "".join(sorted(self.tcp_flags)),
            "dns_names": sorted(self.dns_names),
            "end_reason": self.end_reason,
        }

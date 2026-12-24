"""Connection state and the events the tracker reports."""

from dataclasses import dataclass, field
from enum import StrEnum

Endpoint = tuple[str, int]  # (IP address, port)
ConnectionKey = tuple[tuple[int, ...], Endpoint, Endpoint]  # VLANs, low, high


class State(StrEnum):
    SYN_SENT = "syn_sent"
    SYN_RECEIVED = "syn_received"
    ESTABLISHED = "established"
    MIDSTREAM = "midstream"  # we missed the start
    CLOSING = "closing"  # at least one FIN seen
    CLOSED = "closed"
    RESET = "reset"


@dataclass(slots=True)
class Side:
    """What one endpoint has sent."""

    isn: int | None = None  # initial sequence number
    next_seq: int | None = None  # one past the highest sequence number seen
    fin_end: int | None = None  # acknowledgement number that covers its FIN
    fin_acked: bool = False
    packets: int = 0
    payload_bytes: int = 0  # includes retransmitted bytes
    retransmissions: int = 0


@dataclass(slots=True)
class Connection:
    client: Endpoint
    server: Endpoint
    state: State
    first_seen_ns: int
    last_seen_ns: int
    client_side: Side = field(default_factory=Side)
    server_side: Side = field(default_factory=Side)

    @property
    def is_finished(self) -> bool:
        return self.state in (State.CLOSED, State.RESET)


@dataclass(frozen=True, slots=True)
class ConnectionEvent:
    kind: str  # "opened", "established" or "closed"
    connection: Connection
    reason: str = ""  # for "closed": fin, reset, idle, evicted, replaced, shutdown

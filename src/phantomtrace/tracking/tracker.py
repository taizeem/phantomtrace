"""Follow TCP connections as a passive observer."""

from collections import Counter, OrderedDict

from phantomtrace.parsing.models import ParsedPacket, TCPInfo
from phantomtrace.tracking.models import (
    Connection,
    ConnectionEvent,
    ConnectionKey,
    Endpoint,
    Side,
    State,
)

_NS = 1_000_000_000
_SEQ_SPACE = 2**32
_RST_TOLERANCE = 2**24  # how far a reset may be from the expected number


def seq_add(seq: int, amount: int) -> int:
    return (seq + amount) % _SEQ_SPACE


def seq_diff(a: int, b: int) -> int:
    """Signed distance a - b, allowing for wrap-around at 2**32."""
    return (a - b + _SEQ_SPACE // 2) % _SEQ_SPACE - _SEQ_SPACE // 2


class ConnectionTracker:
    def __init__(
        self,
        *,
        max_connections: int = 50_000,
        idle_timeout: int = 300,
        handshake_timeout: int = 30,
        closed_linger: int = 30,
    ) -> None:
        self.max_connections = max_connections
        self.stats: Counter[str] = Counter()
        self._idle_ns = idle_timeout * _NS
        self._handshake_ns = handshake_timeout * _NS
        self._linger_ns = closed_linger * _NS
        # Ordered from least to most recently active.
        self._table: OrderedDict[ConnectionKey, Connection] = OrderedDict()
        self._next_sweep_ns = 0

    def __len__(self) -> int:
        return len(self._table)

    def process(self, packet: ParsedPacket) -> list[ConnectionEvent]:
        """Update state with one packet and report what changed."""
        ip, tcp = packet.ip, packet.tcp
        if ip is None or tcp is None:
            return []

        now = packet.timestamp_ns
        events: list[ConnectionEvent] = []
        self._sweep(now, events)

        source, destination = (ip.src, tcp.src_port), (ip.dst, tcp.dst_port)
        low, high = sorted((source, destination))
        key = (packet.vlan_ids, low, high)

        connection = self._table.get(key)
        if connection is not None and self._expired(connection, now):
            self._remove(key, "idle", events)
            connection = None
        if connection is not None and self._is_new_attempt(connection, tcp):
            self._remove(key, "replaced", events)
            connection = None
        if connection is None:
            connection = self._create(key, source, destination, tcp, now, events)
            if connection is None:
                return events

        self._update(connection, source, tcp, len(packet.payload), events)
        connection.last_seen_ns = max(connection.last_seen_ns, now)
        self._table.move_to_end(key)
        return events

    def flush(self) -> list[ConnectionEvent]:
        """Forget everything, reporting connections that were still open."""
        events: list[ConnectionEvent] = []
        for key in list(self._table):
            self._remove(key, "shutdown", events)
        return events

    def _create(
        self,
        key: ConnectionKey,
        source: Endpoint,
        destination: Endpoint,
        tcp: TCPInfo,
        now: int,
        events: list[ConnectionEvent],
    ) -> Connection | None:
        if "R" in tcp.flags:  # a lone reset tells us of no connection
            return None

        client, server, state = source, destination, State.MIDSTREAM
        if "S" in tcp.flags and "A" not in tcp.flags:
            state = State.SYN_SENT
        elif "S" in tcp.flags:  # we saw the reply first
            client, server, state = destination, source, State.SYN_RECEIVED

        if len(self._table) >= self.max_connections:
            self._remove(next(iter(self._table)), "evicted", events)

        connection = Connection(client, server, state, now, now)
        self._table[key] = connection
        self.stats["opened"] += 1
        events.append(ConnectionEvent("opened", connection))
        return connection

    def _update(
        self,
        connection: Connection,
        source: Endpoint,
        tcp: TCPInfo,
        length: int,
        events: list[ConnectionEvent],
    ) -> None:
        if source == connection.client:
            me, peer = connection.client_side, connection.server_side
        else:
            me, peer = connection.server_side, connection.client_side

        me.packets += 1
        me.payload_bytes += length
        if connection.is_finished:
            return

        if "R" in tcp.flags:
            if self._plausible_reset(me, peer, tcp):
                self._finish(connection, State.RESET, "reset", events)
            else:
                self.stats["ignored_reset"] += 1
            return

        self._record_sequence(me, tcp, length)
        if "A" in tcp.flags and peer.fin_end is not None:
            peer.fin_acked |= seq_diff(tcp.ack, peer.fin_end) >= 0
        self._advance(connection, source, tcp, me, peer, events)

    def _record_sequence(self, me: Side, tcp: TCPInfo, length: int) -> None:
        if "S" in tcp.flags and me.isn is None:
            me.isn = tcp.seq
        # SYN and FIN each use up one sequence number.
        end = seq_add(tcp.seq, length + ("S" in tcp.flags) + ("F" in tcp.flags))
        if me.next_seq is None or seq_diff(end, me.next_seq) > 0:
            me.next_seq = end
        elif length:
            me.retransmissions += 1
        if "F" in tcp.flags:
            me.fin_end = end

    def _advance(
        self,
        connection: Connection,
        source: Endpoint,
        tcp: TCPInfo,
        me: Side,
        peer: Side,
        events: list[ConnectionEvent],
    ) -> None:
        """Apply the state machine."""
        from_client = source == connection.client
        acks_peer_syn = (
            "A" in tcp.flags
            and peer.isn is not None
            and tcp.ack == seq_add(peer.isn, 1)
        )

        if connection.state == State.SYN_SENT:
            if not from_client and "S" in tcp.flags and acks_peer_syn:
                connection.state = State.SYN_RECEIVED
        elif (
            connection.state == State.SYN_RECEIVED
            and from_client
            and "S" not in tcp.flags
            and acks_peer_syn
        ):
            connection.state = State.ESTABLISHED
            self.stats["established"] += 1
            events.append(ConnectionEvent("established", connection))

        if me.fin_end is not None or peer.fin_end is not None:
            connection.state = State.CLOSING
        if me.fin_acked and peer.fin_acked:
            self._finish(connection, State.CLOSED, "fin", events)

    def _plausible_reset(self, me: Side, peer: Side, tcp: TCPInfo) -> bool:
        if me.next_seq is not None:
            return abs(seq_diff(tcp.seq, me.next_seq)) <= _RST_TOLERANCE
        # A refused connection: the reset must acknowledge the SYN.
        if peer.isn is not None:
            return "A" in tcp.flags and tcp.ack == seq_add(peer.isn, 1)
        return True

    def _is_new_attempt(self, connection: Connection, tcp: TCPInfo) -> bool:
        """A fresh SYN that reuses the addresses and ports of an old one."""
        if "S" not in tcp.flags or "A" in tcp.flags:
            return False
        replaceable = connection.is_finished or connection.state == State.SYN_SENT
        return replaceable and tcp.seq != connection.client_side.isn

    def _finish(
        self,
        connection: Connection,
        state: State,
        reason: str,
        events: list[ConnectionEvent],
    ) -> None:
        # Kept in the table for a while, so late packets are not seen as new.
        connection.state = state
        self.stats[reason] += 1
        events.append(ConnectionEvent("closed", connection, reason))

    def _remove(
        self, key: ConnectionKey, reason: str, events: list[ConnectionEvent]
    ) -> None:
        connection = self._table.pop(key)
        if not connection.is_finished:  # finished ones were already reported
            self.stats[reason] += 1
            events.append(ConnectionEvent("closed", connection, reason))

    def _expired(self, connection: Connection, now: int) -> bool:
        if connection.is_finished:
            limit = self._linger_ns
        elif connection.state in (State.SYN_SENT, State.SYN_RECEIVED):
            limit = self._handshake_ns
        else:
            limit = self._idle_ns
        return now - connection.last_seen_ns > limit

    def _sweep(self, now: int, events: list[ConnectionEvent]) -> None:
        """At most once per second of packet time, drop expired entries."""
        if now < self._next_sweep_ns:
            return
        self._next_sweep_ns = now + _NS
        for key in [k for k, c in self._table.items() if self._expired(c, now)]:
            self._remove(key, "idle", events)

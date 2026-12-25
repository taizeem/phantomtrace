"""Manage the two streams of every tracked connection."""

from dataclasses import dataclass

from phantomtrace.parsing.models import ParsedPacket
from phantomtrace.reassembly.stream import StreamBuffer, StreamResult
from phantomtrace.tracking.models import Connection, ConnectionEvent, ConnectionKey
from phantomtrace.tracking.tracker import seq_add


@dataclass(frozen=True, slots=True)
class ReconstructedConnection:
    connection: Connection
    client: StreamResult  # sent by the client
    server: StreamResult  # sent by the server


@dataclass(slots=True)
class _Flow:
    connection: Connection
    key: ConnectionKey
    client: StreamBuffer
    server: StreamBuffer


def flow_key(packet: ParsedPacket) -> ConnectionKey | None:
    """The same direction-independent key the tracker uses."""
    ip, tcp = packet.ip, packet.tcp
    if ip is None or tcp is None:
        return None
    low, high = sorted(((ip.src, tcp.src_port), (ip.dst, tcp.dst_port)))
    return (packet.vlan_ids, low, high)


class StreamReassembler:
    def __init__(
        self,
        *,
        max_stream_bytes: int = 1_048_576,
        max_pending_bytes: int = 262_144,
        max_total_bytes: int = 268_435_456,
    ) -> None:
        self.max_stream_bytes = max_stream_bytes
        self.max_pending_bytes = max_pending_bytes
        self.max_total_bytes = max_total_bytes
        self.total_buffered = 0
        self._flows: dict[ConnectionKey, _Flow] = {}
        self._keys: dict[int, ConnectionKey] = {}  # id(connection) -> key

    def __len__(self) -> int:
        return len(self._flows)

    def process(
        self, packet: ParsedPacket, events: list[ConnectionEvent]
    ) -> list[ReconstructedConnection]:
        """Follow the tracker's events, then add this packet's payload."""
        key = flow_key(packet)
        finished = []
        for event in events:
            if event.kind == "opened" and key is not None:
                self._open(key, event.connection)
            elif event.kind == "closed":
                result = self._close(event.connection)
                if result:
                    finished.append(result)
        if key is not None:
            self._feed(key, packet)
        return finished

    def close_all(self, events: list[ConnectionEvent]) -> list[ReconstructedConnection]:
        """Finish the streams named by the tracker's final events."""
        results = (self._close(event.connection) for event in events)
        return [result for result in results if result]

    def _open(self, key: ConnectionKey, connection: Connection) -> None:
        self._flows[key] = _Flow(
            connection,
            key,
            StreamBuffer(self.max_stream_bytes, self.max_pending_bytes),
            StreamBuffer(self.max_stream_bytes, self.max_pending_bytes),
        )
        self._keys[id(connection)] = key

    def _feed(self, key: ConnectionKey, packet: ParsedPacket) -> None:
        flow, ip, tcp = self._flows.get(key), packet.ip, packet.tcp
        if flow is None or ip is None or tcp is None or "R" in tcp.flags:
            return
        from_client = (ip.src, tcp.src_port) == flow.connection.client
        stream = flow.client if from_client else flow.server

        seq = tcp.seq
        if "S" in tcp.flags:  # the SYN occupies one number before the data
            seq = seq_add(seq, 1)
            stream.set_origin(seq)
        if not packet.payload:
            return

        before = stream.buffered
        if self.total_buffered >= self.max_total_bytes:
            # Out of memory budget: keep hashing, but store nothing new.
            stream.max_bytes = min(stream.max_bytes, before)
            stream.max_pending = 0
        stream.add(seq, packet.payload)
        self.total_buffered += stream.buffered - before

    def _close(self, connection: Connection) -> ReconstructedConnection | None:
        key = self._keys.pop(id(connection), None)
        if key is None:
            return None
        flow = self._flows.pop(key)
        self.total_buffered -= flow.client.buffered + flow.server.buffered
        client, server = flow.client.finish(), flow.server.finish()
        if not client.total_bytes and not server.total_bytes:
            return None
        return ReconstructedConnection(connection, client, server)

"""Group packets into flows, with bounded memory."""

from collections import OrderedDict

from phantomtrace.flows.models import Endpoint, Flow, FlowKey
from phantomtrace.parsing.models import ParsedPacket

_NS = 1_000_000_000
_FINISHED_TCP_TIMEOUT = 5  # seconds to wait for late packets after a close
_MAX_DNS_NAMES = 20


class FlowTable:
    def __init__(
        self,
        *,
        max_flows: int = 100_000,
        idle_timeout: int = 60,
        active_timeout: int = 1800,
    ) -> None:
        self.max_flows = max_flows
        self._idle_ns = idle_timeout * _NS
        self._active_ns = active_timeout * _NS
        self._finished_ns = min(idle_timeout, _FINISHED_TCP_TIMEOUT) * _NS
        self._flows: OrderedDict[FlowKey, Flow] = OrderedDict()
        self._next_sweep_ns = 0

    def __len__(self) -> int:
        return len(self._flows)

    def process(self, packet: ParsedPacket) -> list[Flow]:
        """Count one packet and return any flows that ended."""
        ip = packet.ip
        if ip is None:
            return []

        now = packet.timestamp_ns
        ended: list[Flow] = []
        self._sweep(now, ended)

        ports = packet.tcp or packet.udp
        source = (ip.src, ports.src_port if ports else 0)
        destination = (ip.dst, ports.dst_port if ports else 0)
        low, high = sorted((source, destination))
        key = (packet.vlan_ids, ip.protocol, low, high)
        flags = packet.tcp.flags if packet.tcp else ""

        flow = self._flows.get(key)
        if flow is not None:
            reason = self._expiry_reason(flow, now)
            new_syn = "S" in flags and "A" not in flags
            if not reason and new_syn and flow.tcp_finished:
                reason = "reused"
            if reason:
                self._end(key, reason, ended)
                flow = None
        if flow is None:
            flow = self._create(key, source, destination, packet, flags, ended)

        if source == flow.initiator:
            flow.packets_out += 1
            flow.bytes_out += packet.wire_length
        else:
            flow.packets_in += 1
            flow.bytes_in += packet.wire_length
        flow.tcp_flags.update(flags)
        if "F" in flags:
            flow.fin_from.add(source)
        name = packet.dns.query_name if packet.dns else None
        if name and len(flow.dns_names) < _MAX_DNS_NAMES:
            flow.dns_names.add(name)
        flow.first_ns = min(flow.first_ns, now)
        flow.last_ns = max(flow.last_ns, now)
        self._flows.move_to_end(key)
        return ended

    def flush(self) -> list[Flow]:
        ended: list[Flow] = []
        for key in list(self._flows):
            self._end(key, "shutdown", ended)
        return ended

    def _create(
        self,
        key: FlowKey,
        source: Endpoint,
        destination: Endpoint,
        packet: ParsedPacket,
        flags: str,
        ended: list[Flow],
    ) -> Flow:
        assert packet.ip is not None
        # If the first thing we see is a SYN-ACK, the other side started it.
        if "S" in flags and "A" in flags:
            source, destination = destination, source
        if len(self._flows) >= self.max_flows:
            self._end(next(iter(self._flows)), "evicted", ended)
        flow = Flow(
            protocol=packet.ip.protocol,
            initiator=source,
            responder=destination,
            first_ns=packet.timestamp_ns,
            last_ns=packet.timestamp_ns,
            vlan_ids=packet.vlan_ids,
        )
        self._flows[key] = flow
        return flow

    def _expiry_reason(self, flow: Flow, now: int) -> str:
        limit = self._finished_ns if flow.tcp_finished else self._idle_ns
        if now - flow.last_ns > limit:
            return "idle"
        # Report long-lived flows periodically instead of waiting for the end.
        if now - flow.first_ns > self._active_ns:
            return "active"
        return ""

    def _end(self, key: FlowKey, reason: str, ended: list[Flow]) -> None:
        flow = self._flows.pop(key)
        flow.end_reason = reason
        ended.append(flow)

    def _sweep(self, now: int, ended: list[Flow]) -> None:
        if now < self._next_sweep_ns:
            return
        self._next_sweep_ns = now + _NS
        expired = [
            (key, reason)
            for key, flow in self._flows.items()
            if (reason := self._expiry_reason(flow, now))
        ]
        for key, reason in expired:
            self._end(key, reason, ended)

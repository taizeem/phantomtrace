"""Turn analysis results into terminal text and files."""

import argparse
from collections.abc import Mapping

from phantomtrace.flows.export import FlowWriter
from phantomtrace.flows.models import Flow
from phantomtrace.flows.summary import TrafficSummary, protocol_label
from phantomtrace.parsing.summary import format_summary
from phantomtrace.pipeline import Analysis
from phantomtrace.reassembly.export import StreamExporter
from phantomtrace.reassembly.reassembler import ReconstructedConnection
from phantomtrace.tracking.models import ConnectionEvent, Endpoint


def format_endpoint(endpoint: Endpoint) -> str:
    address, port = endpoint
    if not port:
        return address
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


def format_event(event: ConnectionEvent) -> str:
    conn = event.connection
    client, server = format_endpoint(conn.client), format_endpoint(conn.server)
    text = f"  * {event.kind:<11} {client} -> {server}"
    if event.kind == "closed":
        seconds = (conn.last_seen_ns - conn.first_seen_ns) / 1e9
        sent, got = conn.client_side.payload_bytes, conn.server_side.payload_bytes
        text += f" reason={event.reason} sent={sent} got={got} secs={seconds:.3f}"
    return text


def format_stream(result: ReconstructedConnection) -> str:
    conn = result.connection
    client, server = format_endpoint(conn.client), format_endpoint(conn.server)
    lines = []
    for source, target, stream in (
        (client, server, result.client),
        (server, client, result.server),
    ):
        if not stream.total_bytes:
            continue
        lines.append(
            f"  ~ stream      {source} -> {target} bytes={stream.total_bytes} "
            f"gaps={len(stream.gaps)} conflicts={stream.conflicts} "
            f"truncated={stream.truncated}\n"
            f"                sha256={stream.sha256}"
        )
    return "\n".join(lines)


def format_flow(flow: Flow) -> str:
    text = (
        f"  = flow {protocol_label(flow.protocol):<4} "
        f"{format_endpoint(flow.initiator)} -> {format_endpoint(flow.responder)} "
        f"packets={flow.packets_out}/{flow.packets_in} "
        f"bytes={flow.bytes_out}/{flow.bytes_in} "
        f"secs={flow.duration_seconds:.3f} end={flow.end_reason}"
    )
    if flow.dns_names:
        text += f" dns={','.join(sorted(flow.dns_names))}"
    return text


def format_counts(counts: Mapping[str, int]) -> str:
    return " ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "none"


def format_top(traffic: TrafficSummary, limit: int) -> str:
    lines = [f"flows: {traffic.flows}"]
    for title, counts in (
        ("top hosts", traffic.host_bytes),
        ("top services", traffic.service_bytes),
    ):
        lines.append(f"{title} (bytes):")
        lines += [f"  {name:<40} {size}" for name, size in counts.most_common(limit)]
    return "\n".join(lines)


class Reporter:
    """Send each result wherever the command-line options ask."""

    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.streams = StreamExporter(args.extract) if args.extract else None
        self.flows = FlowWriter(args.flows_out) if args.flows_out else None

    def report(self, result: Analysis) -> None:
        if result.packet and not self.args.quiet:
            print(format_summary(result.packet))
        if self.args.connections:
            for event in result.events:
                print(format_event(event))
        for stream in result.streams:
            if self.args.streams:
                print(format_stream(stream))
            if self.streams:
                self.streams.write(stream)
        for flow in result.flows:
            if self.args.flows:
                print(format_flow(flow))
            if self.flows:
                self.flows.write(flow)

    def close(self) -> None:
        if self.flows:
            self.flows.close()

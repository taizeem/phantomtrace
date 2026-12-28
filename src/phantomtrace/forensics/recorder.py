"""Turn analysis results into evidence records."""

import hashlib
from dataclasses import asdict
from pathlib import Path
from time import time_ns

from phantomtrace.capture.models import CaptureStats
from phantomtrace.forensics.store import CaseWriter
from phantomtrace.pipeline import Analysis
from phantomtrace.reassembly.reassembler import ReconstructedConnection


def file_sha256(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def _stream_payload(result: ReconstructedConnection) -> dict[str, object]:
    """Fingerprints and counts only. Payload bytes are never stored."""
    conn = result.connection
    payload: dict[str, object] = {"client": conn.client, "server": conn.server}
    for side, stream in (("sent", result.client), ("received", result.server)):
        payload[side] = {
            "bytes": stream.total_bytes,
            "sha256": stream.sha256,
            "gaps": len(stream.gaps),
            "conflicts": stream.conflicts,
        }
    return payload


class Recorder:
    def __init__(self, writer: CaseWriter) -> None:
        self.writer = writer

    def record(self, result: Analysis) -> None:
        for flow in result.flows:
            times = {"first_ns": flow.first_ns, "last_ns": flow.last_ns}
            self.writer.add("flow", flow.last_ns, flow.to_dict() | times)
        for stream in result.streams:
            when = stream.connection.last_seen_ns
            self.writer.add("stream", when, _stream_payload(stream))
        for alert in result.alerts:
            self.writer.add("alert", alert.timestamp_ns, alert.to_dict())
        if result.alerts:  # alerts are saved at once, not with the next batch
            self.writer.flush()

    def finish(self, stats: CaptureStats) -> None:
        # Loss counters show how complete the evidence is.
        self.writer.add("capture_stats", time_ns(), asdict(stats))
        self.writer.seal()

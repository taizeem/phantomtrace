"""Data types shared by the capture subsystem."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class RawPacket:
    """One captured frame, exactly as it was seen."""

    timestamp_ns: int  # nanoseconds since the Unix epoch
    data: bytes
    link_type: int  # pcap link-layer type; 1 means Ethernet
    wire_length: int  # original length, which may exceed len(data)


@dataclass(slots=True)
class CaptureStats:
    """Counters that show whether any traffic was lost."""

    received: int = 0  # read from the source
    delivered: int = 0  # successfully handled
    dropped: int = 0  # discarded because our queue was full
    kernel_dropped: int | None = None  # lost before we read it (live only)

"""Places packets come from: capture files and live interfaces."""

import socket
import struct
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Protocol

import scapy.layers.l2  # noqa: F401  (registers link-layer types)
from scapy.config import conf
from scapy.error import Scapy_Exception
from scapy.utils import RawPcapNgReader, RawPcapReader

from phantomtrace.capture.models import RawPacket

_SOL_PACKET = 263  # Linux constants not exposed by the socket module
_PACKET_STATISTICS = 6


class CaptureError(Exception):
    """A source could not be opened or read."""


class PacketSource(Protocol):
    """What the engine needs from any source."""

    lossy: bool  # True if the engine may drop packets rather than wait
    kernel_dropped: int | None

    def packets(self, stop: threading.Event) -> Iterator[RawPacket]: ...


class PcapFileSource:
    """Replay a .pcap or .pcapng file."""

    lossy = False

    def __init__(self, path: Path) -> None:
        self.path = path
        self.kernel_dropped: int | None = None

    def packets(self, stop: threading.Event) -> Iterator[RawPacket]:
        try:
            with RawPcapReader(str(self.path)) as reader:
                for data, meta in reader:
                    if stop.is_set():
                        return
                    yield self._to_packet(reader, data, meta)
        except (OSError, Scapy_Exception) as error:
            raise CaptureError(f"cannot read {self.path}: {error}") from error

    @staticmethod
    def _to_packet(reader: Any, data: bytes, meta: Any) -> RawPacket:
        if isinstance(reader, RawPcapNgReader):
            ticks = ((meta.tshigh or 0) << 32) + (meta.tslow or 0)
            timestamp_ns = ticks * 1_000_000_000 // meta.tsresol
            link_type = meta.linktype
        else:
            fraction_ns = meta.usec if reader.nano else meta.usec * 1_000
            timestamp_ns = meta.sec * 1_000_000_000 + fraction_ns
            link_type = reader.linktype
        return RawPacket(timestamp_ns, data, link_type, meta.wirelen)


class LiveSource:
    """Sniff a network interface. Needs root or CAP_NET_RAW."""

    lossy = True

    def __init__(self, interface: str, bpf_filter: str | None = None) -> None:
        self.interface = interface
        self.bpf_filter = bpf_filter
        self.kernel_dropped: int | None = None
        self.ready = threading.Event()  # set once the socket is listening

    def packets(self, stop: threading.Event) -> Iterator[RawPacket]:
        # Importing scapy.arch installs the Linux socket class in conf.
        import scapy.arch  # noqa: F401

        try:
            socket.if_nametoindex(self.interface)  # fails if it does not exist
            sock = conf.L2listen(iface=self.interface, filter=self.bpf_filter)
        except PermissionError as error:
            raise CaptureError("permission denied: run capture with sudo") from error
        except (OSError, Scapy_Exception) as error:
            raise CaptureError(f"cannot open {self.interface}: {error}") from error

        self.ready.set()
        try:
            while not stop.is_set():
                # Wait briefly so a stop request is noticed on a quiet network.
                if not sock.select([sock], 0.2):
                    continue
                layer, data, timestamp = sock.recv_raw()
                if data is None:
                    continue
                yield RawPacket(
                    timestamp_ns=int((timestamp or 0) * 1_000_000_000),
                    data=data,
                    link_type=conf.l2types.layer2num.get(layer, -1),
                    wire_length=len(data),
                )
        finally:
            self.kernel_dropped = self._read_kernel_drops(sock.ins)
            sock.close()

    @staticmethod
    def _read_kernel_drops(raw_socket: socket.socket) -> int | None:
        try:
            raw = raw_socket.getsockopt(_SOL_PACKET, _PACKET_STATISTICS, 8)
        except OSError:
            return None
        _, drops = struct.unpack("II", raw)
        return int(drops)

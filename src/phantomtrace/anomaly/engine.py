"""Run all behavioural monitors."""

from phantomtrace.anomaly.beacon import BeaconMonitor
from phantomtrace.anomaly.dns_tunnel import DnsTunnelMonitor
from phantomtrace.anomaly.volume import VolumeMonitor
from phantomtrace.detection.models import Alert
from phantomtrace.parsing.models import ParsedPacket


class AnomalyEngine:
    def __init__(self, volume: VolumeMonitor) -> None:
        self.volume = volume
        self.beacon = BeaconMonitor()
        self.dns = DnsTunnelMonitor()

    def process(self, packet: ParsedPacket) -> list[Alert]:
        return (
            self.volume.process(packet)
            + self.beacon.process(packet)
            + self.dns.process(packet)
        )

    def flush(self) -> list[Alert]:
        return self.volume.flush()

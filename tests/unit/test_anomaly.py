import random

from phantomtrace.anomaly.beacon import BeaconMonitor
from phantomtrace.anomaly.dns_tunnel import DnsTunnelMonitor, entropy
from phantomtrace.anomaly.volume import VolumeMonitor, robust_score
from phantomtrace.detection.models import Alert
from phantomtrace.parsing.models import DNSInfo, IPInfo, ParsedPacket, TCPInfo

SECOND = 1_000_000_000


def packet(at: float, size: int = 100, flags: str = "") -> ParsedPacket:
    tcp = TCPInfo(40000, 443, 1, 0, flags, 1000) if flags else None
    return ParsedPacket(
        timestamp_ns=int(at * SECOND),
        wire_length=size,
        ip=IPInfo(4, "192.0.2.1", "192.0.2.2", 6, 64),
        tcp=tcp,
    )


def query(at: float, name: str) -> ParsedPacket:
    item = packet(at)
    item.dns = DNSInfo(1, False, 0, name, 1)
    return item


def volume_alerts(sizes: list[int]) -> list[Alert]:
    """One packet of each size, one minute apart."""
    monitor = VolumeMonitor(min_bytes=1000)
    alerts = []
    for minute, size in enumerate(sizes):
        alerts += monitor.process(packet(minute * 60, size))
    return alerts + monitor.flush()


def test_median_ignores_one_outlier() -> None:
    _, typical = robust_score(0, [10, 10, 10, 10, 5000])

    assert typical == 10


def test_spike_after_enough_history_alerts() -> None:
    [alert] = volume_alerts([500] * 12 + [50_000])

    assert alert.rule_id == "anomaly-bytes-sent"
    assert alert.evidence["observed"] == 50_000
    assert alert.evidence["typical"] == 500


def test_no_alert_without_history_or_below_the_floor() -> None:
    assert volume_alerts([500] * 3 + [50_000]) == []
    assert volume_alerts([10] * 12 + [900]) == []
    assert volume_alerts([5_000, 6_000] * 10) == []


def test_regular_connections_alert_but_irregular_ones_do_not() -> None:
    rng = random.Random(1)
    regular, irregular = BeaconMonitor(), BeaconMonitor()

    found = [a for i in range(20) for a in regular.process(packet(i * 60, flags="S"))]
    at, noise = 0.0, []
    for _ in range(50):
        at += rng.uniform(5, 300)
        noise += irregular.process(packet(at, flags="S"))

    assert [a.evidence["interval_seconds"] for a in found] == [60.0]
    assert noise == []


def test_entropy() -> None:
    assert entropy("") == 0
    assert entropy("aaaaaaaa") == 0
    assert entropy("abcdefgh") == 3


def test_dns_needs_many_different_random_names() -> None:
    monitor = DnsTunnelMonitor()
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    rng = random.Random(2)
    names = ["".join(rng.sample(alphabet, 30)) + ".example.net" for _ in range(10)]

    repeated = [a for i in range(30) for a in monitor.process(query(i, names[0]))]
    varied = [a for name in names for a in monitor.process(query(40, name))]

    assert repeated == []
    assert [a.target for a in varied] == ["example.net"]

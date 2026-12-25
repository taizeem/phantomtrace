from phantomtrace.detection.engine import DetectionEngine
from phantomtrace.detection.models import Alert
from phantomtrace.detection.rules import load_rules
from phantomtrace.detection.window import SlidingWindow
from phantomtrace.parsing.models import ARPInfo, IPInfo, ParsedPacket, TCPInfo

SECOND = 1_000_000_000


def syn(port: int, at: float = 0, flags: str = "S") -> ParsedPacket:
    return ParsedPacket(
        timestamp_ns=int(at * SECOND),
        wire_length=60,
        ip=IPInfo(4, "192.0.2.66", "192.0.2.20", 6, 64),
        tcp=TCPInfo(50000, port, 1, 0, flags, 1000),
    )


def feed(engine: DetectionEngine, packets: list[ParsedPacket]) -> list[Alert]:
    return [a for p in packets for a in engine.process(p, [], [])]


def test_port_scan_alerts_once() -> None:
    engine = DetectionEngine(load_rules())

    alerts = feed(engine, [syn(port) for port in range(1, 101)])

    assert [a.rule_id for a in alerts] == ["tcp-port-scan"]
    assert alerts[0].evidence["count"] == 20


def test_no_scan_alert_for_normal_or_slow_traffic() -> None:
    engine = DetectionEngine(load_rules())
    repeats = [syn(443) for _ in range(100)]
    slow = [syn(port, at=port * 10) for port in range(1, 101)]
    replies = [syn(port, at=2000, flags="SA") for port in range(1, 101)]

    assert feed(engine, repeats + slow + replies) == []


def test_arp_change() -> None:
    def arp(mac: str) -> ParsedPacket:
        info = ARPInfo(2, mac, "192.0.2.1", "192.0.2.10")
        return ParsedPacket(timestamp_ns=0, wire_length=42, arp=info)

    engine = DetectionEngine([])

    alerts = feed(engine, [arp("aa"), arp("aa"), arp("bb")])

    assert [a.evidence for a in alerts] == [{"old_mac": "aa", "new_mac": "bb"}]


def test_window_state_is_bounded() -> None:
    window = SlidingWindow(max_keys=5)

    for key in range(100):
        for value in range(100):
            count = window.add(key, value, 0, seconds=60, limit=10)

    assert count == 10
    assert len(window._keys) == 5

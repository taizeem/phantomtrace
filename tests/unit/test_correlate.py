from typing import Any

from phantomtrace.forensics.correlate import correlate

SECOND = 1_000_000_000


def alert(source: str, rule: str, at: int, severity: str = "medium") -> dict[str, Any]:
    return {
        "source": source,
        "rule_id": rule,
        "timestamp_ns": at * SECOND,
        "severity": severity,
        "target": "192.0.2.20",
    }


def test_alerts_are_grouped_by_source_and_time() -> None:
    alerts = [alert("a", "x", 0), alert("a", "y", 100), alert("a", "x", 5000)]
    alerts.append(alert("b", "x", 50))

    found = correlate(alerts, [])

    assert sorted((i.source, i.alerts) for i in found) == [
        ("a", 1),
        ("a", 2),
        ("b", 1),
    ]


def test_severity_escalates_and_flows_are_attached() -> None:
    flow = {
        "initiator_ip": "a",
        "responder_ip": "198.51.100.1",
        "bytes_out": 500,
        "first_ns": 0,
        "last_ns": SECOND,
    }
    alerts = [alert("a", rule, 10) for rule in ("x", "y", "z")]

    [incident] = correlate(alerts, [flow, flow | {"initiator_ip": "b"}])

    assert incident.severity == "high"
    assert (incident.flows, incident.bytes_out) == (1, 500)
    assert incident.top_destinations == ["198.51.100.1"]
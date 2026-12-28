"""Group related alerts into incidents and attach the surrounding flows."""

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

_NS = 1_000_000_000
_SEVERITIES = ["low", "medium", "high", "critical"]


@dataclass(slots=True)
class Incident:
    source: str
    first_ns: int
    last_ns: int
    severity: str = "low"
    alerts: int = 0
    rules: set[str] = field(default_factory=set)
    targets: set[str] = field(default_factory=set)
    flows: int = 0
    bytes_out: int = 0
    top_destinations: list[str] = field(default_factory=list)


def correlate(
    alerts: Sequence[dict[str, Any]],
    flows: Sequence[dict[str, Any]],
    *,
    window_seconds: int = 900,
) -> list[Incident]:
    """Alerts from one source belong together if close enough in time."""
    window = window_seconds * _NS
    incidents: list[Incident] = []
    latest: dict[str, Incident] = {}

    for alert in sorted(alerts, key=lambda item: item["timestamp_ns"]):
        source, when = alert["source"], alert["timestamp_ns"]
        incident = latest.get(source)
        if incident is None or when - incident.last_ns > window:
            incident = latest[source] = Incident(source, when, when)
            incidents.append(incident)
        incident.last_ns = when
        incident.alerts += 1
        incident.rules.add(alert["rule_id"])
        if alert["target"] != "*":
            incident.targets.add(alert["target"])
        incident.severity = max(
            incident.severity, alert["severity"], key=_SEVERITIES.index
        )

    for incident in incidents:
        _attach_flows(incident, flows, window)
        # Several different kinds of alert together are more worrying.
        if len(incident.rules) >= 3:
            level = min(_SEVERITIES.index(incident.severity) + 1, 3)
            incident.severity = _SEVERITIES[level]
    incidents.sort(key=lambda i: (-_SEVERITIES.index(i.severity), i.first_ns))
    return incidents


def _attach_flows(
    incident: Incident, flows: Sequence[dict[str, Any]], window: int
) -> None:
    sent: Counter[str] = Counter()
    for flow in flows:
        if (
            flow["initiator_ip"] == incident.source
            and flow["last_ns"] >= incident.first_ns - window
            and flow["first_ns"] <= incident.last_ns + window
        ):
            incident.flows += 1
            incident.bytes_out += flow["bytes_out"]
            sent[flow["responder_ip"]] += flow["bytes_out"]
    incident.top_destinations = [address for address, _ in sent.most_common(3)]

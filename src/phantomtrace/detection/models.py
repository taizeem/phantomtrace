"""The alert record."""

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class Alert:
    timestamp_ns: int
    rule_id: str
    title: str
    severity: str  # low, medium, high or critical
    source: str
    target: str
    evidence: dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        return {
            "timestamp_ns": self.timestamp_ns,
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "source": self.source,
            "target": self.target,
            "evidence": self.evidence,
        }

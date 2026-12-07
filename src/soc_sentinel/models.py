"""Data models for SOC-Log-Sentinel."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFO: 1,
        }[self]

    @property
    def weight(self) -> int:
        return {
            Severity.CRITICAL: 30,
            Severity.HIGH: 18,
            Severity.MEDIUM: 10,
            Severity.LOW: 4,
            Severity.INFO: 1,
        }[self]


@dataclass(frozen=True)
class MitreMapping:
    technique_id: str
    technique_name: str
    tactic: str
    reference_url: str


@dataclass
class LogEvent:
    source_file: str
    line_number: int
    log_format: str
    timestamp: str
    host: str = ""
    source_ip: str = ""
    user: str = ""
    event_id: str = ""
    process: str = ""
    message: str = ""


@dataclass
class Alert:
    alert_id: str
    title: str
    severity: Severity
    category: str
    mitre: MitreMapping
    source_file: str
    line_numbers: list[int]
    event_count: int
    summary: str
    evidence: list[str]
    containment_steps: list[str]

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass
class AnalysisReport:
    target: str
    analyzed_files: list[str] = field(default_factory=list)
    total_events: int = 0
    alerts: list[Alert] = field(default_factory=list)
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )

    @property
    def risk_score(self) -> int:
        return min(100, sum(a.severity.weight for a in self.alerts))

    @property
    def risk_level(self) -> str:
        if any(a.severity == Severity.CRITICAL for a in self.alerts) or self.risk_score >= 75:
            return "CRITICAL"
        if any(a.severity == Severity.HIGH for a in self.alerts) or self.risk_score >= 45:
            return "HIGH"
        if self.risk_score >= 20:
            return "MEDIUM"
        if self.risk_score > 0:
            return "LOW"
        return "CLEAN"

    def severity_counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for alert in self.alerts:
            counts[alert.severity.value] += 1
        return counts

    def mitre_summary(self) -> list[dict[str, Any]]:
        grouped: dict[str, dict[str, Any]] = {}
        for alert in self.alerts:
            tid = alert.mitre.technique_id
            if tid not in grouped:
                grouped[tid] = {
                    "technique_id": tid,
                    "technique_name": alert.mitre.technique_name,
                    "tactic": alert.mitre.tactic,
                    "reference_url": alert.mitre.reference_url,
                    "alert_count": 0,
                }
            grouped[tid]["alert_count"] += 1
        return sorted(grouped.values(), key=lambda item: (-item["alert_count"], item["technique_id"]))

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "SOC-Log-Sentinel",
            "version": "1.0.0",
            "target": self.target,
            "generated_at": self.generated_at,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "analyzed_files": self.analyzed_files,
            "total_events": self.total_events,
            "total_alerts": len(self.alerts),
            "severity_counts": self.severity_counts(),
            "mitre_techniques": self.mitre_summary(),
            "alerts": [a.to_dict() for a in self.alerts],
        }

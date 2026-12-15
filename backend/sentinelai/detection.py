"""Small deterministic detections with explicit, inspectable evidence."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Iterable


@dataclass(frozen=True)
class DetectionRule:
    rule_id: str
    title: str
    description: str
    severity: str
    event_type: str
    mitre_technique: str
    predicate: Any
    evidence_fields: tuple[str, ...]


@dataclass(frozen=True)
class Alert:
    alert_id: str
    rule_id: str
    title: str
    severity: str
    event_id: str
    timestamp: str
    host: str | None
    user: str | None
    mitre_technique: str
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def default_rules() -> tuple[DetectionRule, ...]:
    """Return the initial MVP rules; deliberately narrow to limit noise."""
    return (
        DetectionRule(
            rule_id="SENTINEL-001",
            title="PowerShell encoded command execution",
            description="PowerShell was launched with an encoded-command switch.",
            severity="high",
            event_type="process_start",
            mitre_technique="T1059.001",
            predicate=lambda event: (
                str(event.get("process_name", "")).lower() in {"powershell.exe", "pwsh.exe"}
                and any(
                    token in str(event.get("command_line", "")).lower()
                    for token in (" -enc ", " -encodedcommand ", " -e ")
                )
            ),
            evidence_fields=("process_name", "command_line", "parent_process", "host", "user"),
        ),
        DetectionRule(
            rule_id="SENTINEL-002",
            title="Suspicious archive utility launched from a temporary path",
            description="An archive or transfer utility was executed from a temporary directory.",
            severity="medium",
            event_type="process_start",
            mitre_technique="T1105",
            predicate=lambda event: (
                str(event.get("process_name", "")).lower() in {"7z.exe", "7za.exe", "rar.exe", "curl.exe"}
                and any(
                    marker in str(event.get("image_path", "")).lower()
                    for marker in ("\\temp\\", "/tmp/", "\\appdata\\local\\temp\\")
                )
            ),
            evidence_fields=("process_name", "image_path", "command_line", "host", "user"),
        ),
    )


def run_detections(
    events: Iterable[dict[str, Any]], rules: Iterable[DetectionRule] | None = None
) -> list[Alert]:
    """Evaluate rules and emit alerts that point to the exact source event."""
    active_rules = tuple(rules) if rules is not None else default_rules()
    alerts: list[Alert] = []
    for event in events:
        for rule in active_rules:
            if event.get("event_type") != rule.event_type or not rule.predicate(event):
                continue
            evidence = {
                field: event[field]
                for field in rule.evidence_fields
                if event.get(field) is not None
            }
            event_id = str(event["event_id"])
            alerts.append(
                Alert(
                    alert_id=f"{rule.rule_id}:{event_id}",
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=rule.severity,
                    event_id=event_id,
                    timestamp=str(event["timestamp"]),
                    host=event.get("host"),
                    user=event.get("user"),
                    mitre_technique=rule.mitre_technique,
                    evidence=evidence,
                )
            )
    return alerts

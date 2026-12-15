"""Deterministic detections loaded from the shared JSON rule catalogue."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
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


def _catalogue_path() -> Path:
    # The repository keeps one language-neutral catalogue used by both runtimes.
    return Path(__file__).resolve().parents[2] / "web" / "lib" / "detection-rules.json"


def _matches(event: dict[str, Any], match: dict[str, Any]) -> bool:
    process = str(event.get("process_name", "")).lower()
    command = str(event.get("command_line", "")).lower()
    image = str(event.get("image_path", "")).lower()
    process_names = [str(value).lower() for value in match.get("process_names", [])]
    command_tokens = [str(value).lower() for value in match.get("command_line_contains_any", [])]
    image_markers = [str(value).lower() for value in match.get("image_path_contains_any", [])]

    if process_names and process not in process_names:
        return False
    if command_tokens and not any(token in command for token in command_tokens):
        return False
    if image_markers and not any(marker in image for marker in image_markers):
        return False
    return bool(process_names or command_tokens or image_markers)


def default_rules() -> tuple[DetectionRule, ...]:
    """Load validated rule metadata and predicates from the shared catalogue."""
    catalogue = json.loads(_catalogue_path().read_text(encoding="utf-8"))
    rules = []
    for definition in catalogue.get("rules", []):
        match = definition.get("match", {})
        rules.append(DetectionRule(
            rule_id=definition["rule_id"],
            title=definition["title"],
            description=definition["description"],
            severity=definition["severity"],
            event_type=definition["event_type"],
            mitre_technique=definition["mitre_technique"],
            predicate=lambda event, criteria=match: _matches(event, criteria),
            evidence_fields=tuple(definition.get("evidence_fields", [])),
        ))
    return tuple(rules)


def run_detections(
    events: Iterable[dict[str, Any]], rules: Iterable[DetectionRule] | None = None
) -> list[Alert]:
    """Evaluate shared rules and emit alerts tied to exact source event IDs."""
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
            alerts.append(Alert(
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
            ))
    return alerts

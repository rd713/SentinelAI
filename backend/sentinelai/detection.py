"""Sigma-first deterministic detections loaded from the shared catalogue."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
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
    logic: dict[str, Any] | None = None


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
    return Path(__file__).resolve().parents[2] / "web" / "lib" / "detection-rules.json"


def _field(event: dict[str, Any], name: str) -> Any:
    return event.get(name, (event.get("fields") or {}).get(name))


def _condition_matches(event: dict[str, Any], condition: dict[str, Any]) -> bool:
    actual = _field(event, condition["field"])
    expected = condition.get("value")
    operator = condition.get("op")
    left = str(actual if actual is not None else "").lower()
    if operator == "equals":
        return left == str(expected).lower()
    if operator == "not_equals":
        return left != str(expected).lower()
    if operator == "in":
        return any(left == str(value).lower() for value in expected or [])
    if operator == "contains":
        return str(expected).lower() in left
    if operator == "contains_any":
        return any(str(value).lower() in left for value in expected or [])
    if operator == "greater_than":
        try:
            return float(actual) > float(expected)
        except (TypeError, ValueError):
            return False
    return False


def _matches(event: dict[str, Any], logic: dict[str, Any]) -> bool:
    conditions = logic.get("conditions", [])
    return bool(conditions) and all(_condition_matches(event, condition) for condition in conditions)


def _parse_time(value: Any) -> datetime:
    raw = str(value or "").replace("Z", "+00:00")
    return datetime.fromisoformat(raw)


def default_rules() -> tuple[DetectionRule, ...]:
    """Load Sigma metadata and normalized execution logic from one catalogue."""
    catalogue = json.loads(_catalogue_path().read_text(encoding="utf-8"))
    rules = []
    for definition in catalogue.get("rules", []):
        logic = definition.get("logic", {})
        rules.append(DetectionRule(
            rule_id=definition["rule_id"],
            title=definition["title"],
            description=definition["description"],
            severity=definition["severity"],
            event_type=definition["event_type"],
            mitre_technique=definition["mitre_technique"],
            predicate=lambda event, criteria=logic: _matches(event, criteria),
            evidence_fields=tuple(definition.get("evidence_fields", [])),
            logic=logic,
        ))
    return tuple(rules)


def run_detections(
    events: Iterable[dict[str, Any]], rules: Iterable[DetectionRule] | None = None
) -> list[Alert]:
    """Evaluate event and correlation logic, preserving exact triggering evidence."""
    records = list(events)
    active_rules = tuple(rules) if rules is not None else default_rules()
    alerts: list[Alert] = []

    for rule in active_rules:
        candidates = [
            event for event in records
            if event.get("event_type") == rule.event_type and rule.predicate(event)
        ]
        logic = rule.logic or {}
        threshold = int(logic.get("threshold", 1))
        window = timedelta(minutes=int(logic.get("window_minutes", 10)))
        group_fields = logic.get("group_by", [])
        groups: dict[tuple[str, ...], list[dict[str, Any]]] = {}
        for event in candidates:
            key = tuple(str(_field(event, field) or "unknown") for field in group_fields)
            if threshold <= 1:
                key = (*key, str(event.get("event_id", "")))
            groups.setdefault(key, []).append(event)

        for key, group_events in groups.items():
            try:
                ordered = sorted(group_events, key=lambda item: _parse_time(item.get("timestamp")))
            except (TypeError, ValueError):
                ordered = group_events
            for anchor in ordered:
                try:
                    anchor_time = _parse_time(anchor.get("timestamp"))
                    window_events = [
                        event for event in ordered
                        if anchor_time <= _parse_time(event.get("timestamp")) <= anchor_time + window
                    ]
                except (TypeError, ValueError):
                    window_events = [anchor]
                distinct_field = logic.get("distinct_field")
                count = (
                    len({str(_field(event, distinct_field) or "") for event in window_events})
                    if distinct_field else len(window_events)
                )
                if count < threshold:
                    continue
                triggers = window_events[:threshold]
                evidence: dict[str, Any] = {
                    "trigger_event_ids": [str(event.get("event_id", "")) for event in triggers],
                    "trigger_count": count,
                    "trigger_reason": (
                        f"{count} distinct {distinct_field} values within {logic.get('window_minutes', 10)} minutes"
                        if distinct_field else
                        f"{count} matching events within {logic.get('window_minutes', 10)} minutes"
                    ),
                    "group": "|".join(key) if key else "single-event",
                }
                for field in rule.evidence_fields:
                    values = [_field(event, field) for event in triggers if _field(event, field) is not None]
                    if values:
                        evidence[field] = values[0] if len(values) == 1 else values
                first = triggers[0]
                event_id = str(first["event_id"])
                alerts.append(Alert(
                    alert_id=f"{rule.rule_id}:{event_id}",
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=rule.severity,
                    event_id=event_id,
                    timestamp=str(first["timestamp"]),
                    host=first.get("host"),
                    user=first.get("user"),
                    mitre_technique=rule.mitre_technique,
                    evidence=evidence,
                ))
                break
    return alerts

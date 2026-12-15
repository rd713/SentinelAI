"""Load and normalize newline-delimited JSON security events."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable


class EventValidationError(ValueError):
    """Raised when an input record cannot be used as a security event."""


def _validate_event(record: Any, line_number: int) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise EventValidationError(f"Line {line_number}: event must be a JSON object")

    required = ("event_id", "timestamp", "event_type")
    missing = [key for key in required if not record.get(key)]
    if missing:
        raise EventValidationError(
            f"Line {line_number}: missing required field(s): {', '.join(missing)}"
        )

    timestamp = str(record["timestamp"])
    try:
        parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError as exc:
        raise EventValidationError(
            f"Line {line_number}: timestamp must be ISO 8601"
        ) from exc

    normalized = dict(record)
    normalized["event_id"] = str(record["event_id"])
    normalized["timestamp"] = parsed.isoformat()
    normalized["event_type"] = str(record["event_type"]).lower()
    for field in ("host", "user", "source_ip", "destination_ip", "process_name"):
        if field in normalized and normalized[field] is not None:
            normalized[field] = str(normalized[field])
    return normalized


def parse_jsonl(lines: Iterable[str]) -> list[dict[str, Any]]:
    """Parse JSONL text, validating each record and preserving input order."""
    events: list[dict[str, Any]] = []
    for line_number, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise EventValidationError(
                f"Line {line_number}: invalid JSON ({exc.msg})"
            ) from exc
        events.append(_validate_event(record, line_number))
    return events


def load_jsonl(path: str | Path) -> list[dict[str, Any]]:
    """Load events from a UTF-8 JSONL file."""
    with Path(path).open("r", encoding="utf-8") as handle:
        return parse_jsonl(handle)

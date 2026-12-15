"""Group alerts into simple analyst-facing investigation buckets."""

from __future__ import annotations

from collections import defaultdict
from typing import Iterable

from .detection import Alert


def correlate_alerts(alerts: Iterable[Alert]) -> list[dict[str, object]]:
    """Group alerts by host, falling back to user and then an unknown bucket."""
    groups: dict[str, list[Alert]] = defaultdict(list)
    for alert in alerts:
        key = alert.host or (f"user:{alert.user}" if alert.user else "unknown")
        groups[key].append(alert)

    incidents: list[dict[str, object]] = []
    for key, grouped in sorted(groups.items()):
        ordered = sorted(grouped, key=lambda item: (item.timestamp, item.alert_id))
        incidents.append(
            {
                "incident_id": f"INC-{len(incidents) + 1:04d}",
                "group_key": key,
                "alert_count": len(ordered),
                "highest_severity": next(
                    (severity for severity in ("critical", "high", "medium", "low")
                     if any(item.severity == severity for item in ordered)),
                    "informational",
                ),
                "event_ids": [item.event_id for item in ordered],
                "alerts": [item.to_dict() for item in ordered],
            }
        )
    return incidents

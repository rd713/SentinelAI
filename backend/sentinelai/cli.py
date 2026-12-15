"""Command-line entry point for the local SentinelAI MVP."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .correlation import correlate_alerts
from .detection import run_detections
from .ingest import load_jsonl


def main() -> None:
    parser = argparse.ArgumentParser(description="Run SentinelAI against a JSONL event file")
    parser.add_argument("events", type=Path, help="Path to newline-delimited JSON events")
    args = parser.parse_args()

    events = load_jsonl(args.events)
    alerts = run_detections(events)
    result = {
        "events_loaded": len(events),
        "alerts_generated": len(alerts),
        "alerts": [alert.to_dict() for alert in alerts],
        "incidents": correlate_alerts(alerts),
    }
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

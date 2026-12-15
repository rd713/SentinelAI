import json

import pytest

from sentinelai.correlation import correlate_alerts
from sentinelai.detection import run_detections
from sentinelai.ingest import EventValidationError, parse_jsonl


def test_ingestion_normalizes_event_and_timestamp():
    events = parse_jsonl([
        '{"event_id":"E-1","timestamp":"2026-12-01T10:00:00Z","event_type":"PROCESS_START","host":"WS-01"}'
    ])
    assert events[0]["event_type"] == "process_start"
    assert events[0]["timestamp"] == "2026-12-01T10:00:00+00:00"


def test_ingestion_rejects_missing_required_fields():
    with pytest.raises(EventValidationError, match="missing required"):
        parse_jsonl(['{"event_id":"E-1","event_type":"process_start"}'])


def test_ingestion_rejects_invalid_json():
    with pytest.raises(EventValidationError, match="invalid JSON"):
        parse_jsonl(["not-json"])


def test_encoded_powershell_detection_cites_exact_event():
    event = {
        "event_id": "E-42",
        "timestamp": "2026-12-01T10:00:00+00:00",
        "event_type": "process_start",
        "host": "WS-01",
        "user": "analyst",
        "process_name": "powershell.exe",
        "command_line": "powershell.exe -enc SQBFAFgA",
    }
    alerts = run_detections([event])
    assert len(alerts) == 1
    assert alerts[0].event_id == "E-42"
    assert alerts[0].evidence["command_line"] == event["command_line"]
    assert alerts[0].mitre_technique == "T1059.001"


def test_benign_powershell_does_not_alert():
    event = {
        "event_id": "E-43",
        "timestamp": "2026-12-01T10:00:00+00:00",
        "event_type": "process_start",
        "process_name": "powershell.exe",
        "command_line": "powershell.exe Get-Process",
    }
    assert run_detections([event]) == []


def test_correlation_groups_by_host_and_preserves_event_ids():
    events = [
        {"event_id": "E-1", "timestamp": "2026-12-01T10:00:00+00:00", "event_type": "process_start", "host": "WS-01", "process_name": "powershell.exe", "command_line": "powershell -enc abc"},
        {"event_id": "E-2", "timestamp": "2026-12-01T10:01:00+00:00", "event_type": "process_start", "host": "WS-01", "process_name": "curl.exe", "image_path": "C:\\Temp\\curl.exe"},
    ]
    incidents = correlate_alerts(run_detections(events))
    assert len(incidents) == 1
    assert incidents[0]["group_key"] == "WS-01"
    assert incidents[0]["event_ids"] == ["E-1", "E-2"]


def test_alert_json_is_serializable():
    event = {
        "event_id": "E-44", "timestamp": "2026-12-01T10:00:00+00:00",
        "event_type": "process_start", "process_name": "powershell.exe",
        "command_line": "powershell -enc abc",
    }
    json.dumps([alert.to_dict() for alert in run_detections([event])])

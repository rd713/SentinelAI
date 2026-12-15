# SentinelAI

**Intelligent SOC Investigation & Detection Engineering Platform**

SentinelAI is an evidence-grounded SOC workflow portfolio project. It ingests safe synthetic security telemetry, runs transparent detections, correlates related alerts, and produces analyst-reviewable investigation output.

> **Status:** Source-aware CSV/JSON/JSONL ingestion for selected Sysmon, Windows Security, Zeek, Suricata and network-flow exports is under validation on a feature branch.

## Current MVP

- JSONL telemetry ingestion with required-field and ISO-8601 validation.
- Web upload workflow for JSON/JSONL files, including Sysmon Event ID 1 (Process Create) exports and SentinelAI-normalized events.
- Upload validation with a 4 MB / 10,000-record limit, partial-record error reporting, deterministic detections, and event-level evidence.
- Uploaded files are processed in memory by the web API and are not persisted; the existing synthetic demo remains available.
- Two initial process detections: encoded PowerShell and selected archive/transfer utilities launched from temporary paths.
- Alert evidence includes the exact source event ID, selected source fields, severity, and MITRE ATT&CK technique.
- Basic host/user alert correlation and JSON CLI output.
- Synthetic sample events and automated backend/web smoke tests.

## Run locally

From the repository root:

```bash
cd backend
python -m pip install -e '.[dev]'
pytest
python -m sentinelai.cli ../data/synthetic/events.jsonl
```

The Python runtime uses the standard library. `pytest` is the sole development dependency.

## Real log upload

Open **Real log ingestion** from the dashboard navigation. Upload a `.json` or `.jsonl` file containing either:

- Sysmon JSON records with `EventID: 1`, `EventData.Image`, `CommandLine`, `ParentImage`, `User`, and `UtcTime` (or `System.TimeCreated.SystemTime`).
- SentinelAI-normalized records with `event_id`, `timestamp`, and `event_type`; process detections also use `process_name`, `command_line`, and `image_path`.

The first upload release supports Sysmon Process Create only; it does not yet parse EVTX, XML, CSV, or other Sysmon event IDs. Uploads are limited to 4 MB and 10,000 records. Events are normalized and evaluated in the request, and the uploaded file is not stored. This is a bounded demo endpoint, not a continuous collector or production log-storage service.

A safe sample Sysmon record is provided at [data/synthetic/sysmon-process-create.jsonl](data/synthetic/sysmon-process-create.jsonl). Upload it to verify the encoded PowerShell detection.

## Shared detection rules

The language-neutral catalogue at [web/lib/detection-rules.json](web/lib/detection-rules.json) is the source of truth for the initial rules. The Python engine loads it for local CLI execution, and the Next.js upload API imports the same catalogue. This prevents the two runtimes from silently drifting as rules evolve.

## Safety and data policy

- Use synthetic or appropriately licensed public telemetry only.
- Never add employer, client, or other proprietary logs, code, queries, or incident data.
- No paid APIs, subscriptions, billing-enabled dependencies, or API keys are required for this MVP.
- Detections remain deterministic and analyst-reviewable. An alert is an investigative lead, not a verdict.

## Roadmap

1. Expand normalized event schemas and detection tests.
2. Add Sigma rule parsing/validation and labelled scenario evaluation.
3. Add evidence-grounded investigation summaries and report export.
4. Add persistence and analyst feedback only after a free, no-billing architecture is verified.

See [the architecture notes](docs/architecture.md) for the current design and limitations.

## Disclaimer

SentinelAI is an educational portfolio project, not a production SIEM or a substitute for human security review.

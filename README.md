# SentinelAI

**Intelligent SOC Investigation & Detection Engineering Platform**

SentinelAI is an evidence-grounded SOC workflow portfolio project. It ingests safe synthetic security telemetry, runs transparent detections, correlates related alerts, and produces analyst-reviewable investigation output.

> **Status:** MVP foundation implemented on the `feat/telemetry-detection-mvp` branch. Not yet merged into `main`.

## Current MVP

- JSONL telemetry ingestion with required-field and ISO-8601 validation.
- Deterministic process detections for encoded PowerShell and selected utilities launched from temporary paths.
- Alert evidence includes the exact source event ID, selected source fields, severity, and MITRE ATT&CK technique.
- Basic host/user alert correlation and JSON CLI output.
- Synthetic sample events and automated tests.

## Run locally

From the repository root:

```bash
cd backend
python -m pip install -e '.[dev]'
pytest
python -m sentinelai.cli ../data/synthetic/events.jsonl
```

The runtime uses only the Python standard library. `pytest` is the sole development dependency.

## Safety and data policy

- Use synthetic or appropriately licensed public telemetry only.
- Never add employer, client, or other proprietary logs, code, queries, or incident data.
- No paid APIs, subscriptions, billing-enabled dependencies, or API keys are required for this MVP.
- Detections remain deterministic and analyst-reviewable. An alert is an investigative lead, not a verdict.

## Roadmap

1. Expand normalized event schemas and detection tests.
2. Add Sigma rule parsing/validation and labelled scenario evaluation.
3. Add evidence-grounded investigation summaries and report export.
4. Expose the pipeline through a lightweight API and dashboard.

See [the architecture notes](docs/architecture.md) for the current design and limitations.

## Disclaimer

SentinelAI is an educational portfolio project, not a production SIEM or a substitute for human security review.

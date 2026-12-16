# SentinelAI

**Intelligent SOC Investigation & Detection Engineering Platform**

SentinelAI is an analyst-focused SOC workflow project. Analysts upload security telemetry, SentinelAI parses and normalises supported events, evaluates deterministic detection rules, and returns evidence-linked alerts.

> **Current status:** Source-aware CSV/JSON/JSONL ingestion for selected Sysmon, Windows Security and network telemetry is implemented on a feature branch and undergoing CI/preview validation.

## Current ingestion scope

- **Formats:** CSV, JSON, JSONL and NDJSON.
- **Sysmon:** Event ID 1 (Process Create), 3 (Network Connection), and 22 (DNS Query).
- **Windows Security:** Event IDs 4624 (successful logon), 4625 (failed logon), 4732 (member added to local security group), and 4733 (member removed).
- **Network:** Zeek conn/dns JSON or JSONL, Suricata EVE JSON, and common network-flow CSV/JSON exports.
- Source selection can be automatic or explicitly selected in the upload page.
- Original event records are retained inside each normalised event as raw_event.
- Unsupported event IDs and invalid records are reported rather than silently discarded.
- Detection execution distinguishes triggered, no-match, not-applicable and insufficient-data outcomes.

The upload endpoint currently enforces a 4 MB file limit and a 10,000-record limit. Uploaded events, alerts and the execution summary are retained in browser session storage for the current session only. There is no durable server-side persistence, continuous collector, direct SIEM connector, EVTX decoder or PCAP decoder yet.

## Dashboard behaviour

The SOC overview displays only uploaded telemetry and alerts generated from the uploaded batch. It does not present synthetic sample alerts as operational activity. Synthetic fixtures remain in automated tests only, to protect parser and detection behaviour against regressions.

## Run locally

From the repository root:

```bash
cd backend
python -m pip install -e '.[dev]'
pytest
python -m sentinelai.cli ../data/synthetic/events.jsonl
```

The Python runtime uses the standard library. `pytest` is the sole development dependency.

## Shared detection rules

The language-neutral catalogue at [web/lib/detection-rules.json](web/lib/detection-rules.json) is the source of truth for detection metadata and execution logic. The Python engine loads it for local CLI execution, and the Next.js upload API imports the same catalogue.

## Safety and data policy

- Use logs from systems you own or are authorised to test, or appropriately licensed public datasets.
- Never upload employer/client logs, proprietary queries, secrets, or confidential incident records.
- No paid APIs, subscriptions, billing-enabled dependencies, or API keys are required for this milestone.
- Detections remain deterministic and analyst-reviewable. An alert is an investigative lead, not a verdict.

## Next milestones

1. Validate parser compatibility against representative public Sysmon, Windows Security, Zeek, Suricata and network-flow datasets.
2. Add durable storage and alert lifecycle management.
3. Build the analyst investigation workspace, notes, disposition and escalation workflow.
4. Introduce AI investigation only after the non-AI SOC workflow is reliable.

See [the architecture notes](docs/architecture.md) for design and limitations.

## Disclaimer

SentinelAI is an educational portfolio project, not a production SIEM or a substitute for human security review.

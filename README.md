# SentinelAI

**Intelligent SOC Investigation & Detection Engineering Platform**

SentinelAI is a portfolio project for building an evidence-grounded SOC workflow: ingest security telemetry, run transparent detections, correlate related events, and help analysts investigate incidents with traceable evidence.

> Status: Early development. The current repository contains the project plan; implementation is starting with a deterministic MVP.

## Goals

- Ingest safe, public or synthetic security telemetry.
- Run explainable detections and validate Sigma rules.
- Correlate events using timestamps, hosts, users, IPs, and process identifiers.
- Produce investigation summaries that cite exact event IDs and distinguish evidence from hypotheses.
- Evaluate detection quality and investigation usefulness with repeatable test scenarios.

## Safety and data policy

- Never use employer, client, or other proprietary logs, queries, code, or incident data.
- Use synthetic fixtures and appropriately licensed public datasets only.
- No paid APIs, paid subscriptions, or billing-enabled dependencies.
- No secrets or API keys are required for the initial MVP.
- AI-generated conclusions must be evidence-backed; detections remain deterministic and analyst-reviewable.

## Planned MVP

1. **Telemetry pipeline** — load normalized JSON events from local sample files.
2. **Detection engine** — execute a small set of transparent rules and return alert evidence.
3. **Correlation** — group related events into investigation timelines.
4. **Analyst view** — show alerts, severity, matched evidence, and recommended next steps.
5. **Tests and evaluation** — validate scenarios and measure precision, recall, and false-positive rate on labelled synthetic data.

## Proposed stack

- Python and FastAPI for the investigation API
- Sigma-compatible detection concepts and YAML rule definitions
- pytest for scenario tests
- Next.js/React for a dashboard, with Vercel-compatible deployment
- SQLite for the first local milestone; persistence can be revisited after the core pipeline works

The stack may evolve as implementation constraints are tested. The first milestone prioritizes a working ingestion-and-detection pipeline over a polished dashboard.

## Repository layout (planned)

```text
sentinelai/
├── backend/
│   ├── app/
│   └── tests/
├── detections/
├── data/
│   └── synthetic/
├── docs/
└── frontend/
```

## Development

Implementation instructions and architecture decisions will be added as the MVP takes shape. Contributions should preserve the data-safety and evidence-grounding principles above.

## Disclaimer

SentinelAI is an educational portfolio project, not a production SIEM, incident-response service, or substitute for human security review.

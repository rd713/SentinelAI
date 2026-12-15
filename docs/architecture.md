# SentinelAI MVP architecture

## Data flow

1. `ingest.py` reads newline-delimited JSON and validates the minimum event contract (`event_id`, ISO-8601 `timestamp`, and `event_type`).
2. `detection.py` evaluates deterministic, inspectable rules. Each alert stores its source `event_id`, rule ID, severity, ATT&CK technique, and selected source fields as evidence.
3. `correlation.py` groups generated alerts by host (or user when host is unavailable) and preserves the ordered source event IDs.
4. `cli.py` emits a JSON report that can later be consumed by an API or dashboard.

## Trust boundaries

- Input data is treated as untrusted. Invalid JSON and missing required fields fail with a line-specific validation error.
- Detection rules are deterministic; an AI model is not involved in deciding whether an event matches.
- An alert is a lead for analyst review, not proof of malicious activity.
- Every generated alert must retain a direct reference to its originating event.

## Initial limitations

- Rules are narrow examples, not comprehensive coverage.
- Correlation is a simple host/user grouping, not temporal entity resolution.
- No external enrichment, database, API server, or hosted model is used in this milestone.
- The bundled events are synthetic and use documentation-only IP ranges/domains.

import { NextRequest, NextResponse } from "next/server";
import detectionCatalogue from "../../../lib/detection-rules.json";

export const runtime = "nodejs";

const MAX_BYTES = 4 * 1024 * 1024;
const MAX_EVENTS = 10_000;

type EventRecord = Record<string, unknown>;

function pick(record: EventRecord, ...keys: string[]): unknown {
  for (const key of keys) {
    if (record[key] !== undefined && record[key] !== null && record[key] !== "") return record[key];
  }
  return undefined;
}

function normalize(record: EventRecord, index: number): EventRecord {
  // Accept SentinelAI's common schema and common Sysmon JSON exports.
  const eventData = (record.EventData ?? record.event_data ?? {}) as EventRecord;
  const system = (record.System ?? record.system ?? {}) as EventRecord;
  const eventIdNode = (system.EventID ?? record.EventID ?? record.event_id) as unknown;
  const eventIdNumber = typeof eventIdNode === "object" && eventIdNode !== null && "#text" in eventIdNode
    ? (eventIdNode as EventRecord)["#text"] : eventIdNode;
  const eventId = String(eventIdNumber ?? "");
  const sysmon = eventId === "1" || Object.keys(eventData).length > 0;
  const get = (...keys: string[]) => pick(record, ...keys) ?? pick(eventData, ...keys);
  const timestamp = String(
    get("timestamp", "UtcTime", "TimeCreated", "time") ??
    (system.TimeCreated as EventRecord | undefined)?.SystemTime ?? ""
  );
  const parsed = new Date(timestamp);
  if (!timestamp || Number.isNaN(parsed.getTime())) throw new Error("timestamp must be a valid ISO-8601 date/time");

  const rawType = String(get("event_type", "eventType", "EventType") ?? "");
  const type = eventId === "1" ? "process_start" :
    eventId === "4625" ? "windows_logon" :
    (eventId === "4732" || eventId === "4733") ? "windows_group_change" :
    rawType.toLowerCase().replace(/[\\s-]+/g, "_");
  const imagePath = String(get("image_path", "Image", "ExecutablePath") ?? "");
  const rawProcessName = String(get("process_name", "ProcessName") ?? imagePath);
  const processName = rawProcessName.split(/[\\/]/).filter(Boolean).pop() ?? "";
  const commandLine = String(get("command_line", "CommandLine", "cmdline") ?? "");
  const parent = String(get("parent_process", "ParentImage", "ParentProcessName") ?? "");
  const host = String(get("host", "Computer", "Hostname", "hostname") ?? system.Computer ?? "");
  const user = String(get("user", "User", "username", "SubjectUserName") ?? "");

  if (!sysmon && (!record.event_id || !record.event_type)) {
    throw new Error("record must contain event_id, timestamp and event_type (or be a Sysmon Event ID 1 record)");
  }
  if (sysmon && !["1", "4625", "4732", "4733"].includes(eventId) && !rawType) {
    throw new Error("Structured Windows event uploads currently support Event IDs 1, 4625, 4732 and 4733; other event IDs need an adapter");
  }

  return {
    ...record,
    event_id: String(record.event_id ?? `SYSMON-${index + 1}`),
    timestamp: parsed.toISOString(),
    event_type: type,
    source: String(record.source ?? (sysmon ? "sysmon" : "uploaded")),
    host, user, process_name: processName, image_path: imagePath,
    command_line: commandLine, parent_process: parent,
    process_guid: String(get("ProcessGuid", "process_guid") ?? ""),
    process_id: String(get("ProcessId", "process_id") ?? ""),
    event_code: String(get("event_code", "EventID") ?? eventId),
    source_ip: String(get("source_ip", "IpAddress", "SourceIp", "SourceIP") ?? ""),
    target_user: String(get("target_user", "TargetUserName", "TargetUserPrincipalName") ?? ""),
    group_name: String(get("group_name", "GroupName", "TargetUserName", "TargetSid") ?? ""),
    member_name: String(get("member_name", "MemberName") ?? ""),
    subject_user: String(get("subject_user", "SubjectUserName") ?? ""),
  };
}

type DetectionDefinition = {
  rule_id: string; title: string; description: string; severity: string;
  event_type: string; mitre_technique: string; evidence_fields: string[];
  logic: { conditions: Array<{field:string;op:string;value:unknown}>; group_by?: string[]; threshold: number; window_minutes: number; distinct_field?: string };
};

function fieldValue(event: EventRecord, field: string): unknown {
  return event[field] ?? ((event.fields as EventRecord | undefined)?.[field]);
}

function conditionMatches(event: EventRecord, condition: {field:string;op:string;value:unknown}): boolean {
  const actual = fieldValue(event, condition.field);
  const left = String(actual ?? "").toLowerCase();
  const expected = condition.value;
  if (condition.op === "equals") return left === String(expected).toLowerCase();
  if (condition.op === "not_equals") return left !== String(expected).toLowerCase();
  if (condition.op === "in") return Array.isArray(expected) && expected.some(value => left === String(value).toLowerCase());
  if (condition.op === "contains") return left.includes(String(expected).toLowerCase());
  if (condition.op === "contains_any") return Array.isArray(expected) && expected.some(value => left.includes(String(value).toLowerCase()));
  if (condition.op === "greater_than") return Number(actual) > Number(expected);
  return false;
}

function detect(events: EventRecord[]) {
  const alerts: EventRecord[] = [];
  const rules = detectionCatalogue.rules as DetectionDefinition[];
  for (const rule of rules) {
    const matched = events.filter(event =>
      event.event_type === rule.event_type && rule.logic.conditions.every(condition => conditionMatches(event, condition))
    );
    const groups = new Map<string, EventRecord[]>();
    for (const event of matched) {
      const groupKey = (rule.logic.group_by ?? []).map(field => String(fieldValue(event, field) ?? "unknown")).join("|");\n      const key = (rule.logic.threshold || 1) <= 1 ? `${groupKey}|${String(event.event_id)}` : groupKey;
      groups.set(key, [...(groups.get(key) ?? []), event]);
    }
    for (const [group, groupEvents] of Array.from(groups.entries())) {
      const sorted = [...groupEvents].sort((a,b) => new Date(String(a.timestamp)).getTime() - new Date(String(b.timestamp)).getTime());
      const threshold = rule.logic.threshold || 1;
      for (let i=0; i<sorted.length; i++) {
        const start = new Date(String(sorted[i].timestamp)).getTime();
        const windowEvents = sorted.filter(event => {
          const time = new Date(String(event.timestamp)).getTime();
          return time >= start && time <= start + rule.logic.window_minutes * 60_000;
        });
        const count = rule.logic.distinct_field
          ? new Set(windowEvents.map(event => String(fieldValue(event, rule.logic.distinct_field!) ?? ""))).size
          : windowEvents.length;
        if (count < threshold) continue;
        const triggerEvents = windowEvents.slice(0, threshold);
        const evidence: EventRecord = {
          trigger_event_ids: triggerEvents.map(event => event.event_id),
          trigger_count: count,
          trigger_reason: rule.logic.distinct_field
            ? `${count} distinct ${rule.logic.distinct_field} values within ${rule.logic.window_minutes} minutes`
            : `${count} matching events within ${rule.logic.window_minutes} minutes`,
          group
        };
        for (const field of rule.evidence_fields) {
          const values = triggerEvents.map(event => fieldValue(event, field)).filter(value => value !== undefined && value !== null);
          if (values.length) evidence[field] = values.length === 1 ? values[0] : values;
        }
        alerts.push({
          alert_id: `${rule.rule_id}:${String(sorted[i].event_id)}`,
          rule_id: rule.rule_id, title: rule.title, severity: rule.severity,
          event_id: String(sorted[i].event_id), timestamp: sorted[i].timestamp,
          host: sorted[i].host, user: sorted[i].user,
          mitre_technique: rule.mitre_technique, evidence
        });
        break;
      }
    }
  }
  return alerts;
}

export async function POST(request: NextRequest) {
  try {
    const form = await request.formData();
    const file = form.get("file");
    if (!(file instanceof File)) return NextResponse.json({ error: "Choose a JSON or JSONL file." }, { status: 400 });
    if (file.size > MAX_BYTES) return NextResponse.json({ error: "File exceeds the 4 MB upload limit." }, { status: 413 });
    const text = await file.text();
    const trimmed = text.trim();
    if (!trimmed) return NextResponse.json({ error: "The uploaded file is empty." }, { status: 400 });

    let records: unknown[] = [];
    let parsedWholeFile = false;
    if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
      try {
        const parsed = JSON.parse(trimmed);
        records = Array.isArray(parsed) ? parsed : [parsed];
        parsedWholeFile = true;
      } catch {
        parsedWholeFile = false;
      }
    }
    if (!parsedWholeFile) {
      records = trimmed.split(/\r?\n/).filter(line => line.trim() && !line.trim().startsWith("#"))
        .map((line, i) => {
          try { return JSON.parse(line); }
          catch { throw new Error(`Line ${i + 1}: invalid JSON`); }
        });
    }
    if (records.length > MAX_EVENTS) return NextResponse.json({ error: "File exceeds the 10,000 event limit." }, { status: 413 });

    const events: EventRecord[] = [];
    const errors: string[] = [];
    records.forEach((item, i) => {
      try {
        if (!item || typeof item !== "object" || Array.isArray(item)) throw new Error("record must be a JSON object");
        events.push(normalize(item as EventRecord, i));
      } catch (error) {
        errors.push(`Record ${i + 1}: ${error instanceof Error ? error.message : "invalid record"}`);
      }
    });
    if (!events.length) return NextResponse.json({ error: "No valid events found.", errors: errors.slice(0, 100) }, { status: 422 });

    const alerts = detect(events);
    return NextResponse.json({
      filename: file.name, source: "uploaded", events_loaded: events.length,
      invalid_records: errors.length, errors: errors.slice(0, 100),
      alerts_generated: alerts.length, events, alerts,
      note: "Processed in memory for this request. The uploaded file is not persisted."
    });
  } catch (error) {
    return NextResponse.json({ error: error instanceof Error ? error.message : "Unable to process upload." }, { status: 400 });
  }
}

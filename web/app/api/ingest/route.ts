import { NextRequest, NextResponse } from "next/server";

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
  const type = sysmon && eventId === "1" ? "process_start" :
    rawType.toLowerCase().replace(/[\s-]+/g, "_");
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
  if (sysmon && eventId !== "1" && !rawType) {
    throw new Error("Sysmon upload currently supports Event ID 1 (Process Create); other event IDs need an adapter");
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
  };
}

function detect(events: EventRecord[]) {
  const alerts: EventRecord[] = [];
  for (const event of events) {
    const process = String(event.process_name ?? "").toLowerCase();
    const command = String(event.command_line ?? "").toLowerCase();
    const image = String(event.image_path ?? "").toLowerCase();
    const encoded = [" -enc ", " -encodedcommand ", " -e "].some(token => command.includes(token));
    if (event.event_type === "process_start" && ["powershell.exe", "pwsh.exe"].includes(process) && encoded) {
      alerts.push({
        alert_id: `SENTINEL-001:${event.event_id}`, rule_id: "SENTINEL-001",
        title: "PowerShell encoded command execution", severity: "high",
        event_id: event.event_id, timestamp: event.timestamp, host: event.host, user: event.user,
        mitre_technique: "T1059.001",
        evidence: { process_name: event.process_name, command_line: event.command_line, parent_process: event.parent_process, host: event.host, user: event.user }
      });
    }
    if (event.event_type === "process_start" && ["7z.exe", "7za.exe", "rar.exe", "curl.exe"].includes(process) &&
        ["\\temp\\", "/tmp/", "\\appdata\\local\\temp\\"].some(marker => image.includes(marker))) {
      alerts.push({
        alert_id: `SENTINEL-002:${event.event_id}`, rule_id: "SENTINEL-002",
        title: "Suspicious utility launched from a temporary path", severity: "medium",
        event_id: event.event_id, timestamp: event.timestamp, host: event.host, user: event.user,
        mitre_technique: "T1105",
        evidence: { process_name: event.process_name, image_path: event.image_path, command_line: event.command_line, host: event.host, user: event.user }
      });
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

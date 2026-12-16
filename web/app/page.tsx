"use client";

import { useEffect, useMemo, useState } from "react";
import {
  Activity, AlertOctagon, ArrowDownRight, ArrowUpRight, Bell, BookOpen,
  ChevronDown, ChevronRight, CircleHelp, Clock3, FileSearch, Filter,
  LayoutDashboard, Network, Search, Shield, ShieldAlert, SlidersHorizontal,
  Sparkles, Terminal, UploadCloud, X
} from "lucide-react";

type AlertRecord = {
  id: string; title: string; severity: "High" | "Medium"; host: string;
  user: string; time: string; rule: string; technique: string; eventId: string;
  description: string; evidence: string; status: string;
};
type EventRecord = Record<string, unknown>;
type RuleEvaluation = {rule_id:string;status:string;reason:string};

export default function Dashboard() {
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("All severities");
  const [alerts, setAlerts] = useState<AlertRecord[]>([]);
  const [selected, setSelected] = useState<AlertRecord | null>(null);
  const [tab, setTab] = useState("Overview");
  const [showInvestigation, setShowInvestigation] = useState(false);
  const [acknowledged, setAcknowledged] = useState<string[]>([]);
  const [events, setEvents] = useState<EventRecord[]>([]);
  const [filename, setFilename] = useState("");
  const [ruleEvaluations, setRuleEvaluations] = useState<RuleEvaluation[]>([]);

  useEffect(() => {
    try {
      const rawAlerts = JSON.parse(sessionStorage.getItem("sentinelai.uploadedAlerts") ?? "[]") as Array<Record<string, unknown>>;
      const rawEvents = JSON.parse(sessionStorage.getItem("sentinelai.uploadedEvents") ?? "[]") as EventRecord[];
      const summary = JSON.parse(sessionStorage.getItem("sentinelai.uploadSummary") ?? "{}") as Record<string, unknown>;
      const mapped: AlertRecord[] = rawAlerts.map((a, index) => {
        const evidence = (a.evidence ?? {}) as Record<string, unknown>;
        const level = String(a.severity ?? "medium").toLowerCase();
        return {
          id: String(a.alert_id ?? `ALERT-${index + 1}`),
          title: String(a.title ?? "Detection alert"),
          severity: level === "high" || level === "critical" ? "High" : "Medium",
          host: String(a.host ?? "Unknown host"),
          user: String(a.user ?? "Unknown user"),
          time: a.timestamp ? new Date(String(a.timestamp)).toLocaleTimeString() : "Unknown time",
          rule: String(a.rule_id ?? "Unknown rule"),
          technique: String(a.mitre_technique ?? "Unmapped"),
          eventId: String(a.event_id ?? "Unknown event"),
          description: String(evidence.trigger_reason ?? "A detection rule matched uploaded telemetry. Review the source evidence before making a disposition."),
          evidence: JSON.stringify(evidence, null, 2),
          status: "New"
        };
      });
      setEvents(Array.isArray(rawEvents) ? rawEvents : []);
      setAlerts(mapped);
      setSelected(mapped[0] ?? null);
      setFilename(String(summary.filename ?? ""));
      setRuleEvaluations(Array.isArray(summary.rule_evaluations) ? summary.rule_evaluations as RuleEvaluation[] : []);
    } catch {
      setEvents([]);
      setAlerts([]);
      setSelected(null);
      setFilename("");
      setRuleEvaluations([]);
    }
  }, []);

  const filtered = useMemo(() => alerts.filter(a =>
    (severity === "All severities" || a.severity === severity) &&
    [a.title, a.host, a.user, a.id, a.eventId, a.rule].join(" ").toLowerCase().includes(query.toLowerCase())
  ), [alerts, query, severity]);
  const highCount = alerts.filter(a => a.severity === "High").length;
  const evaluatedCount = ruleEvaluations.filter(r => r.status !== "not_applicable").length;
  const triggeredCount = ruleEvaluations.filter(r => r.status === "triggered").length;

  return (
    <main className="shell">
      <aside className="sidebar">
        <div className="brand"><div className="brand-mark"><Shield size={19}/></div><div><strong>Sentinel<span>AI</span></strong><small>SECURITY OPERATIONS</small></div></div>
        <div className="workspace-label">WORKSPACE</div>
        <nav>
          <button className={tab === "Overview" ? "nav-item active" : "nav-item"} onClick={() => setTab("Overview")}><LayoutDashboard size={17}/> Overview</button>
          <a href="/ingest" className="nav-item" style={{textDecoration:"none"}}><FileSearch size={17}/> Log ingestion</a>
          <button className={tab === "Alerts" ? "nav-item active" : "nav-item"} onClick={() => setTab("Alerts")}><ShieldAlert size={17}/> Alerts <span className="nav-count">{alerts.length}</span></button>
          <a href="/detections" className="nav-item" style={{textDecoration:"none"}}><Terminal size={17}/> Detection rules</a>
          <button className="nav-item" onClick={() => setTab("Network telemetry")}><Network size={17}/> Network telemetry</button>
        </nav>
        <div className="sidebar-bottom"><div className="workspace-label">SYSTEM</div><button className="nav-item"><SlidersHorizontal size={17}/> Settings</button><button className="nav-item"><CircleHelp size={17}/> Documentation</button><div className="profile"><div className="avatar">SA</div><div><strong>Analyst workspace</strong><small>Uploaded telemetry</small></div><ChevronDown size={15}/></div></div>
      </aside>

      <section className="main-area">
        <header className="topbar"><div className="breadcrumbs">Workspace <ChevronRight size={14}/> <b>{tab}</b></div><div className="top-actions"><span className="env-pill"><i style={{background:events.length?"#22a06b":"#98a2b3"}}/>{events.length ? "UPLOADED TELEMETRY" : "NO TELEMETRY"}</span><button className="icon-button" aria-label="Notifications"><Bell size={18}/></button><div className="avatar small">SA</div></div></header>
        <div className="content">
          <div className="page-heading"><div><div className="eyebrow">SECURITY OPERATIONS / {events.length ? "LATEST UPLOAD" : "AWAITING DATA"}</div><h1>{tab === "Overview" ? "SOC overview" : tab}</h1><p>{events.length ? `Review detections generated from ${filename || "your uploaded telemetry"}.` : "Upload security telemetry to populate your alert queue. No sample or synthetic alerts are displayed."}</p></div><a className="outline-button" href="/ingest"><UploadCloud size={16}/> Upload logs</a></div>

          <div className="metrics">
            <Metric label="Events ingested" value={String(events.length)} note="Latest browser session" icon={<Activity size={18}/>} />
            <Metric label="Alerts generated" value={String(alerts.length)} note="From uploaded events" icon={<AlertOctagon size={18}/>} accent="amber"/>
            <Metric label="High severity" value={String(highCount)} note="Requires analyst review" icon={<ShieldAlert size={18}/>} accent="red"/>
            <Metric label="Rules triggered" value={String(triggeredCount)} note={`${evaluatedCount} applicable rules evaluated`} icon={<BookOpen size={18}/>} />
          </div>

          <div className="section-heading"><div><h2>Alert queue</h2><p>{events.length ? "Detections produced by the latest uploaded batch." : "No alerts until security logs have been uploaded and evaluated."}</p></div><span className="subtle-tag">{events.length ? "DETERMINISTIC DETECTIONS" : "EMPTY STATE"}</span></div>
          <div className="work-grid">
            <section className="panel queue-panel">
              <div className="panel-toolbar"><div className="searchbox"><Search size={16}/><input value={query} onChange={e => setQuery(e.target.value)} placeholder="Search alerts, hosts, users..."/></div><select value={severity} onChange={e => setSeverity(e.target.value)} aria-label="Filter severity"><option>All severities</option><option>High</option><option>Medium</option></select><button className="filter-button" aria-label="Reset filters" onClick={() => {setQuery("");setSeverity("All severities");}}><Filter size={15}/></button></div>
              <div className="table-head"><span>ALERT</span><span>SEVERITY</span><span>HOST</span><span>TIME</span></div>
              {filtered.map(alert => <button key={alert.id} className={selected?.id === alert.id ? "alert-row selected" : "alert-row"} onClick={() => setSelected(alert)}><span className="alert-name"><b>{alert.title}</b><small>{alert.id} · {alert.rule}</small></span><span><em className={alert.severity === "High" ? "severity high" : "severity medium"}>{alert.severity}</em></span><span className="host">{alert.host}</span><span className="time">{alert.time}</span></button>)}
              {filtered.length === 0 && <div className="empty">{events.length ? "No alerts match these filters. No matching detections does not establish that activity is benign." : "No uploaded telemetry yet. Upload a CSV, JSON or JSONL file to run the detection library."}<p><a href="/ingest">Go to log ingestion</a></p></div>}
              <div className="queue-footer">Showing {filtered.length} of {alerts.length} alerts <span>{filename ? `Source: ${filename}` : "Source: no upload"}</span></div>
            </section>

            <section className="panel detail-panel">
              {selected ? <>
                <div className="detail-top"><div><div className="eyebrow">SELECTED ALERT</div><span className={selected.severity === "High" ? "severity high" : "severity medium"}>{selected.severity} severity</span></div><button className="icon-button" aria-label="More options"><ChevronDown size={17}/></button></div>
                <h3>{selected.title}</h3><p className="detail-description">{selected.description}</p>
                <div className="detail-facts"><Fact label="HOST" value={selected.host}/><Fact label="USER" value={selected.user}/><Fact label="EVENT ID" value={selected.eventId}/><Fact label="DETECTION RULE" value={selected.rule}/></div>
                <div className="evidence-box"><div className="evidence-title"><FileSearch size={15}/> OBSERVED EVIDENCE</div><code>{selected.evidence}</code><small>Evidence linked to source event {selected.eventId}</small></div>
                <div className="mitre-row"><span>MITRE ATT&CK</span><b>{selected.technique}</b><span className="technique-name">Technique mapping from detection rule</span></div>
                <button className="primary-button" onClick={() => setShowInvestigation(true)}><FileSearch size={16}/> Open investigation workspace <ArrowUpRight size={15}/></button>
                <button className="text-button" onClick={() => setAcknowledged(old => old.includes(selected.id) ? old.filter(x => x !== selected.id) : [...old, selected.id])}>{acknowledged.includes(selected.id) ? "Marked for review ✓" : "Mark as reviewed"}</button>
              </> : <div className="empty"><ShieldAlert size={24}/><p>Select an alert to inspect its evidence.</p><span>Alerts will appear here after matching uploaded events.</span></div>}
            </section>
          </div>

          <div className="bottom-grid"><section className="panel mini-panel"><div className="mini-heading"><div><h3>Recent uploaded events</h3><p>Most recent records in the current upload</p></div><Clock3 size={17}/></div>{events.slice(-4).reverse().map((event,i)=><ActivityLine key={String(event.event_id??i)} time={event.timestamp?new Date(String(event.timestamp)).toLocaleTimeString():"Unknown time"} title={String(event.event_type??"Unclassified event")} meta={`${String(event.host??"Unknown host")} · ${String(event.event_id??"No event ID")}`}/>)}{events.length===0&&<div className="empty">No events loaded.</div>}</section><section className="panel mini-panel"><div className="mini-heading"><div><h3>Detection execution</h3><p>Rule evaluation for the latest upload</p></div><Shield size={17}/></div><div className="health-row"><span>Rules triggered</span><b>{triggeredCount}</b></div><div className="health-row"><span>Applicable rules evaluated</span><b>{evaluatedCount}</b></div><div className="health-row"><span>Insufficient telemetry</span><b>{ruleEvaluations.filter(r=>r.status==="insufficient_data").length}</b></div><div className="health-note"><Shield size={14}/> A no-match result is not proof of benign activity.</div></section></div>
          <footer>SentinelAI <span>Uploaded telemetry only · No synthetic alerts</span></footer>
        </div>
      </section>

      {showInvestigation && selected && <div className="modal-backdrop" onClick={() => setShowInvestigation(false)}><section className="investigation-modal" onClick={e => e.stopPropagation()}><div className="modal-header"><div><div className="eyebrow">INVESTIGATION WORKSPACE</div><h2>{selected.title}</h2></div><button className="icon-button" onClick={() => setShowInvestigation(false)} aria-label="Close"><X size={18}/></button></div><div className="notice"><FileSearch size={17}/> AI analysis is not enabled. This workspace currently presents deterministic detection evidence for analyst review.</div><h3>Detection evidence</h3><p>{selected.description}</p><div className="evidence-box"><div className="evidence-title"><FileSearch size={15}/> SOURCE EVIDENCE · {selected.eventId}</div><code>{selected.evidence}</code></div><div className="modal-footer">Analyst notes and close/escalate actions are the next alert-management milestone.</div></section></div>}
    </main>
  );
}

function Metric({label,value,note,icon,accent=""}:{label:string;value:string;note:string;icon:React.ReactNode;accent?:string}) {
  return <div className="metric-card"><div className={"metric-icon "+accent}>{icon}</div><div className="metric-label">{label}</div><div className="metric-value">{value}</div><div className="metric-note">{note}</div></div>;
}
function Fact({label,value}:{label:string;value:string}) { return <div className="fact"><small>{label}</small><b>{value}</b></div>; }
function ActivityLine({time,title,meta}:{time:string;title:string;meta:string}) { return <div className="activity-line"><span className="activity-time">{time}</span><div><b>{title}</b><small>{meta}</small></div><ArrowDownRight size={14}/></div>; }

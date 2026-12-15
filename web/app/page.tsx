"use client";

import { useMemo, useState } from "react";
import {
  Activity, AlertOctagon, ArrowDownRight, ArrowUpRight, Bell, BookOpen,
  ChevronDown, ChevronRight, CircleHelp, Clock3, Command, FileSearch,
  Filter, LayoutDashboard, Network, Search, Shield, ShieldAlert,
  SlidersHorizontal, Sparkles, Terminal, UserRound, X
} from "lucide-react";

type Alert = {
  id: string; title: string; severity: "High" | "Medium"; host: string;
  user: string; time: string; rule: string; technique: string; eventId: string;
  description: string; evidence: string; status: string;
};

const alerts: Alert[] = [
  { id: "ALT-0001", title: "PowerShell encoded command execution", severity: "High", host: "WS-FIN-014", user: "j.smith", time: "10:02:11", rule: "SENTINEL-001", technique: "T1059.001", eventId: "SYN-002", description: "PowerShell was launched with an encoded-command switch. The parent process was Microsoft Word.", evidence: "powershell.exe -NoProfile -enc SQBFAFgA", status: "New" },
  { id: "ALT-0002", title: "Utility launched from temporary path", severity: "Medium", host: "WS-ENG-002", user: "a.lee", time: "10:03:05", rule: "SENTINEL-002", technique: "T1105", eventId: "SYN-003", description: "A transfer utility was executed from a user temporary directory.", evidence: "C:\\Users\\a.lee\\AppData\\Local\\Temp\\curl.exe", status: "New" }
];

export default function Dashboard() {
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("All severities");
  const [selected, setSelected] = useState(alerts[0]);
  const [tab, setTab] = useState("Overview");
  const [showInvestigation, setShowInvestigation] = useState(false);
  const [acknowledged, setAcknowledged] = useState<string[]>([]);
  const filtered = useMemo(() => alerts.filter(a =>
    (severity === "All severities" || a.severity === severity) &&
    [a.title, a.host, a.user, a.id, a.eventId].join(" ").toLowerCase().includes(query.toLowerCase())
  ), [query, severity]);

  return (
    <main className="shell">
      <aside className="sidebar">
        <div className="brand"><div className="brand-mark"><Shield size={19}/></div><div><strong>Sentinel<span>AI</span></strong><small>SECURITY OPERATIONS</small></div></div>
        <div className="workspace-label">WORKSPACE</div>
        <nav>
          <button className={tab === "Overview" ? "nav-item active" : "nav-item"} onClick={() => setTab("Overview")}><LayoutDashboard size={17}/> Overview</button>\n          <a href="/ingest" className="nav-item" style={{textDecoration:"none"}}><FileSearch size={17}/> Real log ingestion</a>
          <button className={tab === "Incidents" ? "nav-item active" : "nav-item"} onClick={() => setTab("Incidents")}><ShieldAlert size={17}/> Incidents <span className="nav-count">2</span></button>
          <button className={tab === "Detection rules" ? "nav-item active" : "nav-item"} onClick={() => setTab("Detection rules")}><Terminal size={17}/> Detection rules</button>
          <button className={tab === "Threat intelligence" ? "nav-item active" : "nav-item"} onClick={() => setTab("Threat intelligence")}><Network size={17}/> Threat intelligence</button>
        </nav>
        <div className="sidebar-bottom"><div className="workspace-label">SYSTEM</div><button className="nav-item"><SlidersHorizontal size={17}/> Settings</button><button className="nav-item"><CircleHelp size={17}/> Documentation</button><div className="profile"><div className="avatar">RD</div><div><strong>Analyst workspace</strong><small>Local demo environment</small></div><ChevronDown size={15}/></div></div>
      </aside>

      <section className="main-area">
        <header className="topbar"><div className="breadcrumbs">Workspace <ChevronRight size={14}/> <b>{tab}</b></div><div className="top-actions"><span className="env-pill"><i/> SYNTHETIC DATA</span><button className="icon-button" aria-label="Notifications"><Bell size={18}/></button><div className="avatar small">RD</div></div></header>
        <div className="content">
          <div className="page-heading"><div><div className="eyebrow">DEMO ENVIRONMENT · SAMPLE DATA</div><h1>{tab === "Overview" ? "Security overview" : tab}</h1><p>Monitor detections, review evidence, and investigate suspicious activity.</p></div><button className="outline-button" onClick={() => {setQuery("");setSeverity("All severities");}}><Activity size={16}/> Refresh view</button></div>

          <div className="metrics">
            <Metric label="Events ingested" value="5" note="Synthetic sample dataset" icon={<Activity size={18}/>} />
            <Metric label="Alerts generated" value="2" note="By deterministic rules" icon={<AlertOctagon size={18}/>} accent="amber"/>
            <Metric label="High severity" value="1" note="Requires analyst review" icon={<ShieldAlert size={18}/>} accent="red"/>
            <Metric label="Detection coverage" value="2 rules" note="Initial MVP rule set" icon={<BookOpen size={18}/>} />
          </div>

          <div className="section-heading"><div><h2>Detection queue</h2><p>Alerts generated from the included synthetic telemetry.</p></div><span className="subtle-tag"><span className="live-dot"/> PIPELINE DEMO</span></div>
          <div className="work-grid">
            <section className="panel queue-panel">
              <div className="panel-toolbar"><div className="searchbox"><Search size={16}/><input value={query} onChange={e => setQuery(e.target.value)} placeholder="Search alerts, hosts, users..."/></div><select value={severity} onChange={e => setSeverity(e.target.value)} aria-label="Filter severity"><option>All severities</option><option>High</option><option>Medium</option></select><button className="filter-button"><Filter size={15}/></button></div>
              <div className="table-head"><span>ALERT</span><span>SEVERITY</span><span>HOST</span><span>TIME</span></div>
              {filtered.map(alert => <button key={alert.id} className={selected.id === alert.id ? "alert-row selected" : "alert-row"} onClick={() => setSelected(alert)}><span className="alert-name"><b>{alert.title}</b><small>{alert.id} · {alert.rule}</small></span><span><em className={alert.severity === "High" ? "severity high" : "severity medium"}>{alert.severity}</em></span><span className="host">{alert.host}</span><span className="time">{alert.time}</span></button>)}
              {filtered.length === 0 && <div className="empty">No alerts match these filters.</div>}
              <div className="queue-footer">Showing {filtered.length} of 2 alerts <span>Source: data/synthetic/events.jsonl</span></div>
            </section>

            <section className="panel detail-panel">
              <div className="detail-top"><div><div className="eyebrow">SELECTED ALERT</div><span className={selected.severity === "High" ? "severity high" : "severity medium"}>{selected.severity} severity</span></div><button className="icon-button" aria-label="More options"><ChevronDown size={17}/></button></div>
              <h3>{selected.title}</h3><p className="detail-description">{selected.description}</p>
              <div className="detail-facts"><Fact label="HOST" value={selected.host}/><Fact label="USER" value={selected.user}/><Fact label="EVENT ID" value={selected.eventId}/><Fact label="DETECTION RULE" value={selected.rule}/></div>
              <div className="evidence-box"><div className="evidence-title"><FileSearch size={15}/> OBSERVED EVIDENCE</div><code>{selected.evidence}</code><small>Evidence linked to source event {selected.eventId}</small></div>
              <div className="mitre-row"><span>MITRE ATT&CK</span><b>{selected.technique}</b><span className="technique-name">{selected.technique === "T1059.001" ? "PowerShell" : "Ingress Tool Transfer"}</span></div>
              <button className="primary-button" onClick={() => setShowInvestigation(true)}><Sparkles size={16}/> Open investigation workspace <ArrowUpRight size={15}/></button>
              <button className="text-button" onClick={() => setAcknowledged(old => old.includes(selected.id) ? old.filter(x => x !== selected.id) : [...old, selected.id])}>{acknowledged.includes(selected.id) ? "Marked for review ✓" : "Mark as reviewed"}</button>
            </section>
          </div>

          <div className="bottom-grid"><section className="panel mini-panel"><div className="mini-heading"><div><h3>Recent activity</h3><p>Latest events in the sample dataset</p></div><Clock3 size={17}/></div><ActivityLine time="10:06:00" title="PowerShell process started" meta="WS-ENG-002 · SYN-005"/><ActivityLine time="10:04:00" title="Outbound network connection" meta="WS-FIN-014 · SYN-004"/><ActivityLine time="10:03:05" title="curl.exe executed from Temp" meta="WS-ENG-002 · SYN-003"/></section><section className="panel mini-panel"><div className="mini-heading"><div><h3>Detection health</h3><p>Current deterministic rule set</p></div><Shield size={17}/></div><div className="health-row"><span>Enabled rules</span><b>2 / 2</b></div><div className="health-bar"><i/></div><div className="health-row"><span>AI investigation</span><b className="muted">Coming next</b></div><div className="health-row"><span>External enrichment</span><b className="muted">Not configured</b></div><div className="health-note"><Shield size={14}/> Alerts are investigative leads, not verdicts.</div></section></div>
          <footer>SentinelAI <span>v0.1.0 · Educational SOC demo · Synthetic telemetry only</span></footer>
        </div>
      </section>

      {showInvestigation && <div className="modal-backdrop" onClick={() => setShowInvestigation(false)}><section className="investigation-modal" onClick={e => e.stopPropagation()}><div className="modal-header"><div><div className="eyebrow">INVESTIGATION WORKSPACE</div><h2>{selected.title}</h2></div><button className="icon-button" onClick={() => setShowInvestigation(false)} aria-label="Close"><X size={18}/></button></div><div className="notice"><Sparkles size={17}/> AI copilot integration is the next milestone. This workspace currently presents deterministic evidence only.</div><h3>What we know</h3><p>{selected.description}</p><div className="evidence-box"><div className="evidence-title"><FileSearch size={15}/> SOURCE EVIDENCE · {selected.eventId}</div><code>{selected.evidence}</code></div><h3>Recommended analyst checks</h3><ul><li>Review the complete process tree and parent process context.</li><li>Inspect surrounding events on {selected.host} around {selected.time}.</li><li>Validate the command and related network activity before determining impact.</li></ul><div className="modal-footer">No automated containment or incident closure is performed.</div></section></div>}
    </main>
  );
}

function Metric({label,value,note,icon,accent=""}:{label:string;value:string;note:string;icon:React.ReactNode;accent?:string}) {
  return <div className="metric-card"><div className={"metric-icon "+accent}>{icon}</div><div className="metric-label">{label}</div><div className="metric-value">{value}</div><div className="metric-note">{note}</div></div>;
}
function Fact({label,value}:{label:string;value:string}) { return <div className="fact"><small>{label}</small><b>{value}</b></div>; }
function ActivityLine({time,title,meta}:{time:string;title:string;meta:string}) { return <div className="activity-line"><span className="activity-time">{time}</span><div><b>{title}</b><small>{meta}</small></div><ArrowDownRight size={14}/></div>; }
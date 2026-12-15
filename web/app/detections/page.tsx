"use client";

import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { Check, ChevronRight, Copy, FileCode2, Search, Shield, Clock3, Activity, Database, FlaskConical, LayoutDashboard, FileSearch, Terminal, Network, SlidersHorizontal, CircleHelp, ChevronDown, Bell } from "lucide-react";
import catalogue from "../../lib/detection-rules.json";
import sampleEvents from "../../lib/sample-events.json";

type Rule = (typeof catalogue.rules)[number] & {
  category?: string;
  logic: { conditions: Array<{field:string;op:string;value:unknown}>; group_by?: string[]; threshold: number; window_minutes: number; distinct_field?: string };
  sigma: string; spl: {label:string;query:string}; kql: {label:string;query:string}; yara_l: {label:string;query:string};
};
type EventRecord = Record<string, unknown>;
type Detection = { id:string; rule:Rule; events:EventRecord[]; reason:string; group:string };

const rules = catalogue.rules as Rule[];
const baseEvents = sampleEvents as EventRecord[];
const languages = ["Sigma", "SPL", "KQL", "YARA-L"] as const;
type Language = typeof languages[number];
const queryFor = (rule:Rule, language:Language) => language === "Sigma" ? rule.sigma : language === "SPL" ? rule.spl.query : language === "KQL" ? rule.kql.query : rule.yara_l.query;
const getField = (event:EventRecord, field:string) => event[field] ?? (event.fields as EventRecord | undefined)?.[field];
function conditionMatches(event:EventRecord, condition:{field:string;op:string;value:unknown}) {
  const actual = getField(event, condition.field);
  const value = condition.value;
  const left = String(actual ?? "").toLowerCase();
  if (condition.op === "equals") return left === String(value).toLowerCase();
  if (condition.op === "not_equals") return left !== String(value).toLowerCase();
  if (condition.op === "in") return Array.isArray(value) && value.some(v => left === String(v).toLowerCase());
  if (condition.op === "contains") return left.includes(String(value).toLowerCase());
  if (condition.op === "contains_any") return Array.isArray(value) && value.some(v => left.includes(String(v).toLowerCase()));
  if (condition.op === "greater_than") return Number(actual) > Number(value);
  return false;
}
function evaluate(rule:Rule, events:EventRecord[]):Detection[] {
  const matching = events.filter(event => event.event_type === rule.event_type && rule.logic.conditions.every(c => conditionMatches(event,c)));
  if (rule.logic.threshold <= 1) return matching.map((event,i)=>({id:`${rule.rule_id}:${String(event.event_id ?? i)}`,rule,events:[event],reason:rule.logic.conditions.map(c=>`${c.field} ${c.op.replace(/_/g," ")} ${Array.isArray(c.value)?c.value.join(", "):String(c.value)}`).join(" AND "),group:"Single-event match"}));
  const groups = new Map<string,EventRecord[]>();
  for (const event of matching) {
    const key = (rule.logic.group_by ?? []).map(field=>String(getField(event,field) ?? "unknown")).join("|");
    groups.set(key,[...(groups.get(key) ?? []),event]);
  }
  const output:Detection[] = [];
  for (const [key, groupEvents] of Array.from(groups.entries())) {
    const sorted = [...groupEvents].sort((a,b)=>new Date(String(a.timestamp)).getTime()-new Date(String(b.timestamp)).getTime());
    const windowMs = rule.logic.window_minutes * 60_000;
    for (let i=0;i<sorted.length;i++) {
      const start = new Date(String(sorted[i].timestamp)).getTime();
      const windowEvents = sorted.filter(e=>{const t=new Date(String(e.timestamp)).getTime();return t>=start && t<=start+windowMs;});
      const count = rule.logic.distinct_field ? new Set(windowEvents.map(e=>String(getField(e,rule.logic.distinct_field!) ?? ""))).size : windowEvents.length;
      if (count >= rule.logic.threshold) {
        const selected = windowEvents.slice(0, Math.max(rule.logic.threshold,1));
        output.push({id:`${rule.rule_id}:${key}:${String(sorted[i].timestamp)}`,rule,events:selected,reason:rule.logic.distinct_field ? `${count} distinct ${rule.logic.distinct_field} values in ${rule.logic.window_minutes} minutes (threshold: ${rule.logic.threshold})` : `${count} matching events in ${rule.logic.window_minutes} minutes (threshold: ${rule.logic.threshold})`,group:key});
        break;
      }
    }
  }
  return output;
}
function formatValue(value:unknown) { return typeof value === "object" ? JSON.stringify(value) : String(value ?? "—"); }

export default function DetectionEngineeringPage() {
  const [selectedId,setSelectedId] = useState(rules[0]?.rule_id ?? "");
  const [search,setSearch] = useState("");
  const [severity,setSeverity] = useState("all");
  const [language,setLanguage] = useState<Language>("Sigma");
  const [copied,setCopied] = useState(false);
  const [uploaded,setUploaded] = useState<EventRecord[]>([]);
  const [start,setStart] = useState("");
  const [end,setEnd] = useState("");
  const [appliedStart,setAppliedStart] = useState("");
  const [appliedEnd,setAppliedEnd] = useState("");
  const [hasRun,setHasRun] = useState(true);
  useEffect(()=>{try{const raw=sessionStorage.getItem("sentinelai.uploadedEvents");if(raw){const parsed=JSON.parse(raw);if(Array.isArray(parsed))setUploaded(parsed);}}catch{}},[]);
  const selected = rules.find(r=>r.rule_id===selectedId) ?? rules[0];
  const filteredRules = useMemo(()=>rules.filter(r=>(severity==="all"||r.severity===severity)&&[r.rule_id,r.title,r.description,r.category,r.mitre_technique].join(" ").toLowerCase().includes(search.toLowerCase())),[severity,search]);
  const allEvents = useMemo(()=>[...baseEvents,...uploaded],[uploaded]);
  const scopedEvents = useMemo(()=>allEvents.filter(e=>{
    const t=new Date(String(e.timestamp)).getTime();
    return (!appliedStart||t>=new Date(appliedStart).getTime())&&(!appliedEnd||t<=new Date(appliedEnd).getTime());
  }),[allEvents,appliedStart,appliedEnd]);
  const detections = useMemo(()=>selected?evaluate(selected,scopedEvents):[],[selected,scopedEvents]);
  const totalDetections = useMemo(()=>rules.reduce((n,r)=>n+evaluate(r,scopedEvents).length,0),[scopedEvents]);
  async function copyQuery(){try{await navigator.clipboard.writeText(queryFor(selected,language));setCopied(true);window.setTimeout(()=>setCopied(false),1600);}catch{setCopied(false);}}
  if(!selected) return <main className="rules-shell">No detection rules available.</main>;
  return <main className="shell">
    <aside className="sidebar">
      <div className="brand"><div className="brand-mark"><Shield size={19}/></div><div><strong>Sentinel<span>AI</span></strong><small>SECURITY OPERATIONS</small></div></div>
      <div className="workspace-label">WORKSPACE</div>
      <nav>
        <Link href="/" className="nav-item"><LayoutDashboard size={17}/> Overview</Link>
        <Link href="/ingest" className="nav-item"><FileSearch size={17}/> Real log ingestion</Link>
        <Link href="/" className="nav-item"><Shield size={17}/> Incidents <span className="nav-count">2</span></Link>
        <Link href="/detections" className="nav-item active"><Terminal size={17}/> Detection rules</Link>
        <Link href="/" className="nav-item"><Network size={17}/> Threat intelligence</Link>
      </nav>
      <div className="sidebar-bottom"><div className="workspace-label">SYSTEM</div><button className="nav-item"><SlidersHorizontal size={17}/> Settings</button><button className="nav-item"><CircleHelp size={17}/> Documentation</button><div className="profile"><div className="avatar">RD</div><div><strong>Analyst workspace</strong><small>Local demo environment</small></div><ChevronDown size={15}/></div></div>
    </aside>
    <section className="main-area">
      <header className="topbar"><div className="breadcrumbs">Workspace <ChevronRight size={14}/> <b>Detection rules</b></div><div className="top-actions"><span className="env-pill"><i/> SYNTHETIC DATA</span><button className="icon-button" aria-label="Notifications"><Bell size={18}/></button><div className="avatar small">RD</div></div></header>
      <div className="content">
    <div className="rules-content">
      <div className="rules-heading page-heading"><div><div className="rules-eyebrow">DETECTION ENGINEERING WORKSPACE</div><h1>Detection rules</h1><p>Sigma-first rules, portable SIEM queries and event-level evidence.</p></div><div className="rules-stats-inline"><span><Database size={14}/> {allEvents.length} events</span><span><Activity size={14}/> {totalDetections} detections</span></div></div>
      <div className="rules-stats"><div><small>ACTIVE CATALOGUE</small><strong>{rules.length}</strong><span>Sigma-first detections</span></div><div><small>EVENTS IN SCOPE</small><strong>{scopedEvents.length}</strong><span>{uploaded.length ? "Synthetic + uploaded session data" : "Synthetic lab data"}</span></div><div><small>RULE MATCHES</small><strong>{totalDetections}</strong><span>Across the selected timeframe</span></div><div><small>QUERY TARGETS</small><strong>3</strong><span>SPL · KQL · YARA-L</span></div></div>
      <div className="rules-workspace">
        <section className="rules-panel rules-list-panel"><div className="rules-panel-head"><div><h2>Rule catalogue</h2><p>{filteredRules.length} of {rules.length} rules</p></div><span className="rules-count">10 rules</span></div>
          <div className="rules-filters"><div className="rules-search"><Search size={15}/><input value={search} onChange={e=>setSearch(e.target.value)} placeholder="Search rules..."/></div><select value={severity} onChange={e=>setSeverity(e.target.value)} aria-label="Filter severity"><option value="all">All severities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select></div>
          <div className="rules-list">{filteredRules.map(rule=>{const count=evaluate(rule,scopedEvents).length;return <article key={rule.rule_id} className={selectedId===rule.rule_id?"rule-list-item active":"rule-list-item"}><div className="rule-list-top"><code>{rule.rule_id}</code><span className={"rule-severity "+rule.severity}>{rule.severity}</span></div><button type="button" className="rule-name-button" aria-pressed={selectedId===rule.rule_id} onClick={()=>{setSelectedId(rule.rule_id);setLanguage("Sigma");}}>{rule.title}<ChevronRight size={14}/></button><p>{rule.description}</p><div className="rule-list-meta"><span>{rule.category} · {rule.mitre_technique}</span><span>{count} detections</span></div></article>})}{filteredRules.length===0&&<div className="rules-empty">No rules match this search.</div>}</div>
          <div className="rules-source"><FileCode2 size={14}/> Sigma catalogue · shared rule definitions</div>
        </section>
        <section className="rules-panel rules-detail-panel">
          <div className="rules-detail-heading"><div><div className="rules-eyebrow">RULE DETAILS / {selected.category}</div><h2>{selected.title}</h2><code>{selected.rule_id} · MITRE {selected.mitre_technique}</code></div><span className={"rule-severity large "+selected.severity}>{selected.severity}</span></div>
          <p className="rules-description">{selected.description}</p>
          <div className="rules-detail-grid"><div><small>EVENT TYPE</small><strong>{selected.event_type}</strong></div><div><small>THRESHOLD</small><strong>{selected.logic.threshold} / {selected.logic.window_minutes}m</strong></div><div><small>DETECTIONS</small><strong>{detections.length}</strong></div></div>
          <div className="rules-section-title"><FileCode2 size={15}/> RULE LOGIC & SIEM QUERY</div>
          <div className="query-tabs">{languages.map(lang=><button key={lang} className={language===lang?"query-tab active":"query-tab"} onClick={()=>setLanguage(lang)}>{lang}</button>)}</div>
          <div className="query-toolbar"><span>{language==="Sigma"?"Canonical rule definition":`Generated ${language} query`}</span><button onClick={copyQuery}>{copied?<Check size={14}/>:<Copy size={14}/>} {copied?"Copied":"Copy rule"}</button></div>
          <pre className="rule-code"><code>{queryFor(selected,language)}</code></pre>
          <p className="query-note">{language==="Sigma"?"Sigma is the canonical rule format. Correlation thresholds are represented in the SentinelAI execution metadata; validate backend-specific Sigma correlation support before production use.":"Query translation is a starting point. Map field names and validate syntax against your Splunk, Microsoft Sentinel or Google SecOps data model before running it there."}</p>
          <div className="rules-section-title"><Clock3 size={15}/> RUN AGAINST A CUSTOM TIMEFRAME</div>
          <div className="timeframe-controls"><label>From<input type="datetime-local" value={start} onChange={e=>{setStart(e.target.value);setHasRun(false);}}/></label><label>To<input type="datetime-local" value={end} onChange={e=>{setEnd(e.target.value);setHasRun(false);}}/></label><button onClick={()=>{setAppliedStart(start);setAppliedEnd(end);setHasRun(true);}}><FlaskConical size={14}/> Run rule</button><button className="time-clear" onClick={()=>{setStart("");setEnd("");setAppliedStart("");setAppliedEnd("");setHasRun(true);}}>All time</button></div>
          {!hasRun&&<p className="query-note">Timeframe changed. Select “Run rule” to refresh the detections.</p>}
          <div className="rules-section-title"><Activity size={15}/> DETECTIONS ({detections.length})</div>
          {detections.length===0?<div className="no-detections">No detections for this rule in the selected timeframe. This does not prove the activity is benign.</div>:<div className="detection-results">{detections.map(d=><article className="detection-card" key={d.id}><div className="detection-card-head"><div><strong>{d.rule.title}</strong><small>{d.rule.rule_id} · {d.events.length} triggering event(s)</small></div><span className={"rule-severity "+d.rule.severity}>{d.rule.severity}</span></div><div className="trigger-reason"><b>WHY THIS FIRED</b><p>{d.reason}</p><small>Grouping: {d.group}</small></div>{d.events.map((event,i)=><div className="trigger-event" key={String(event.event_id??i)}><div><b>{String(event.event_id??"event")}</b><span>{String(event.timestamp??"")}</span></div><div className="trigger-evidence">{selected.evidence_fields.map(field=><div key={field}><small>{field}</small><code>{formatValue(getField(event,field))}</code></div>)}</div></div>)}</article>)}</div>}
          <p className="rules-disclaimer">Detections are evaluated locally against synthetic fixtures and uploaded events held in this browser session. They are investigative leads, not proof of malicious activity. SIEM query execution requires an authorised external integration.</p>
        </section>
      </div>
      </div>
      </div>
    </section>
  </main>;
}

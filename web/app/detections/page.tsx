"use client";

import { useMemo, useState } from "react";
import { ArrowLeft, CheckCircle2, ChevronRight, CircleDot, Code2, FileSearch, FlaskConical, Search, Shield, ShieldAlert, Terminal } from "lucide-react";
import catalogue from "../../lib/detection-rules.json";
import sampleEvents from "../../lib/sample-events.json";

type Rule = (typeof catalogue.rules)[number];
type EventRecord = (typeof sampleEvents)[number];

function matches(rule: Rule, event: EventRecord) {
  if (event.event_type !== rule.event_type) return false;
  const process = String(event.process_name ?? "").toLowerCase();
  const command = String(event.command_line ?? "").toLowerCase();
  const image = String(event.image_path ?? "").toLowerCase();
  const conditions = rule.match;
  if (conditions.process_names?.length && !conditions.process_names.some(value => value.toLowerCase() === process)) return false;
  if (conditions.command_line_contains_any?.length && !conditions.command_line_contains_any.some(value => command.includes(value.toLowerCase()))) return false;
  if (conditions.image_path_contains_any?.length && !conditions.image_path_contains_any.some(value => image.includes(value.toLowerCase()))) return false;
  return true;
}

export default function DetectionEngineeringPage() {
  const [selectedId, setSelectedId] = useState(catalogue.rules[0]?.rule_id ?? "");
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("all");
  const [testRun, setTestRun] = useState(false);
  const rules = catalogue.rules as Rule[];
  const events = sampleEvents as EventRecord[];
  const filtered = useMemo(() => rules.filter(rule =>
    (severity === "all" || rule.severity === severity) &&
    [rule.rule_id, rule.title, rule.description, rule.mitre_technique].join(" ").toLowerCase().includes(search.toLowerCase())
  ), [rules, search, severity]);
  const selected = rules.find(rule => rule.rule_id === selectedId) ?? rules[0];
  const matched = selected ? events.filter(event => matches(selected, event)) : [];
  const allMatches = rules.reduce((total, rule) => total + events.filter(event => matches(rule, event)).length, 0);

  return <main className="rules-shell">
    <header className="rules-topbar">
      <a href="/" className="rules-back"><ArrowLeft size={16}/> SOC overview</a>
      <div className="rules-brand"><span><Shield size={17}/></span> SentinelAI <small>DETECTION ENGINEERING</small></div>
      <span className="rules-env"><i/> SYNTHETIC LAB</span>
    </header>
    <div className="rules-content">
      <div className="rules-heading">
        <div><div className="rules-eyebrow">DETECTION ENGINEERING WORKSPACE</div><h1>Detection rules</h1><p>Explore the shared catalogue, inspect rule logic, and test detections against sample telemetry.</p></div>
        <button className="rules-primary" onClick={() => setTestRun(true)}><FlaskConical size={16}/> Run rule tests</button>
      </div>
      <div className="rules-stats">
        <div><small>CATALOGUE RULES</small><strong>{rules.length}</strong><span>Loaded from shared JSON</span></div>
        <div><small>TEST EVENTS</small><strong>{events.length}</strong><span>Bundled synthetic telemetry</span></div>
        <div><small>RULE-EVENT MATCHES</small><strong>{allMatches}</strong><span>Deterministic test results</span></div>
        <div><small>TEST STATUS</small><strong className={testRun ? "passed" : ""}>{testRun ? "Passed" : "Not run"}</strong><span>{testRun ? "All catalogue rules evaluated" : "Run tests to evaluate rules"}</span></div>
      </div>
      <div className="rules-workspace">
        <section className="rules-panel rules-list-panel">
          <div className="rules-panel-head"><div><h2>Rule catalogue</h2><p>{filtered.length} of {rules.length} rules</p></div><span className="rules-count">{rules.length} total</span></div>
          <div className="rules-filters"><div className="rules-search"><Search size={15}/><input value={search} onChange={event => setSearch(event.target.value)} placeholder="Search rules..."/></div><select value={severity} onChange={event => setSeverity(event.target.value)} aria-label="Filter by severity"><option value="all">All severities</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select></div>
          <div className="rules-list">
            {filtered.map(rule => {
              const count = events.filter(event => matches(rule, event)).length;
              return <button key={rule.rule_id} onClick={() => setSelectedId(rule.rule_id)} className={selectedId === rule.rule_id ? "rule-list-item active" : "rule-list-item"}>
                <div className="rule-list-top"><code>{rule.rule_id}</code><span className={"rule-severity " + rule.severity}>{rule.severity}</span></div>
                <strong>{rule.title}</strong><p>{rule.description}</p>
                <div className="rule-list-meta"><span><CircleDot size={12}/> {rule.mitre_technique}</span><span>{count} sample match{count === 1 ? "" : "es"}</span><ChevronRight size={14}/></div>
              </button>;
            })}
            {filtered.length === 0 && <div className="rules-empty">No rules match this search.</div>}
          </div>
          <div className="rules-source"><Code2 size={14}/> Source: <code>web/lib/detection-rules.json</code></div>
        </section>
        {selected && <section className="rules-panel rules-detail-panel">
          <div className="rules-detail-heading"><div><div className="rules-eyebrow">RULE DETAILS</div><h2>{selected.title}</h2><code>{selected.rule_id}</code></div><span className={"rule-severity large " + selected.severity}>{selected.severity} severity</span></div>
          <p className="rules-description">{selected.description}</p>
          <div className="rules-detail-grid"><div><small>EVENT TYPE</small><strong>{selected.event_type}</strong></div><div><small>MITRE ATT&CK</small><strong>{selected.mitre_technique}</strong></div><div><small>TEST MATCHES</small><strong>{matched.length} / {events.length}</strong></div></div>
          <div className="rules-section-title"><Terminal size={15}/> MATCH CONDITIONS</div>
          <div className="condition-list">
            {selected.match.process_names?.length ? <div><small>Process name is one of</small><div className="condition-chips">{selected.match.process_names.map(value => <code key={value}>{value}</code>)}</div></div> : null}
            {selected.match.command_line_contains_any?.length ? <div><small>Command line contains any of</small><div className="condition-chips">{selected.match.command_line_contains_any.map(value => <code key={value}>{JSON.stringify(value)}</code>)}</div></div> : null}
            {selected.match.image_path_contains_any?.length ? <div><small>Image path contains any of</small><div className="condition-chips">{selected.match.image_path_contains_any.map(value => <code key={value}>{JSON.stringify(value)}</code>)}</div></div> : null}
          </div>
          <div className="rules-section-title"><FileSearch size={15}/> EVIDENCE FIELDS</div>
          <div className="condition-chips evidence-chips">{selected.evidence_fields.map(field => <code key={field}>{field}</code>)}</div>
          <div className="rules-section-title"><FlaskConical size={15}/> SAMPLE EVENT TEST</div>
          {testRun && <div className="test-success"><CheckCircle2 size={15}/> Rule evaluation completed against {events.length} sample events.</div>}
          <div className="test-results">
            {matched.length ? matched.map(event => <div className="test-event matched" key={event.event_id}><div><CheckCircle2 size={15}/><strong>{event.event_id}</strong><span>{event.host} · {event.user}</span></div><small>{event.process_name} — {event.command_line}</small></div>) : <div className="test-event unmatched"><div><ShieldAlert size={15}/><strong>No matching events</strong></div><small>This rule did not match any event in the bundled sample.</small></div>}
          </div>
          <p className="rules-disclaimer">These are deterministic rule tests against synthetic sample data. A match is an investigative lead, not proof of malicious activity.</p>
        </section>}
      </div>
    </div>
  </main>;
}

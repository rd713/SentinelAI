"use client";

import Link from "next/link";
import { useState } from "react";
import { ArrowLeft, FileUp, ShieldCheck, AlertTriangle, Activity, UploadCloud, CheckCircle2 } from "lucide-react";

type Result = {
  filename: string; source: string; records_read?: number; events_loaded: number; invalid_records: number; unsupported_records?: string[]; rule_evaluations?: Array<{rule_id:string;status:string;reason:string}>;
  errors: string[]; alerts_generated: number;
  events: Array<Record<string, unknown>>;
  alerts: Array<Record<string, unknown>>;
  note: string;
};

export default function IngestionPage() {
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<Result | null>(null);
  const [source, setSource] = useState("auto");

  async function upload() {
    if (!file) return;
    setBusy(true); setError(""); setResult(null);
    try {
      const body = new FormData(); body.append("file", file); body.append("source", source);
      const response = await fetch("/api/ingest", { method: "POST", body });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error ?? "Upload failed");
      setResult(data as Result);
      try { sessionStorage.setItem("sentinelai.uploadedEvents", JSON.stringify(data.events)); sessionStorage.setItem("sentinelai.uploadedAlerts", JSON.stringify(data.alerts)); sessionStorage.setItem("sentinelai.uploadSummary", JSON.stringify({filename:data.filename,source:data.source,events_loaded:data.events_loaded,alerts_generated:data.alerts_generated,invalid_records:data.invalid_records,rule_evaluations:data.rule_evaluations})); } catch { setError("Upload completed, but this browser could not retain the batch for the dashboard. Try a smaller file."); }
    } catch (e) {
      setError(e instanceof Error ? e.message : "Upload failed");
    } finally { setBusy(false); }
  }

  return (
    <main style={{minHeight:"100vh",background:"#f5f7fa",color:"#172033",fontFamily:"'DM Sans',sans-serif"}}>
      <header style={{height:64,background:"#fff",borderBottom:"1px solid #e8ecf2",display:"flex",alignItems:"center",padding:"0 28px",gap:14}}>
        <Link href="/" style={{display:"flex",alignItems:"center",gap:8,color:"#5268c8",textDecoration:"none",fontSize:13}}><ArrowLeft size={16}/> Back to demo</Link>
        <strong style={{marginLeft:"auto",fontFamily:"Manrope"}}>Sentinel<span style={{color:"#4263eb"}}>AI</span></strong>
      </header>
      <div style={{maxWidth:1100,margin:"0 auto",padding:"38px 22px"}}>
        <div style={{fontSize:10,letterSpacing:1.2,color:"#8994a5",fontFamily:"monospace"}}>DATA OPERATIONS / INGESTION</div>
        <h1 style={{fontFamily:"Manrope",fontSize:28,margin:"9px 0"}}>Real log ingestion</h1>
        <p style={{color:"#7c8798",fontSize:13,marginTop:0}}>Upload CSV, JSON, JSONL or NDJSON telemetry from Sysmon, Windows Security, Zeek, Suricata or network-flow exports.</p>

        <section style={{background:"#fff",border:"1px solid #e8ecf2",borderRadius:12,padding:24,marginTop:24}}>
          <div style={{display:"flex",alignItems:"center",gap:10,marginBottom:14}}><UploadCloud color="#4263eb"/><h2 style={{font:"700 16px Manrope",margin:0}}>Upload telemetry</h2></div>
          <div style={{border:"1px dashed #b9c5d8",borderRadius:10,padding:"28px 18px",textAlign:"center",background:"#fafbfe"}}>
            <FileUp size={30} color="#6076d9"/>
            <p style={{fontWeight:600,marginBottom:6}}>Choose a CSV, JSON or JSONL log file</p>
            <p style={{fontSize:11,color:"#8994a5",marginTop:0}}>Maximum 4 MB · Up to 10,000 records · Processed in memory</p>
            <select aria-label="Telemetry source" value={source} onChange={e=>setSource(e.target.value)} style={{marginTop:12,padding:9,border:"1px solid #d0d5dd",borderRadius:6,color:"#344054"}}><option value="auto">Auto-detect source</option><option value="sysmon">Sysmon</option><option value="windows_security">Windows Security</option><option value="zeek">Zeek</option><option value="suricata">Suricata EVE</option><option value="network_flow">Network flow</option></select><br/><input type="file" accept=".csv,.json,.jsonl,.ndjson,text/csv,application/json,application/x-ndjson" onChange={e=>{setFile(e.target.files?.[0] ?? null);setResult(null);setError("");}} style={{maxWidth:"100%",marginTop:10}}/>
            {file && <p style={{fontSize:12,color:"#475467"}}>{file.name} · {(file.size/1024).toFixed(1)} KB</p>}
          </div>
          <div style={{display:"flex",gap:10,alignItems:"center",flexWrap:"wrap",marginTop:16}}>
            <button onClick={upload} disabled={!file || busy} style={{background:!file||busy?"#aab6d8":"#405fe0",color:"#fff",border:0,borderRadius:7,padding:"11px 18px",fontWeight:600,cursor:!file||busy?"not-allowed":"pointer"}}>{busy?"Processing…":"Upload and run detections"}</button>
            <span style={{fontSize:11,color:"#8994a5"}}>No external API keys or paid services required.</span>
          </div>
          {error && <div role="alert" style={{marginTop:15,color:"#b42318",background:"#fff1f0",padding:12,borderRadius:7,fontSize:12}}><AlertTriangle size={15} style={{verticalAlign:"middle",marginRight:7}}/>{error}</div>}
        </section>

        <section style={{background:"#fff",border:"1px solid #e8ecf2",borderRadius:12,padding:22,marginTop:16}}>
          <h2 style={{font:"700 14px Manrope",marginTop:0}}>Supported input</h2>
          <ul style={{fontSize:12,color:"#667085",lineHeight:1.9,paddingLeft:20}}>
            <li><b>Sysmon:</b> CSV/JSON/JSONL exports for Event IDs 1 (Process Create), 3 (Network Connection) and 22 (DNS Query).</li>
            <li><b>Windows Security:</b> CSV/JSON/JSONL exports for Event IDs 4624, 4625, 4732 and 4733.</li>
            <li><b>Network:</b> Zeek conn/dns JSON or JSONL, Suricata EVE JSON, and common network-flow CSV/JSON exports.</li>
            <li>Raw EVTX and PCAP decoding, Entra ID exports and direct SIEM connectors are not supported in this first parser release. Unsupported event IDs are reported rather than silently ignored.</li>
          </ul>
          <div style={{background:"#fff8e8",color:"#8a5b13",borderRadius:7,padding:12,fontSize:11,lineHeight:1.6}}>
            <ShieldCheck size={15} style={{verticalAlign:"middle",marginRight:6}}/>Use only logs from systems you own or are authorised to test. Do not upload employer/client telemetry, secrets, personal data or proprietary incident records. Files are processed in memory and are not saved by this endpoint.
          </div>
        </section>

        {result && <>
          <section style={{background:"#fff",border:"1px solid #d8e8df",borderRadius:12,padding:22,marginTop:16}}>
            <div style={{display:"flex",alignItems:"center",gap:8,color:"#16805a"}}><CheckCircle2 size={18}/><b>Ingestion completed</b></div>
            <p style={{fontSize:11,color:"#8994a5"}}>{result.filename} · source: uploaded · {result.note}</p>
            <div style={{display:"grid",gridTemplateColumns:"repeat(auto-fit,minmax(130px,1fr))",gap:10}}>
              <Summary label="Records read" value={result.records_read ?? result.events_loaded}/>
              <Summary label="Valid events" value={result.events_loaded}/>
              <Summary label="Alerts generated" value={result.alerts_generated}/>
              <Summary label="Invalid records" value={result.invalid_records}/>
            </div>
          </section>
          {result.rule_evaluations && <section style={{background:"#fff",border:"1px solid #e8ecf2",borderRadius:12,padding:20,marginTop:12}}><h2 style={{font:"700 14px Manrope",marginTop:0}}>Rule execution results</h2>{result.rule_evaluations.map(r=><div key={r.rule_id} style={{display:"flex",justifyContent:"space-between",gap:12,borderTop:"1px solid #edf0f4",padding:"9px 0",fontSize:11}}><code>{r.rule_id}</code><span title={r.reason} style={{fontWeight:700,color:r.status==="triggered"?"#b42318":r.status==="no_match"?"#16805a":"#8994a5"}}>{r.status.replace("_"," ").toUpperCase()}</span></div>)}</section>}
          {result.errors.length>0 && <section style={{background:"#fff",border:"1px solid #f0d7aa",borderRadius:10,padding:18,marginTop:12}}><b style={{fontSize:12,color:"#8a5b13"}}>Records needing attention</b>{result.errors.map((e,i)=><p key={i} style={{fontSize:11,color:"#8a5b13",margin:"8px 0 0"}}>{e}</p>)}</section>}
          <section style={{background:"#fff",border:"1px solid #e8ecf2",borderRadius:12,padding:20,marginTop:12}}>
            <h2 style={{font:"700 14px Manrope",marginTop:0}}>Detection results</h2><p style={{fontSize:11,color:"#667085"}}>Uploaded events are also available to the Detection Rules workspace for this browser session. <a href="/detections" style={{color:"#405fe0"}}>Open rule catalogue →</a></p>
            {result.alerts.length===0 ? <p style={{fontSize:12,color:"#667085"}}>No matching detections. This does not establish that the uploaded activity is benign.</p> : result.alerts.map((a,i)=><div key={String(a.alert_id??i)} style={{borderTop:"1px solid #edf0f4",padding:"13px 0"}}>
              <div style={{display:"flex",justifyContent:"space-between",gap:12,flexWrap:"wrap"}}><b style={{fontSize:12}}>{String(a.title)}</b><span style={{fontSize:10,color:a.severity==="high"?"#b42318":"#9a6700",fontWeight:700}}>{String(a.severity).toUpperCase()}</span></div>
              <p style={{fontSize:10,color:"#8994a5"}}>{String(a.alert_id)} · event {String(a.event_id)} · {String(a.host||"unknown host")} · ATT&CK {String(a.mitre_technique)}</p>
              <pre style={{whiteSpace:"pre-wrap",overflowWrap:"anywhere",fontSize:10,background:"#f7f8fb",padding:10,borderRadius:6}}>{JSON.stringify(a.evidence,null,2)}</pre>
            </div>)}
          </section>
          <section style={{background:"#fff",border:"1px solid #e8ecf2",borderRadius:12,padding:20,marginTop:12}}>
            <h2 style={{font:"700 14px Manrope",marginTop:0}}>Parsed events ({result.events.length})</h2>
            <div style={{maxHeight:340,overflow:"auto"}}>{result.events.slice(0,100).map((event,i)=><div key={String(event.event_id??i)} style={{borderTop:"1px solid #edf0f4",padding:"10px 0",fontSize:11}}>
              <b>{String(event.event_id)}</b> · {String(event.event_type)} · {String(event.host||"unknown host")} · {String(event.timestamp)}
              <pre style={{whiteSpace:"pre-wrap",overflowWrap:"anywhere",fontSize:10,color:"#667085",marginBottom:0}}>{JSON.stringify(event,null,2)}</pre>
            </div>)}</div>
            {result.events.length>100 && <p style={{fontSize:10,color:"#8994a5"}}>Showing first 100 events in this view. All {result.events.length} were processed.</p>}
          </section>
        </>}
        <footer style={{fontSize:10,color:"#98a2b3",padding:"24px 0"}}><Activity size={13} style={{verticalAlign:"middle",marginRight:6}}/>SentinelAI · Upload mode is separate from the synthetic demo dataset.</footer>
      </div>
    </main>
  );
}

function Summary({label,value}:{label:string;value:number}) {
  return <div style={{background:"#f7f8fb",padding:14,borderRadius:8}}><div style={{fontSize:10,color:"#8994a5"}}>{label}</div><strong style={{font:"800 23px Manrope"}}>{value}</strong></div>;
}

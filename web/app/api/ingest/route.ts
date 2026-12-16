import { NextRequest, NextResponse } from "next/server";
import detectionCatalogue from "../../../lib/detection-rules.json";
import { ingestTelemetry, EventRecord } from "../../../lib/telemetry";

export const runtime = "nodejs";
const MAX_BYTES = 4 * 1024 * 1024;
type Rule = {rule_id:string;title:string;severity:string;event_type:string;mitre_technique:string;evidence_fields:string[];logic:{conditions:Array<{field:string;op:string;value:unknown}>;group_by?:string[];threshold:number;window_minutes:number;distinct_field?:string}};
function value(event:EventRecord,field:string):unknown{return event[field]??((event.fields as EventRecord|undefined)?.[field]);}
function matches(event:EventRecord,c:{field:string;op:string;value:unknown}):boolean{
 const actual=value(event,c.field);const left=String(actual??"").toLowerCase();const expected=c.value;
 if(c.op==="equals")return left===String(expected).toLowerCase();
 if(c.op==="not_equals")return left!==String(expected).toLowerCase();
 if(c.op==="in")return Array.isArray(expected)&&expected.some(v=>left===String(v).toLowerCase());
 if(c.op==="contains")return left.includes(String(expected).toLowerCase());
 if(c.op==="contains_any")return Array.isArray(expected)&&expected.some(v=>left.includes(String(v).toLowerCase()));
 if(c.op==="greater_than")return Number(actual)>Number(expected);
 return false;
}
function detect(events:EventRecord[]){
 const alerts:EventRecord[]=[];const rules=detectionCatalogue.rules as Rule[];
 const evaluations=rules.map(rule=>{
  const candidates=events.filter(e=>e.event_type===rule.event_type);
  if(!candidates.length)return {rule_id:rule.rule_id,status:"not_applicable",reason:"No events of the required type were present."};
  const required=[...rule.logic.conditions.map(c=>c.field),...(rule.logic.group_by??[]),...(rule.logic.distinct_field?[rule.logic.distinct_field]:[])];
  const missing=required.filter(field=>candidates.every(event=>value(event,field)===undefined||value(event,field)===null||value(event,field)===""));
  if(missing.length)return {rule_id:rule.rule_id,status:"insufficient_data",reason:"Required field(s) missing from this event set: "+missing.join(", ")};
  const matching=candidates.filter(e=>rule.logic.conditions.every(c=>matches(e,c)));
  const groups=new Map<string,EventRecord[]>();
  for(const event of matching){const group=(rule.logic.group_by??[]).map(f=>String(value(event,f)??"unknown")).join("|");const k=rule.logic.threshold<=1?`${group}|${String(event.event_id)}`:group;groups.set(k,[...(groups.get(k)??[]),event]);}
  let triggered=false;
  for(const [group,items] of Array.from(groups.entries())){const sorted=[...items].sort((a,b)=>new Date(String(a.timestamp)).getTime()-new Date(String(b.timestamp)).getTime());const threshold=rule.logic.threshold||1;
   for(let i=0;i<sorted.length;i++){const start=new Date(String(sorted[i].timestamp)).getTime();const within=sorted.filter(e=>{const t=new Date(String(e.timestamp)).getTime();return t>=start&&t<=start+rule.logic.window_minutes*60000;});const count=rule.logic.distinct_field?new Set(within.map(e=>String(value(e,rule.logic.distinct_field!)??""))).size:within.length;if(count<threshold)continue;
    const trigger=within.slice(0,threshold);const evidence:EventRecord={trigger_event_ids:trigger.map(e=>e.event_id),trigger_count:count,trigger_reason:rule.logic.distinct_field?`${count} distinct ${rule.logic.distinct_field} values within ${rule.logic.window_minutes} minutes`:`${count} matching events within ${rule.logic.window_minutes} minutes`,group};
    for(const field of rule.evidence_fields){const vals=trigger.map(e=>value(e,field)).filter(v=>v!==undefined&&v!==null);if(vals.length)evidence[field]=vals.length===1?vals[0]:vals;}
    alerts.push({alert_id:`${rule.rule_id}:${String(sorted[i].event_id)}`,rule_id:rule.rule_id,title:rule.title,severity:rule.severity,event_id:String(sorted[i].event_id),timestamp:sorted[i].timestamp,host:sorted[i].host,user:sorted[i].user,mitre_technique:rule.mitre_technique,evidence});triggered=true;break;
   }if(triggered)break;
  }
  return {rule_id:rule.rule_id,status:triggered?"triggered":"no_match",reason:triggered?"Matching event evidence satisfied the rule.":"Applicable events were evaluated; no match."};
 });
 return {alerts,evaluations};
}
export async function POST(request:NextRequest){
 try{
  const form=await request.formData();const file=form.get("file");const source=String(form.get("source")??"auto");
  if(!(file instanceof File))return NextResponse.json({error:"Choose a CSV, JSON, JSONL or NDJSON file."},{status:400});
  if(file.size>MAX_BYTES)return NextResponse.json({error:"File exceeds the 4 MB upload limit."},{status:413});
  const parsed=ingestTelemetry(await file.text(),file.name,source);
  if(!parsed.events.length)return NextResponse.json({error:"No supported events could be parsed.",records_read:parsed.records_read,invalid_records:parsed.invalid_records,errors:parsed.errors},{status:422});
  const result=detect(parsed.events);
  return NextResponse.json({filename:file.name,source,records_read:parsed.records_read,events_loaded:parsed.events.length,invalid_records:parsed.invalid_records,unsupported_records:parsed.unsupported_records,errors:parsed.errors,alerts_generated:result.alerts.length,events:parsed.events,alerts:result.alerts,rule_evaluations:result.evaluations,note:"Processed in memory for this request. Uploaded files are not persisted."});
 }catch(error){return NextResponse.json({error:error instanceof Error?error.message:"Unable to process upload."},{status:400});}
}

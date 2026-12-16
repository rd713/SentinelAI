export type EventRecord = Record<string, unknown>;
const key = (value: string) => value.trim().toLowerCase().replace(/[^a-z0-9@.]/g, "");
function pick(record: EventRecord, ...names: string[]): unknown {
  const indexed = new Map(Object.entries(record).map(([k,v]) => [key(k),v]));
  for (const name of names) { const value=indexed.get(key(name)); if(value!==undefined && value!==null && value!=="") return value; }
  return undefined;
}
function csvRecords(input: string): EventRecord[] {
  const rows: string[][]=[]; let row:string[]=[]; let field=""; let quoted=false;
  for(let i=0;i<input.length;i++){const c=input[i];
    if(quoted){if(c==='"'&&input[i+1]==='"'){field+='"';i++;}else if(c==='"'){quoted=false;}else{field+=c;}}
    else if(c==='"'){quoted=true;} else if(c===","){row.push(field);field="";}
    else if(c==="\n"){row.push(field);rows.push(row);row=[];field="";}
    else if(c!=="\r"){field+=c;}
  }
  if(quoted) throw new Error("CSV contains an unterminated quoted field.");
  if(field.length||row.length){row.push(field);rows.push(row);}
  const header=rows.shift()?.map(v=>v.trim())??[];
  if(!header.length||!header.some(Boolean)) throw new Error("CSV must contain a header row.");
  return rows.filter(r=>r.some(v=>v.trim())).map((r)=>Object.fromEntries(header.map((h,i)=>[h,r[i]??""])));
}
function parseRecords(content:string, filename:string):EventRecord[] {
  const ext=filename.split(".").pop()?.toLowerCase();
  if(ext==="csv") return csvRecords(content);
  if(ext==="json"){const parsed=JSON.parse(content);return Array.isArray(parsed)?parsed:[parsed];}
  if(ext==="jsonl"||ext==="ndjson") return content.split(/\r?\n/).filter(line=>line.trim()&&!line.trim().startsWith("#")).map((line,i)=>{try{return JSON.parse(line);}catch{throw new Error(`Line ${i+1}: invalid JSON`);}});
  throw new Error("Supported formats: CSV, JSON, JSONL and NDJSON.");
}
function isoTime(value:unknown):string {
  if(value===undefined||value===null||String(value).trim()==="") throw new Error("timestamp is missing");
  const numeric=typeof value==="number"||/^\\d+(\\.\\d+)?$/.test(String(value).trim());
  const number=Number(value);
  const date=numeric?new Date(number>10_000_000_000?number:number*1000):new Date(value as string);
  if(Number.isNaN(date.getTime())) throw new Error("timestamp is invalid");
  return date.toISOString();
}
function normalize(record:EventRecord,index:number,requestedSource:string):EventRecord {
  if(!record||typeof record!=="object"||Array.isArray(record)) throw new Error("record must be an object");
  const system=(pick(record,"System","system")??{}) as EventRecord;
  const eventData=(pick(record,"EventData","event_data","fields")??{}) as EventRecord;
  const merged={...record,...(system&&typeof system==="object"?system:{}),...(eventData&&typeof eventData==="object"?eventData:{})};
  const eventCode=String(pick(merged,"EventID","event_id","event_code","EventCode")??"");
  const provider=String(pick(merged,"ProviderName","provider","source","event_source")??"").toLowerCase();
  const rawType=String(pick(merged,"event_type","EventType")??"").toLowerCase();
  let source=requestedSource;
  if(source==="auto"){
    if(provider.includes("sysmon")||["1","3","22"].includes(eventCode)) source="sysmon";
    else if(["4624","4625","4732","4733"].includes(eventCode)||provider.includes("security")) source="windows_security";
    else if(["conn","dns","http","ssl"].includes(rawType)||pick(merged,"id.orig_h")) source="zeek";
    else if(rawType==="alert"||pick(merged,"alert.signature")) source="suricata";
    else if(pick(merged,"src_ip","source_ip","SrcIP")&&pick(merged,"dst_ip","destination_ip","DestIP")) source="network_flow";
    else if(pick(merged,"event_type")) source="normalized";
    else throw new Error("Could not identify telemetry source. Choose Sysmon, Windows Security, Zeek, Suricata or Network Flow.");
  }
  let timeValue=pick(merged,"timestamp","@timestamp","TimeCreated","UtcTime","time","ts","datetime");
  if(timeValue&&typeof timeValue==="object") timeValue=pick(timeValue as EventRecord,"SystemTime","#text","value");
  timeValue=timeValue??(system.TimeCreated as EventRecord|undefined)?.SystemTime;
  const timestamp=isoTime(timeValue);\n  const inferredZeekType=rawType||(pick(merged,"query")?"dns":pick(merged,"id.resp_h")?"conn":"");
  const host=String(pick(merged,"host","Computer","Hostname","hostname")??"");
  const user=String(pick(merged,"user","User","username","TargetUserName","SubjectUserName")??"");
  const src=String(pick(merged,"source_ip","SourceIp","SourceIP","IpAddress","src_ip","srcip","SrcIP","id.orig_h","src")??"");
  const dst=String(pick(merged,"destination_ip","DestinationIp","DestinationIP","dest_ip","destip","DestIP","id.resp_h","dst")??"");
  let eventType="";
  const extra:EventRecord={};
  if(source==="sysmon"){
    if(!["1","3","22"].includes(eventCode)) throw new Error(`Unsupported Sysmon Event ID ${eventCode||"(missing)"}; supported IDs: 1, 3, 22.`);
    eventType=eventCode==="1"?"process_start":eventCode==="3"?"network_connection":"dns_query";
    const image=String(pick(merged,"Image","image_path","ProcessName")??"");
    Object.assign(extra,{process_name:image.split(/[\\/]/).filter(Boolean).pop()??"",image_path:image,command_line:pick(merged,"CommandLine","command_line"),parent_process:pick(merged,"ParentImage","parent_process"),process_guid:pick(merged,"ProcessGuid"),process_id:pick(merged,"ProcessId"),destination_port:pick(merged,"DestinationPort"),protocol:pick(merged,"Protocol"),action:eventCode==="3"?"observed":undefined,query_name:pick(merged,"QueryName")});
  } else if(source==="windows_security"){
    if(!["4624","4625","4732","4733"].includes(eventCode)) throw new Error(`Unsupported Windows Security Event ID ${eventCode||"(missing)"}; supported IDs: 4624, 4625, 4732, 4733.`);
    eventType=["4624","4625"].includes(eventCode)?"windows_logon":"windows_group_change";
    Object.assign(extra,{event_code:eventCode,source_ip:src||String(pick(merged,"IpAddress","SourceNetworkAddress")??""),target_user:pick(merged,"TargetUserName","TargetUser"),subject_user:pick(merged,"SubjectUserName","SubjectUser"),group_name:pick(merged,"TargetUserName","GroupName","TargetSid"),member_name:pick(merged,"MemberName","MemberSid"),logon_type:pick(merged,"LogonType"),status:pick(merged,"Status","SubStatus"),action:eventCode==="4624"?"success":eventCode==="4625"?"failure":eventCode==="4732"?"added":"removed"});
  } else if(source==="zeek"){
    eventType=({conn:"network_connection",dns:"dns_query",http:"http_request",ssl:"tls_connection"} as Record<string,string>)[inferredZeekType]??"network_event";
    Object.assign(extra,{source_port:pick(merged,"id.orig_p"),destination_port:pick(merged,"id.resp_p"),protocol:pick(merged,"proto","protocol"),bytes_in:pick(merged,"orig_bytes"),bytes_out:pick(merged,"resp_bytes"),action:rawType==="conn"?"observed":undefined,query_name:pick(merged,"query")});
  } else if(source==="suricata"){
    eventType=rawType==="alert"||pick(merged,"alert.signature")?"network_alert":rawType==="flow"?"network_connection":rawType==="dns"?"dns_query":rawType==="http"?"http_request":"network_event";
    const alert=pick(merged,"alert") as EventRecord|undefined;
    Object.assign(extra,{source_port:pick(merged,"src_port"),destination_port:pick(merged,"dest_port"),protocol:pick(merged,"proto"),alert_signature:alert?.signature??pick(merged,"alert.signature"),action:pick(merged,"event.action","action")??(rawType==="flow"?"observed":undefined)});
  } else if(source==="network_flow"){
    eventType="network_connection";
    Object.assign(extra,{source_port:pick(merged,"source_port","src_port","SrcPort"),destination_port:pick(merged,"destination_port","dest_port","DestPort"),protocol:pick(merged,"protocol","proto"),bytes_in:pick(merged,"bytes_in","bytes","Bytes"),bytes_out:pick(merged,"bytes_out"),packets:pick(merged,"packets","Packets"),action:pick(merged,"action")??"observed"});
  } else {
    eventType=String(pick(merged,"event_type")??"").toLowerCase().replace(/[\\s-]+/g,"_");
    if(!eventType) throw new Error("normalised event is missing event_type");
  }
  return {...merged,event_id:String(pick(merged,"event_uid","event_id","EventRecordID","RecordNumber")??`UPLOAD-${index+1}`),timestamp,event_type:eventType,event_code:eventCode,source,host,user,source_ip:src||String(extra.source_ip??""),destination_ip:dst,raw_event:record,normalisation_status:"success",...extra};
}
export function ingestTelemetry(content:string,filename:string,source:string="auto") {
 const records=parseRecords(content,filename);
 if(records.length>10_000) throw new Error("File exceeds the 10,000 record limit.");
 const events:EventRecord[]=[];const errors:string[]=[];const unsupported:string[]=[];
 records.forEach((record,index)=>{try{events.push(normalize(record,index,source));}catch(e){const message=e instanceof Error?e.message:"invalid record";errors.push(`Record ${index+1}: ${message}`);if(message.startsWith("Unsupported "))unsupported.push(String(index+1));}});
 return {records_read:records.length,events,errors:errors.slice(0,100),invalid_records:errors.length,unsupported_records:unsupported};
}

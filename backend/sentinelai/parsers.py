"""Source-aware parsers for Sysmon, Windows Security, and network telemetry."""
from __future__ import annotations
import csv, io, json, re
from datetime import datetime, timezone
from typing import Any

SUPPORTED_FORMATS = {"csv", "json", "jsonl", "ndjson"}
ALIASES = {
 "timestamp": ("timestamp","@timestamp","timecreated","systemtime","utctime","time","ts","datetime"),
 "event_code": ("eventid","event_id","eventcode","event_code","id"),
 "host": ("computer","hostname","host"),
 "user": ("user","username","accountname","targetusername","userprincipalname"),
 "source_ip": ("sourceip","source_ip","src_ip","srcip","id.orig_h","src"),
 "destination_ip": ("destinationip","destination_ip","dest_ip","destip","id.resp_h","dst"),
 "source_port": ("sourceport","source_port","src_port","id.orig_p","sport"),
 "destination_port": ("destinationport","destination_port","dest_port","id.resp_p","dport"),
}
def _key(v): return re.sub(r"[^a-z0-9@.]", "", str(v).strip().lower())
def _get(record, *names):
 data = {_key(k):v for k,v in record.items()}
 for name in names:
  value=data.get(_key(name))
  if value not in (None,""): return value
 return None
def _time(value):
 if value is None or str(value).strip()=="": raise ValueError("missing timestamp")
 raw=str(value).strip()
 if raw.replace(".","",1).isdigit():
  n=float(raw); n=n/1000 if n>10_000_000_000 else n
  return datetime.fromtimestamp(n,tz=timezone.utc).isoformat().replace("+00:00","Z")
 parsed=datetime.fromisoformat(raw.replace("Z","+00:00"))
 if parsed.tzinfo is None: parsed=parsed.replace(tzinfo=timezone.utc)
 return parsed.astimezone(timezone.utc).isoformat().replace("+00:00","Z")
def normalize_record(record: dict[str,Any], index: int, source: str="auto") -> dict[str,Any]:
 if not isinstance(record,dict): raise ValueError("record must be an object")
 system=_get(record,"System","system") or {}
 if not isinstance(system,dict): system={}
 data=_get(record,"EventData","event_data","fields") or {}
 if isinstance(data,list):
  data={str(x.get("@Name") or x.get("Name")):x.get("#text") or x.get("value") for x in data if isinstance(x,dict)}
 merged={**record,**system,**(data if isinstance(data,dict) else {})}
 code=str(_get(merged,"EventID","event_id","event_code","EventCode") or "")
 provider=str(_get(merged,"ProviderName","provider","source","event_source") or "").lower()
 raw_type=str(_get(merged,"event_type","EventType") or "").lower()\n if source=="zeek" and not raw_type: raw_type="dns" if _get(merged,"query") else "conn" if _get(merged,"id.resp_h") else ""
 if source=="auto":
  if "sysmon" in provider or code in {"1","3","22"}: source="sysmon"
  elif code in {"4624","4625","4732","4733"} or "security" in provider: source="windows_security"
  elif raw_type in {"conn","dns","http","ssl"} or _get(merged,"id.orig_h"): source="zeek"
  elif raw_type=="alert" or _get(merged,"alert.signature"): source="suricata"
  elif _get(merged,"src_ip","source_ip","SrcIP") and _get(merged,"dst_ip","destination_ip","DestIP"): source="network_flow"
  else: raise ValueError("could not identify source; choose Sysmon, Windows Security, Zeek, Suricata, or Network Flow")
 if source=="zeek" and not raw_type: raw_type="dns" if _get(merged,"query") else "conn" if _get(merged,"id.resp_h") else ""
 time_value=_get(merged,*ALIASES["timestamp"])
 if time_value is None and isinstance(_get(record,"System","system"),dict):
  time_value=_get(_get(record,"System","system"),"TimeCreated")
  if isinstance(time_value,dict): time_value=_get(time_value,"SystemTime")
 timestamp=_time(time_value)
 host=_get(merged,*ALIASES["host"]); user=_get(merged,*ALIASES["user"])
 src=_get(merged,*ALIASES["source_ip"]); dst=_get(merged,*ALIASES["destination_ip"])
 extra={}
 if source=="sysmon":
  kinds={"1":"process_start","3":"network_connection","22":"dns_query"}
  if code not in kinds: raise ValueError(f"unsupported Sysmon Event ID {code or '(missing)'}; supported IDs: 1, 3, 22")
  event_type=kinds[code]
  image=_get(merged,"Image","image_path","ProcessName") or ""
  extra={"process_name":str(image).replace("\\","/").split("/")[-1],"image_path":image,
   "command_line":_get(merged,"CommandLine","command_line"),"parent_process":_get(merged,"ParentImage","parent_process"),
   "process_guid":_get(merged,"ProcessGuid"),"process_id":_get(merged,"ProcessId"),
   "destination_port":_get(merged,"DestinationPort"),"protocol":_get(merged,"Protocol"),
   "query_name":_get(merged,"QueryName")}
 elif source=="windows_security":
  kinds={"4624":"windows_logon","4625":"windows_logon","4732":"windows_group_change","4733":"windows_group_change"}
  if code not in kinds: raise ValueError(f"unsupported Windows Security Event ID {code or '(missing)'}; supported IDs: 4624, 4625, 4732, 4733")
  event_type=kinds[code]
  extra={"event_code":code,"source_ip":src or _get(merged,"IpAddress","SourceNetworkAddress"),
   "target_user":_get(merged,"TargetUserName","TargetUser"),"subject_user":_get(merged,"SubjectUserName","SubjectUser"),
   "group_name":_get(merged,"TargetUserName","GroupName","TargetSid"),"member_name":_get(merged,"MemberName","MemberSid"),
   "logon_type":_get(merged,"LogonType"),"status":_get(merged,"Status","SubStatus"),
   "action":"success" if code=="4624" else "failure" if code=="4625" else "added" if code=="4732" else "removed"}
 else:
  if source=="zeek": event_type={"conn":"network_connection","dns":"dns_query","http":"http_request","ssl":"tls_connection"}.get(raw_type,"network_event")
  elif source=="suricata": event_type="network_alert" if raw_type=="alert" or _get(merged,"alert.signature") else "network_connection" if raw_type=="flow" else "dns_query" if raw_type=="dns" else "http_request" if raw_type=="http" else "network_event"
  else: event_type="network_connection"
  alert=_get(merged,"alert") or {}
  signature=alert.get("signature") if isinstance(alert,dict) else _get(merged,"alert.signature","signature")
  extra={"source_port":_get(merged,*ALIASES["source_port"]),"destination_port":_get(merged,*ALIASES["destination_port"]),
   "protocol":_get(merged,"protocol","proto"),"action":_get(merged,"action","event.action") or ("observed" if event_type=="network_connection" else None),
   "bytes_in":_get(merged,"bytes_in","orig_bytes","bytes_toserver","bytes"),
   "bytes_out":_get(merged,"bytes_out","resp_bytes","bytes_toclient"),
   "packets":_get(merged,"packets","orig_pkts"),"query_name":_get(merged,"query","rrname"),
   "alert_signature":signature}
 return {"event_id":str(_get(merged,"RecordNumber","event_uid","event_id","EventRecordID") or f"UPLOAD-{index+1}"),
  "timestamp":timestamp,"event_type":event_type,"event_code":code,"source":source,
  "host":str(host or ""),"user":str(user or ""),"source_ip":str(src or extra.pop("source_ip",None) or ""),
  "destination_ip":str(dst or ""),"raw_event":dict(record),"normalisation_status":"success",
  **{k:v for k,v in extra.items() if v is not None}}
def parse_text(content: str, filename: str, source: str="auto") -> dict[str,Any]:
 ext=filename.rsplit(".",1)[-1].lower() if "." in filename else ""
 if ext not in SUPPORTED_FORMATS: raise ValueError("supported files are .csv, .json, .jsonl, and .ndjson")
 if not content.strip(): raise ValueError("uploaded file is empty")
 if ext=="csv":
  records=list(csv.DictReader(io.StringIO(content)))
  if not records: raise ValueError("CSV must contain a header row and at least one record")
 elif ext=="json":
  parsed=json.loads(content); records=parsed if isinstance(parsed,list) else [parsed]
 else: records=[json.loads(line) for line in content.splitlines() if line.strip() and not line.lstrip().startswith("#")]
 if len(records)>10000: raise ValueError("file exceeds the 10,000 record limit")
 events=[]; errors=[]; unsupported=[]
 for i,record in enumerate(records):
  try: events.append(normalize_record(record,i,source))
  except (ValueError,TypeError,AttributeError) as exc:
   errors.append({"record":i+1,"error":str(exc)})
   if str(exc).startswith("unsupported "): unsupported.append(i+1)
 return {"records_read":len(records),"events_loaded":len(events),"invalid_records":len(errors),
  "errors":errors[:100],"unsupported_records":unsupported,"events":events}

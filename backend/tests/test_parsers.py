import json
import pytest
from sentinelai.parsers import normalize_record, parse_text

def test_sysmon_process_create_json():
 result=parse_text(json.dumps({"EventID":1,"UtcTime":"2026-12-15T10:20:30Z","Computer":"LAB-01","User":"LAB\\analyst","Image":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","CommandLine":"powershell.exe -EncodedCommand abc","ParentImage":"WINWORD.EXE"}),"sysmon.json","sysmon")
 event=result["events"][0]
 assert event["event_type"]=="process_start" and event["process_name"]=="powershell.exe"
 assert event["host"]=="LAB-01" and event["source"]=="sysmon"

def test_sysmon_network_and_dns():
 net=normalize_record({"EventID":3,"UtcTime":"2026-12-15T10:20:30Z","Computer":"LAB-01","SourceIp":"192.0.2.10","DestinationIp":"198.51.100.20","DestinationPort":443,"Protocol":"tcp"},0,"sysmon")
 dns=normalize_record({"EventID":22,"UtcTime":"2026-12-15T10:20:31Z","QueryName":"example.test"},1,"sysmon")
 assert net["event_type"]=="network_connection" and net["destination_port"]==443
 assert dns["event_type"]=="dns_query" and dns["query_name"]=="example.test"

def test_windows_security_csv():
 data="TimeCreated,EventID,Computer,TargetUserName,IpAddress,LogonType\n2026-12-15T10:20:30Z,4625,WIN-01,administrator,192.0.2.5,3\n"
 event=parse_text(data,"security.csv","windows_security")["events"][0]
 assert event["event_type"]=="windows_logon" and event["action"]=="failure"
 assert event["target_user"]=="administrator" and event["source_ip"]=="192.0.2.5"

def test_zeek_jsonl():
 lines="\n".join([json.dumps({"ts":1734258000,"id.orig_h":"192.0.2.1","id.resp_h":"198.51.100.1","id.resp_p":443,"proto":"tcp","event_type":"conn"}),json.dumps({"ts":1734258001,"id.orig_h":"192.0.2.1","query":"example.test","event_type":"dns"})])
 events=parse_text(lines,"zeek.jsonl","zeek")["events"]
 assert [e["event_type"] for e in events]==["network_connection","dns_query"]
 assert events[0]["destination_ip"]=="198.51.100.1"

def test_suricata_eve_alert():
 event=parse_text(json.dumps({"timestamp":"2026-12-15T10:20:30Z","event_type":"alert","src_ip":"192.0.2.1","dest_ip":"198.51.100.1","dest_port":443,"alert":{"signature":"ET MALWARE Test"}}),"eve.json","suricata")["events"][0]
 assert event["event_type"]=="network_alert" and event["alert_signature"]=="ET MALWARE Test"

def test_unsupported_sysmon_id_reported():
 result=parse_text(json.dumps({"EventID":999,"UtcTime":"2026-12-15T10:20:30Z"}),"events.json","sysmon")
 assert result["events_loaded"]==0 and result["invalid_records"]==1
 assert "unsupported Sysmon Event ID 999" in result["errors"][0]["error"]

def test_raw_event_preserved():
 raw={"EventID":1,"UtcTime":"2026-12-15T10:20:30Z","Image":"cmd.exe"}
 assert normalize_record(raw,0,"sysmon")["raw_event"]==raw

def test_auto_detect_ambiguous_requires_source():
 with pytest.raises(ValueError,match="could not identify source"):
  normalize_record({"timestamp":"2026-12-15T10:20:30Z","message":"opaque"},0,"auto")

def test_sysmon_windows_eventlog_nested_timecreated():
    event = normalize_record({
        "System": {"EventID": 1, "Computer": "LAB-01",
                   "TimeCreated": {"SystemTime": "2026-12-15T10:20:30Z"}},
        "EventData": {"UtcTime": "2026-12-15T10:20:30.000Z", "Image": "powershell.exe"}
    }, 0, "sysmon")
    assert event["timestamp"] == "2026-12-15T10:20:30Z"

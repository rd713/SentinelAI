from sentinelai.detection import default_rules, run_detections


def _event(event_id, timestamp, event_type, **fields):
    return {
        "event_id": event_id,
        "timestamp": timestamp,
        "event_type": event_type,
        **fields,
    }


def test_catalogue_contains_ten_sigma_first_rules():
    rules = default_rules()
    assert len(rules) == 10
    assert {rule.rule_id for rule in rules} == {
        "SOC_BruteForce_T1110.001", "SOC_NetworkDoS_T1498.001",
        "SOC_LocalAdminPrivilege_T1098", "SOC_EntraPasswordSpray_T1110.003",
        "SOC_EntraPrivilegedRoleAssignment_T1098.003", "SOC_OutboundAdminPort_T1021",
        "SOC_DNSTunneling_T1071.004", "SOC_DataExfiltration_T1041",
        "SOC_PowerShellEncodedCommand_T1059.001", "SOC_TransferUtilityTempPath_T1105"
    }


def test_windows_bruteforce_requires_five_failures_in_group():
    events = [
        _event(
            f"F-{i}", f"2026-12-15T10:0{i}:00+00:00", "windows_logon",
            event_code="4625", source_ip="198.51.100.10",
            target_user="analyst", host="WS-01",
        )
        for i in range(5)
    ]
    alerts = run_detections(events)
    brute_force = [alert for alert in alerts if alert.rule_id == "SOC_BruteForce_T1110.001"]
    assert len(brute_force) == 1
    assert len(brute_force[0].evidence["trigger_event_ids"]) == 5
    assert "5 matching events" in brute_force[0].evidence["trigger_reason"]


def test_entra_password_spray_requires_distinct_users():
    events = [
        _event(
            f"A-{i}", f"2026-12-15T10:1{i}:00+00:00", "entra_signin",
            source_ip="198.51.100.20", user_principal_name=f"user{i}@example.test",
            result="50126",
        )
        for i in range(5)
    ]
    alerts = run_detections(events)
    spray = [alert for alert in alerts if alert.rule_id == "SOC_EntraPasswordSpray_T1110.003"]
    assert len(spray) == 1
    assert spray[0].evidence["trigger_count"] == 5
    assert "distinct user_principal_name" in spray[0].evidence["trigger_reason"]


def test_local_admin_membership_change_is_detected_with_evidence():
    event = _event(
        "G-1", "2026-12-15T10:20:00+00:00", "windows_group_change",
        event_code="4732", host="WS-02", subject_user="svc-deploy",
        member_name="temp.admin", group_name="Administrators",
    )
    alerts = run_detections([event])
    alert = next(item for item in alerts if item.rule_id == "SOC_LocalAdminPrivilege_T1098")
    assert alert.evidence["member_name"] == "temp.admin"
    assert alert.evidence["group_name"] == "Administrators"


def test_network_dos_requires_one_hundred_attempts_in_one_minute():
    events = [
        _event(
            f"N-{i}", f"2026-12-15T10:30:{i % 60:02d}+00:00", "network_connection",
            source_ip="198.51.100.30", destination_ip="203.0.113.10",
            action="connection_attempt",
        )
        for i in range(100)
    ]
    alerts = run_detections(events)
    dos = [alert for alert in alerts if alert.rule_id == "SOC_NetworkDoS_T1498.001"]
    assert len(dos) == 1
    assert dos[0].evidence["trigger_count"] == 100

import json
from pathlib import Path

from sentinelai.detection import default_rules, run_detections


def test_synthetic_lab_exercises_all_ten_catalogue_rules():
    repository_root = Path(__file__).resolve().parents[2]
    events = json.loads((repository_root / "web" / "lib" / "sample-events.json").read_text())
    alerts = run_detections(events)
    detected_ids = {alert.rule_id for alert in alerts}
    assert detected_ids == {"SOC_BruteForce_T1110.001", "SOC_NetworkDoS_T1498.001",
        "SOC_LocalAdminPrivilege_T1098", "SOC_EntraPasswordSpray_T1110.003",
        "SOC_EntraPrivilegedRoleAssignment_T1098.003", "SOC_OutboundAdminPort_T1021",
        "SOC_DNSTunneling_T1071.004", "SOC_DataExfiltration_T1041",
        "SOC_PowerShellEncodedCommand_T1059.001", "SOC_TransferUtilityTempPath_T1105"}


def test_every_catalogue_rule_has_sigma_and_three_siem_translations():
    repository_root = Path(__file__).resolve().parents[2]
    catalogue = json.loads((repository_root / "web" / "lib" / "detection-rules.json").read_text())
    assert len(catalogue["rules"]) == 10
    for rule in catalogue["rules"]:
        assert rule["sigma"].strip()
        assert rule["spl"]["query"].strip()
        assert rule["kql"]["query"].strip()
        assert rule["yara_l"]["query"].strip()

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.detections import scan_evtx_rows, scan_registry_rows


class DetectionTamperRulesTest(unittest.TestCase):
    def test_defender_amsi_safeboot_powershell_history_and_vm_discovery(self):
        artifact = {"id": 1, "name": "EVTX", "artifact_type": "windows_evtx"}
        commands = [
            "powershell.exe Set-MpPreference -DisableRealtimeMonitoring $true",
            "powershell.exe patch AmsiScanBuffer in amsi.dll",
            "bcdedit /set safeboot network",
            "powershell.exe Set-PSReadlineOption -HistorySaveStyle SaveNothing",
            "powershell.exe Check-VM; SELECT * FROM MSAcpi_ThermalZoneTemperature",
        ]
        rows = [(index, {"event_id": 4688, "data_Image": "powershell.exe", "data_CommandLine": command}) for index, command in enumerate(commands)]
        detections = scan_evtx_rows(artifact, rows)
        ids = {row["rule_id"] for row in detections}
        self.assertIn("WIN-DEFENDER-TAMPER", ids)
        self.assertIn("WIN-AMSI-BYPASS", ids)
        self.assertIn("WIN-SAFEBOOT-TAMPER", ids)
        self.assertIn("WIN-PSHISTORY-DISABLE", ids)
        self.assertIn("WIN-VM-DISCOVERY", ids)

    def test_lsa_runasppl_zero_detection(self):
        artifact = {"id": 2, "name": "SYSTEM", "artifact_type": "windows_registry"}
        row = {"key_path": r"HKLM\SYSTEM\CurrentControlSet\Control\LSA", "key_name": "LSA", "values": [{"name": "RunAsPPL", "value": "0"}]}
        detections = scan_registry_rows(artifact, [(0, row)])
        self.assertEqual(detections[0]["rule_id"], "WIN-REG-LSA-PROTECTION-DISABLED")
        enabled = dict(row)
        enabled["values"] = [{"name": "RunAsPPL", "value": "1"}]
        self.assertFalse(scan_registry_rows(artifact, [(0, enabled)]))


if __name__ == "__main__":
    unittest.main()

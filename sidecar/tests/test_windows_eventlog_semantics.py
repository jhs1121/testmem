import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.windows_behavior import evtx_behavior


class WindowsEventlogSemanticsTest(unittest.TestCase):
    def test_logjammer_event_ids_have_semantic_behavior_rows(self):
        artifact = {"id": 1, "name": "EVTX", "parser": "test"}
        rows = [
            (1, {"event_id": 4624, "timestamp": "2023-03-27T14:37:09Z", "data_TargetUserName": "CyberJunkie", "data_LogonType": "2"}),
            (2, {"event_id": 2004, "timestamp": "2023-03-27T14:40:00Z", "data_RuleName": "Metasploit C2 Bypass", "data_Direction": "Outbound"}),
            (3, {"event_id": 4719, "timestamp": "2023-03-27T14:41:00Z", "data_SubcategoryName": "Other Object Access Events"}),
            (4, {"event_id": 4698, "timestamp": "2023-03-27T14:42:00Z", "data_TaskName": "HTB-AUTOMATION", "data_TaskContent": "<Task><Actions><Exec><Command>powershell.exe</Command><Arguments>-File payload.ps1</Arguments></Exec></Actions></Task>"}),
            (5, {"event_id": 1116, "timestamp": "2023-03-27T14:43:00Z", "data_ThreatName": "HackTool:Win32/Meterpreter", "data_Path": "C:\\Users\\CyberJunkie\\Desktop\\payload.exe"}),
            (6, {"event_id": 4104, "timestamp": "2023-03-27T14:44:00Z", "data_ScriptBlockText": "Invoke-Mimikatz"}),
            (7, {"event_id": 104, "timestamp": "2023-03-27T14:45:00Z", "data_Channel": "System"}),
        ]
        behavior = evtx_behavior(artifact, rows)
        actions = {row["action"]: row for row in behavior}
        self.assertEqual(actions["Windows Firewall 规则新增"]["details"]["firewall_rule"], "Metasploit C2 Bypass")
        self.assertEqual(actions["Windows Firewall 规则新增"]["details"]["firewall_direction"], "Outbound")
        self.assertNotIn("cleared_channel", actions["Windows Firewall 规则新增"]["details"])
        self.assertEqual(actions["审计策略修改"]["details"]["audit_subcategory"], "Other Object Access Events")
        self.assertEqual(actions["计划任务创建"]["details"]["task_name"], "HTB-AUTOMATION")
        self.assertIn("payload.ps1", actions["计划任务创建"]["details"]["task_xml"])
        self.assertEqual(actions["计划任务创建"]["details"]["task_command"], "powershell.exe")
        self.assertEqual(actions["计划任务创建"]["details"]["task_arguments"], "-File payload.ps1")
        self.assertEqual(actions["Windows Defender 恶意软件检测"]["severity"], "critical")
        self.assertEqual(actions["PowerShell ScriptBlock 执行"]["details"]["powershell_payload"], "Invoke-Mimikatz")
        self.assertEqual(actions["事件日志清除"]["details"]["cleared_channel"], "System")
        self.assertIn("TaskName", actions["计划任务创建"]["details"]["event_data"])


if __name__ == "__main__":
    unittest.main()

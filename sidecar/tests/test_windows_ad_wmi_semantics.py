import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.windows_behavior import evtx_behavior


class WindowsAdWmiSemanticsTest(unittest.TestCase):
    def test_directory_replication_and_wmi_subscription_semantics(self):
        artifact = {"id": 1, "name": "evtx", "parser": "evtx"}
        rows = [
            (0, {"event_id": 4662, "timestamp": "t", "computer": "DC01", "data_SubjectUserName": "attacker", "data_ObjectDN": "CN=dc,DC=corp,DC=local", "data_OperationType": "0x100", "data_AccessMask": "0x100"}),
            (1, {"event_id": 5861, "timestamp": "t", "computer": "HOST", "data_NamespaceName": "root\\subscription", "data_Query": "SELECT * FROM __InstanceModificationEvent", "data_Consumer": "CommandLineEventConsumer"}),
            (2, {"event_id": 4769, "timestamp": "t", "computer": "DC01", "data_TargetUserName": "user", "data_ServiceName": "cifs/dc01.corp.local", "data_TicketEncryptionType": "0x17"}),
        ]
        behavior = evtx_behavior(artifact, rows)
        actions = {row["action"]: row for row in behavior}
        self.assertEqual(actions["目录服务对象操作"]["details"]["object_dn"], "CN=dc,DC=corp,DC=local")
        self.assertEqual(actions["WMI 永久事件订阅"]["severity"], "critical")
        self.assertIn("InstanceModificationEvent", actions["WMI 永久事件订阅"]["details"]["wmi_query"])
        self.assertEqual(actions["Kerberos 服务票据请求"]["details"]["service_principal_name"], "cifs/dc01.corp.local")
        self.assertIn("TargetUserName", actions["Kerberos 服务票据请求"]["details"]["event_data"])


if __name__ == "__main__":
    unittest.main()

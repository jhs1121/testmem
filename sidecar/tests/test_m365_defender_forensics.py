import json
import tempfile
import unittest
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.cloud_forensics import scan_cloud_dataset
from macdfir_sidecar.m365_defender_forensics import analyze_m365_defender_file, looks_like_m365_defender_file


class M365DefenderForensicsTests(unittest.TestCase):
    def test_quiet_identity_power_automate_graph_and_selective_downloads(self):
        rows_data = [
            {"Timestamp": "2026-06-12T11:00:00Z", "Application": "Microsoft Teams", "ActionType": "MessageRead", "UserPrincipalName": "m.smith@lognpacific.org", "IPAddress": "103.69.224.136", "ObjectName": "chat"},
            {"Timestamp": "2026-06-12T11:10:00Z", "Application": "Microsoft Flow Portal", "ActionType": "CreateFlow", "UserPrincipalName": "m.smith@lognpacific.org", "IPAddress": "103.69.224.136", "ObjectName": "payment-copy"},
            {"Timestamp": "2026-06-12T11:15:00Z", "RequestMethod": "POST", "RequestUri": "https://graph.microsoft.com/v1.0/users/m.smith@lognpacific.org/messages/AAMk-forward/forward", "ResponseStatusCode": "202", "UserPrincipalName": "m.smith@lognpacific.org", "IPAddress": "20.150.129.194", "ServiceSource": "MicrosoftGraphActivityLogs"},
            {"Timestamp": "2026-06-12T11:20:00Z", "Application": "SharePoint Online", "ActionType": "FileDownloaded", "UserPrincipalName": "m.smith@lognpacific.org", "IPAddress": "103.69.224.136", "ObjectName": "Vendor-Banking-Details.txt"},
            {"Timestamp": "2026-06-12T11:21:00Z", "Application": "SharePoint Online", "ActionType": "FileDownloaded", "UserPrincipalName": "m.smith@lognpacific.org", "IPAddress": "103.69.224.136", "ObjectName": "VPN-Access-Credentials.txt"},
            {"Timestamp": "2026-06-12T11:22:00Z", "Application": "SharePoint Online", "ActionType": "FileDownloaded", "UserPrincipalName": "m.smith@lognpacific.org", "IPAddress": "103.69.224.136", "ObjectName": "Book.xlsx"},
        ]
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "CloudAppEvents.json"
            path.write_text(json.dumps(rows_data), encoding="utf-8")
            self.assertTrue(looks_like_m365_defender_file(path))
            rows = analyze_m365_defender_file(path, Path(td))
            flow = next(row for row in rows if row["kind"] == "power_automate_activity")
            self.assertEqual(flow["application"], "Microsoft Flow Portal")
            graph = next(row for row in rows if row["kind"] == "graph_mail_forward_or_send")
            self.assertIn("/forward", graph["request_uri"])
            chain = next(row for row in rows if row["kind"] == "cloud_workflow_mail_exfiltration_chain")
            self.assertEqual(chain["severity"], "critical")
            exfil = next(row for row in rows if row["kind"] == "cloud_selective_file_exfiltration_lead")
            self.assertEqual(exfil["distinct_file_count"], 3)
            self.assertEqual(exfil["file_names"], ["Book.xlsx", "VPN-Access-Credentials.txt", "Vendor-Banking-Details.txt"])
            self.assertIn("Vendor-Banking-Details.txt", exfil["sensitive_file_names"])
            with tempfile.TemporaryDirectory() as out:
                summary = scan_cloud_dataset(path, Path(out))
                self.assertGreaterEqual(summary["m365_defender_rows"], 6)
                self.assertEqual(summary["workflow_exfiltration_rows"], 1)
                self.assertEqual(summary["selective_file_exfiltration_rows"], 1)


    def test_bec_chain_without_oauth_consent_uses_rules_and_power_automate(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "unified_audit.json").write_text(json.dumps([
                {"CreationTime": "2026-06-12T10:50:00Z", "Operation": "New-InboxRule", "UserId": "m.smith@lognpacific.org", "ClientIP": "103.69.224.136", "Parameters": {"Name": "Backup Copy", "ForwardingSmtpAddress": "merovingian1337@proton.me"}},
                {"CreationTime": "2026-06-12T10:51:00Z", "Operation": "Set-InboxRule", "UserId": "m.smith@lognpacific.org", "ClientIP": "103.69.224.136", "Parameters": {"Name": "Invoice Processing", "MoveToFolder": "Archive"}},
            ]), encoding="utf-8")
            (root / "CloudAppEvents.json").write_text(json.dumps([
                {"Timestamp": "2026-06-12T11:10:00Z", "Application": "Microsoft Flow Portal", "ActionType": "CreateFlow", "UserPrincipalName": "m.smith@lognpacific.org", "IPAddress": "103.69.224.136", "ObjectName": "payment-copy"},
                {"Timestamp": "2026-06-12T11:15:00Z", "RequestMethod": "POST", "RequestUri": "https://graph.microsoft.com/v1.0/users/m.smith@lognpacific.org/messages/AAMk-forward/forward", "ResponseStatusCode": "202", "UserPrincipalName": "m.smith@lognpacific.org", "IPAddress": "20.150.129.194"},
                {"Timestamp": "2026-06-12T11:20:00Z", "Application": "SharePoint Online", "ActionType": "FileDownloaded", "UserPrincipalName": "m.smith@lognpacific.org", "IPAddress": "103.69.224.136", "ObjectName": "Vendor-Banking-Details.txt"},
            ]), encoding="utf-8")
            out = root / "out"
            summary = scan_cloud_dataset(root, out)
            self.assertEqual(summary["cloud_bec_attack_chain_rows"], 1)
            rows = [json.loads(line) for line in (out / "cloud_forensics.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
            chain = next(row for row in rows if row["kind"] == "cloud_bec_attack_chain")
            self.assertEqual(chain["oauth_app_display_name"], "")
            self.assertIn("inbox forwarding rule", chain["persistence_mechanisms"])
            self.assertIn("Power Automate workflow abuse", chain["persistence_mechanisms"])
            self.assertIn("merovingian1337@proton.me", chain["forwarding_addresses"])
            self.assertIn("Vendor-Banking-Details.txt", chain["selective_download_file_names"])
            self.assertTrue(chain["graph_mail_forward_endpoints"])

    def test_csv_export_format(self):
        csv_text = "Timestamp,Application,ActionType,UserPrincipalName,IPAddress,ObjectName\n2026-06-12T11:00:00Z,Microsoft Teams,MessagePosted,m.smith@lognpacific.org,103.69.224.136,approvals\n"
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "CloudAppEvents.csv"
            path.write_text(csv_text, encoding="utf-8")
            self.assertTrue(looks_like_m365_defender_file(path))
            rows = analyze_m365_defender_file(path, Path(td))
            teams = next(row for row in rows if row["kind"] == "teams_activity")
            self.assertEqual(teams["user"], "m.smith@lognpacific.org")
            self.assertEqual(teams["source_format"], "csv")


if __name__ == "__main__":
    unittest.main()

import json
import tempfile
import unittest
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.cloud_forensics import analyze_m365_audit_file, looks_like_m365_audit_file, parse_m365_records, scan_cloud_dataset
from macdfir_sidecar.evidence import detect_evidence_type

FIXTURES = Path("/tmp/public-forensic-corpus/git/ns2switch__irmind/fuzz/seeds/parser_m365")


class M365AuditForensicsTests(unittest.TestCase):
    def test_public_fixture_formats(self):
        if not FIXTURES.exists():
            self.skipTest("public M365 parser fixtures unavailable")
        expected = {"activity.json": 8, "events.ndjson": 8, "powershell.json": 2, "purview.csv": 2}
        for name, count in expected.items():
            with self.subTest(name=name):
                path = FIXTURES / name
                self.assertTrue(looks_like_m365_audit_file(path))
                records, detected_format = parse_m365_records(path)
                self.assertEqual(len(records), count)
                rows = analyze_m365_audit_file(path, path.parent)
                self.assertEqual(len(rows), count)
                forwarding = next((row for row in rows if row["kind"] == "m365_inbox_forwarding_rule"), None)
                if name != "activity.json" or forwarding:
                    self.assertIsNotNone(forwarding)
                    self.assertEqual(forwarding["severity"], "critical")
                    self.assertEqual(forwarding["parameters"]["ForwardingSmtpAddress"], "smtp:archive@example.invalid")

    def test_phoenix_oauth_scopes_and_inbox_rule_extraction(self):
        fixture = Path("/tmp/public-forensic-corpus/git/servais1983__phoenix-dfir/eval/suite/cloud_m365_bec_oauth/m365_unified_audit_log.csv")
        if not fixture.exists():
            self.skipTest("public Phoenix unified audit fixture unavailable")
        rows = analyze_m365_audit_file(fixture, fixture.parent)
        consent = next(row for row in rows if row.get("kind") == "m365_oauth_consent")
        self.assertEqual(consent["oauth_app_display_name"], "MailSync Pro")
        self.assertIn("Mail.ReadWrite", consent["oauth_scopes"])
        self.assertIn("offline_access", consent["oauth_scopes"])
        self.assertEqual(consent["client_ip"], "102.89.47.13")
        rule = next(row for row in rows if row.get("kind") == "m365_inbox_forwarding_rule" and row.get("parameters", {}).get("ForwardTo"))
        self.assertEqual(rule["parameters"]["ForwardTo"], "compta.nordbridge@proton.me")
        self.assertEqual(rule["parameters"]["MoveToFolder"], "RSS Subscriptions")

    def test_huntress_rogue_inbox_covert_sequence(self):
        fixture = Path("/tmp/public-forensic-corpus/git/K4lender__HuntressCTF23_WriteUps/Forensics/Rogue_Inbox/purview.csv")
        if not fixture.exists():
            self.skipTest("public Huntress Rogue Inbox fixture unavailable")
        rows = analyze_m365_audit_file(fixture, fixture.parent)
        covert = next(row for row in rows if row["kind"] == "m365_inbox_rule_covert_sequence")
        self.assertEqual(covert["reconstructed_text"], "flag{24c4230fa7d50eef392b2c850f74b0f6}")
        self.assertEqual(covert["rule_count"], 38)
        self.assertEqual(covert["record_indexes"][0], 144)
        self.assertIn("Conversation History", covert["move_to_folders"])
        self.assertIn("Inbox", covert["move_to_folders"])
        self.assertGreaterEqual(sum(1 for row in rows if row["kind"] == "m365_suspicious_inbox_rule"), 30)

    def test_evidence_detection_and_file_scan(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "audit.json"
            record = {"Id": "1", "CreationTime": "2026-01-01T00:00:00Z", "RecordType": 1, "Workload": "SharePoint", "Operation": "FileDownloaded", "UserId": "user@example.test", "ObjectId": "secret.docx", "ClientIP": "203.0.113.5", "ResultStatus": "Succeeded"}
            path.write_text(json.dumps([record]), encoding="utf-8")
            evidence_type, metadata = detect_evidence_type(path)
            self.assertEqual(evidence_type, "cloud_object_dataset")
            self.assertEqual(metadata["layout"], "m365_unified_audit_log")
            summary = scan_cloud_dataset(path, Path(td) / "out")
            self.assertEqual(summary["m365_events"], 1)
            rows = (Path(td) / "out" / "cloud_forensics.jsonl").read_text(encoding="utf-8")
            self.assertIn("secret.docx", rows)
            self.assertIn("m365_file_access_event", rows)

    def test_download_burst_is_marked_as_lead(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "events.ndjson"
            lines = []
            for index in range(21):
                lines.append(json.dumps({"CreationTime": f"2026-01-01T01:{index:02d}:00Z", "RecordType": 1, "Workload": "OneDrive", "Operation": "FileDownloaded", "UserId": "user@example.test", "ObjectId": f"file{index}.txt", "ClientIP": "198.51.100.7"}))
            path.write_text("\n".join(lines), encoding="utf-8")
            rows = analyze_m365_audit_file(path, Path(td))
            burst = next(row for row in rows if row["kind"] == "m365_audit_burst")
            self.assertEqual(burst["event_count"], 21)
            self.assertEqual(burst["severity"], "high")
            self.assertIn("statistical lead", burst["manual_next_step"])


if __name__ == "__main__":
    unittest.main()

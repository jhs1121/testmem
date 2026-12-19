import json
import tempfile
import unittest
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.cloud_forensics import scan_cloud_dataset
from macdfir_sidecar.evidence import detect_evidence_type
from macdfir_sidecar.message_trace_forensics import analyze_message_trace_file, looks_like_message_trace_file

BEC = Path("/tmp/public-forensic-corpus/git/redhat-df-ctf-lab/BUSINESS_EMAIL_COMPROMISE/evidence")


class MessageTraceForensicsTests(unittest.TestCase):
    def test_redhat_bec_external_delivery(self):
        fixture = BEC / "message_trace.csv"
        if not fixture.exists():
            self.skipTest("public RedHat BEC fixture unavailable")
        self.assertTrue(looks_like_message_trace_file(fixture))
        rows = analyze_message_trace_file(fixture, fixture.parent)
        external = next(row for row in rows if row["kind"] == "exchange_external_message_trace")
        self.assertEqual(external["recipient"], "k.mensah.finance@secure-mailbox-inbox.com")
        self.assertEqual(external["subject"], "supplier master")
        self.assertEqual(external["from_ip"], "203.0.113.66")
        self.assertIn("supplier", external["finance_terms"])
        summary = next(row for row in rows if row["kind"] == "exchange_message_trace_summary")
        self.assertEqual(summary["external_delivery_count"], 1)
        self.assertEqual(summary["external_recipients"], ["k.mensah.finance@secure-mailbox-inbox.com"])

    def test_file_detection(self):
        fixture = BEC / "message_trace.csv"
        if not fixture.exists():
            self.skipTest("public RedHat BEC fixture unavailable")
        evidence_type, metadata = detect_evidence_type(fixture)
        self.assertEqual(evidence_type, "cloud_object_dataset")
        self.assertEqual(metadata["layout"], "exchange_message_trace")

    def test_redhat_bec_directory_end_to_end_cloud_chain(self):
        if not BEC.exists():
            self.skipTest("public RedHat BEC evidence unavailable")
        with tempfile.TemporaryDirectory() as td:
            summary = scan_cloud_dataset(BEC, Path(td))
            self.assertEqual(summary["cloud_bec_attack_chain_rows"], 1)
            self.assertGreaterEqual(summary["exchange_external_delivery_rows"], 1)
            rows = [json.loads(line) for line in (Path(td) / "cloud_forensics.jsonl").read_text(encoding="utf-8").splitlines()]
            handoff_path = Path(td) / "bec_attack_chain_handoff.md"
            self.assertTrue(handoff_path.exists())
            handoff_text = handoff_path.read_text(encoding="utf-8")
            self.assertIn("payment safety lead", handoff_text)
            self.assertIn("Correlated sequence", handoff_text)
            self.assertIn("strong-authentication-method modification", handoff_text)
            chain = next(row for row in rows if row["kind"] == "cloud_bec_attack_chain")
            self.assertEqual(chain["oauth_app_display_name"], "MailSync Pro")
            self.assertIn("k.mensah.finance@secure-mailbox-inbox.com", chain["forwarding_addresses"])
            self.assertIn("Supplier_Master_Bank_Details.xlsx", chain["file_names"])
            self.assertIn("AnonymousLinkCreated", chain["sharing_operations"])
            self.assertEqual(chain["external_message_recipients"], ["k.mensah.finance@secure-mailbox-inbox.com"])
            self.assertIn("supplier master", chain["external_message_subjects"])
            self.assertIn("Approved: urgent supplier payment before cut off - confidential", chain["spoofed_email_subjects"])
            self.assertTrue(any("secure-mailbox-inbox.com" in value for value in chain["email_reply_to_values"]))
            self.assertIn("Payment_Instruction_INV-ADK-2026-0442.pdf", chain["email_attachment_names"])
            self.assertIn("SPF fail", chain["email_header_anomalies"])
            self.assertIn("OAuth application consent (MailSync Pro)", chain["persistence_mechanisms"])
            self.assertIn("inbox forwarding rule", chain["persistence_mechanisms"])
            self.assertIn("strong-authentication-method modification", chain["persistence_mechanisms"])
            self.assertIn("SoftDelete", chain["cleanup_operations"])
            self.assertEqual(chain["mail_access_count"], 24)
            phases = [item["phase"] for item in chain["correlated_sequence"]]
            self.assertLess(phases.index("spoofed payment email"), phases.index("OAuth consent"))
            self.assertEqual(chain["payment_safety_lead"], "do-not-release-until-independent-verification")
            self.assertEqual(chain["attacker_ip_context"]["classification"], "documentation")
            self.assertTrue(chain["attacker_ip_context"]["is_documentation_range"])
            self.assertTrue(any("revoke OAuth consent/grants for MailSync Pro" in item for item in chain["recommended_containment"]))
            self.assertTrue(any("place the payment on hold" in item for item in chain["recommended_containment"]))
            burst = next(row for row in rows if row["kind"] == "entra_success_after_failure_burst")
            self.assertEqual(burst["failure_count"], 4)
            initial = next((row for row in rows if row["kind"] == "entra_initial_access_compromise_lead"), None)
            self.assertIsNotNone(initial)
            self.assertEqual(initial["attacker_ip"], "203.0.113.66")
            self.assertEqual(initial["baseline_ip"], "198.51.100.20")
            self.assertTrue(initial["device_changed_from_baseline"])
            self.assertEqual(chain["initial_access_failures"], 4)
            self.assertEqual(chain["initial_access_first_time"], "2026-07-14T08:30:11Z")
            self.assertEqual(chain["baseline_signin_ips"], ["198.51.100.20"])
            self.assertEqual(burst["user_principal_name"], "kwabena.mensah@adinkra-logistics.com")
            auth_change = next(row for row in rows if row["kind"] == "m365_authentication_method_change")
            self.assertEqual(auth_change["severity"], "high")
            sharing = [row for row in rows if row["kind"] == "m365_sharing_event"]
            self.assertTrue(any(row.get("source_file_name") == "Supplier_Master_Bank_Details.xlsx" for row in sharing))


    def test_json_trace_recipient_array_and_internet_message_id(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "trace.json"
            path.write_text(json.dumps({"value": [{"createdDateTime": "2026-07-14T09:12:00Z", "senderAddress": "kwabena.mensah@adinkra-logistics.com", "recipients": [{"address": "k.mensah.finance@secure-mailbox-inbox.com"}, {"address": "archive@adinkra-logistics.com"}], "subject": "supplier master", "internetMessageId": "<trace-1>", "clientIp": "203.0.113.66"}]}), encoding="utf-8")
            rows = analyze_message_trace_file(path, Path(td))
            external = next(row for row in rows if row["kind"] == "exchange_external_message_trace")
            self.assertEqual(external["recipient"], "k.mensah.finance@secure-mailbox-inbox.com")
            self.assertEqual(external["message_id"], "<trace-1>")
            self.assertEqual(external["from_ip"], "203.0.113.66")
            self.assertTrue(any(row.get("recipient") == "archive@adinkra-logistics.com" for row in rows))


if __name__ == "__main__":
    unittest.main()

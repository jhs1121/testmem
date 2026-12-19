import json
import tempfile
import unittest
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.email_forensics import scan_email_root

BEC_EML = Path("/tmp/public-forensic-corpus/git/redhat-df-ctf-lab/BUSINESS_EMAIL_COMPROMISE/evidence/Adinkra_Invoice_Fraud.eml")


class EmailHeaderForensicsTests(unittest.TestCase):
    def test_redhat_fraud_eml_authentication_and_attachment_handoff(self):
        if not BEC_EML.exists():
            self.skipTest("public RedHat BEC EML unavailable")
        with tempfile.TemporaryDirectory() as td:
            summary = scan_email_root(BEC_EML, Path(td))
            self.assertEqual(summary["strong_spoofing_indicator_messages"], 1)
            self.assertEqual(summary["exported_attachments"], 1)
            row = json.loads((Path(td) / "email_messages.jsonl").read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual(row["spf_result"], "fail")
            self.assertEqual(row["dkim_result"], "fail")
            self.assertEqual(row["dmarc_result"], "fail")
            self.assertEqual(row["spoofing_assessment"], "strong-spoofing-indicators")
            self.assertTrue(any("secure-mailbox-inbox.com" in item for item in row["header_anomalies"]))
            self.assertTrue(row["received_chain"])
            attachment = json.loads((Path(td) / "email_attachments.jsonl").read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual(attachment["file_name"], "Payment_Instruction_INV-ADK-2026-0442.pdf")
            export_path = Path(attachment["export_path"])
            self.assertTrue(export_path.exists())
            self.assertEqual(attachment["sha256"], "cae33c07123664738d8a123c205b7c8530d6908b8d30afdc1f0ebda9c50f9584")
            self.assertTrue((Path(td) / "email_analyst_handoff.md").exists())


if __name__ == "__main__":
    unittest.main()

import json
import tempfile
import unittest
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.cloud_forensics import scan_cloud_dataset
from macdfir_sidecar.azure_activity_forensics import looks_like_azure_activity_file

CTF_FIXTURE = Path("/tmp/public-forensic-corpus/git/depalmar__ai_for_the_win/ctf-challenges/advanced/challenge-03/challenge/azure_activity.json")
MES_FIXTURE = Path("/tmp/public-forensic-corpus/git/hasamba__DFIR-Companion/companion/tests/fixtures/cloudCompat/mes-4.1.0/ActivityLog.json")
LOG_ANALYTICS_FIXTURE = Path("/tmp/public-forensic-corpus/git/hasamba__DFIR-Companion/companion/tests/fixtures/cloudCompat/log-analytics/AzureActivity.json")


class AzureActivityForensicsTests(unittest.TestCase):
    def scan_rows(self, fixture):
        with tempfile.TemporaryDirectory() as td:
            scan_cloud_dataset(fixture, Path(td))
            return [json.loads(line) for line in (Path(td) / "cloud_forensics.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]

    def test_public_ctf_persistence_chain_and_base64_flag_lead(self):
        if not CTF_FIXTURE.exists():
            self.skipTest("public Azure CTF fixture unavailable")
        rows = self.scan_rows(CTF_FIXTURE)
        creation = next(row for row in rows if row["kind"] == "azure_user_creation")
        self.assertEqual(creation["caller"], "azure-automation@company.onmicrosoft.com")
        self.assertIn("FLAG{CLOUD_HOPPER}", creation["base64_decodes"])
        access = next(row for row in rows if row["kind"] == "azure_storage_key_list")
        self.assertEqual(access["caller"], "svc-backup@company.onmicrosoft.com")
        chain = next(row for row in rows if row["kind"] == "azure_privilege_persistence_chain")
        self.assertIn("svc-backup@company.onmicrosoft.com", chain["created_principals"])
        self.assertEqual(chain["severity"], "critical")
        self.assertIn("not proof", chain["manual_next_step"])

    def test_mes_and_log_analytics_formats_detect_run_command(self):
        for fixture in (MES_FIXTURE, LOG_ANALYTICS_FIXTURE):
            if not fixture.exists():
                self.skipTest("public Azure format fixture unavailable")
            self.assertTrue(looks_like_azure_activity_file(fixture))
            rows = self.scan_rows(fixture)
            run = next(row for row in rows if row["kind"] == "azure_vm_run_command")
            self.assertIn("virtualmachines/runcommand", run["operation"].lower())
            self.assertEqual(run["caller_ip"], "203.0.113.30")
        rows = self.scan_rows(MES_FIXTURE)
        role = next(row for row in rows if row["kind"] == "azure_role_assignment_written")
        self.assertIn("roleAssignments/write", role["operation"])


if __name__ == "__main__":
    unittest.main()

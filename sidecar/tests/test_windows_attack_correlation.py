import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

FIXTURE = Path("/tmp/public-forensic-corpus/git/xelisme-CTF__2026-LKSP-Bangka-Belitung/SoC/Security.evtx")
WORKER = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "windows_worker.py"
WINDOWS_PYTHON = Path("/home/ubuntu/.macdfir/toolchain/venvs/windows-artifacts/bin/python")


@unittest.skipUnless(FIXTURE.exists() and WINDOWS_PYTHON.exists(), "LKSP Security.evtx fixture or Windows toolchain unavailable")
class WindowsAttackCorrelationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        input_dir = root / "input"
        input_dir.mkdir()
        shutil.copy2(FIXTURE, input_dir / "Security.evtx")
        cls.output = root / "out"
        subprocess.run([str(WINDOWS_PYTHON), str(WORKER), str(input_dir), str(cls.output), "100000"], check=True, capture_output=True, timeout=180)
        cls.rows = [json.loads(line) for line in (cls.output / "windows_attack_correlation.jsonl").read_text().splitlines() if line.strip()]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_account_creation_answer_candidate_is_exact(self):
        matches = [row for row in self.rows if row.get("kind") == "windows_account_creation" and row.get("target_user") == "daya.aili"]
        self.assertEqual(len(matches), 1)
        row = matches[0]
        self.assertEqual(row["answer_candidate"], "setiabudi\\administrator_4720")
        self.assertEqual(row["actor_principal"], "setiabudi\\Administrator")
        self.assertEqual(row["target_principal"], "setiabudi\\daya.aili")
        self.assertEqual(row["event_record_id"], 2585)

    def test_dcsync_burst_is_correlated_to_source_logon(self):
        matches = [row for row in self.rows if row.get("kind") == "windows_dcsync_attack_correlation" and row.get("subject_user") == "aldi.usim"]
        self.assertEqual(len(matches), 1)
        row = matches[0]
        self.assertEqual(row["severity"], "critical")
        self.assertEqual(row["replication_event_count"], 81)
        self.assertIn("DS-Replication-Get-Changes-All", row["replication_rights"])
        self.assertEqual(row["attacker_ip"], "192.168.100.157")
        self.assertEqual(row["attack_start_competition_format"], "05/07/2025-09:20:43")
        self.assertEqual(row["sam_account_name_lowercase"], "aldi.usim")
        self.assertIn("legitimate IP", row["manual_next_step"])

    def test_machine_replication_noise_is_not_critical_and_handoff_exists(self):
        machine_rows = [row for row in self.rows if row.get("kind") == "windows_dcsync_attack_correlation" and str(row.get("subject_user", "")).endswith("$") and row.get("replication_event_count", 0) < 10]
        self.assertTrue(machine_rows)
        self.assertTrue(all(row.get("severity") == "medium" for row in machine_rows))
        self.assertTrue((self.output / "windows_attack_correlation_analyst_handoff.md").exists())
        self.assertTrue((self.output / "windows_attack_correlation_analyst_handoff.json").exists())


if __name__ == "__main__":
    unittest.main()

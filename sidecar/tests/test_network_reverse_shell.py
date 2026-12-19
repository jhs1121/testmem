import json
import subprocess
import tempfile
import unittest
from pathlib import Path

FIXTURE = Path("/tmp/public-forensic-corpus/git/ark-sys__ctf/tryHackMe/exploit/overpass2/overpass2.pcapng")
WORKER = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "network_worker.py"
NETWORK_PYTHON = Path("/home/ubuntu/.macdfir/toolchain/venvs/network-tools/bin/python")


@unittest.skipUnless(FIXTURE.exists() and NETWORK_PYTHON.exists(), "Overpass2 fixture or network toolchain unavailable")
class NetworkReverseShellTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        subprocess.run([str(NETWORK_PYTHON), str(WORKER), str(FIXTURE), cls.tmp.name], check=True, capture_output=True, timeout=180)
        cls.output = Path(cls.tmp.name)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_reverse_shell_commands_and_shell_context_are_correlated(self):
        rows = [json.loads(line) for line in (self.output / "network_reverse_shell_sessions.jsonl").read_text().splitlines() if line.strip()]
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["attacker_endpoint"], "192.168.170.145:4242")
        self.assertEqual(row["victim_endpoint"], "192.168.170.159:57680")
        self.assertEqual(row["shell_user_evidence"], "uid=33(www-data)")
        self.assertEqual(row["shell_prompt_user"], "www-data")
        self.assertEqual(row["shell_prompt_host"], "overpass-production")
        self.assertEqual(row["shell_command_count"], 14)
        self.assertIn("sudo cat /etc/shadow", row["shell_commands"])
        self.assertIn("git clone https://github.com/NinjaJc01/ssh-backdoor", row["shell_commands"])
        self.assertTrue(row["tty_upgrade_seen"])
        self.assertEqual(row["password_like_input_count"], 2)
        self.assertNotIn("whenevernoteartinstant", "\n".join(row["shell_commands"]))

    def test_single_direction_separated_transcript_is_exported(self):
        rows = [json.loads(line) for line in (self.output / "network_decoded_payloads.jsonl").read_text().splitlines() if line.strip()]
        transcripts = [row for row in rows if row.get("kind") == "reverse_shell_transcript"]
        self.assertEqual(len(transcripts), 1)
        exported = Path(transcripts[0]["exported_path"])
        text = exported.read_text(encoding="utf-8", errors="replace")
        self.assertIn("reverse-shell input direction", text)
        self.assertIn("reverse-shell output direction", text)
        self.assertIn("sudo cat /etc/shadow", text)
        self.assertIn("/bin/sh: 0: can't access tty", text)
        indicators = [json.loads(line) for line in (self.output / "network_attack_indicators.jsonl").read_text().splitlines() if line.strip()]
        self.assertTrue(any(row.get("type") == "plaintext_reverse_shell_session" and row.get("severity") == "critical" for row in indicators))


if __name__ == "__main__":
    unittest.main()

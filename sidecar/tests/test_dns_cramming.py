import base64
import json
import subprocess
import tempfile
import unittest
from pathlib import Path


FIXTURE = Path("/tmp/public-forensic-corpus/git/BarSides__TRISS_CTF_2026/Forensics/Advanced 2/files/ZmxhZy50eHQg.pcap")
WORKER = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "network_worker.py"
NETWORK_PYTHON = Path("/home/ubuntu/.macdfir/toolchain/venvs/network-tools/bin/python")


@unittest.skipUnless(FIXTURE.exists() and NETWORK_PYTHON.exists(), "TRISS cramming fixture or network toolchain unavailable")
class DnsCrammingTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        subprocess.run([str(NETWORK_PYTHON), str(WORKER), str(FIXTURE), cls.tmp.name], check=True, capture_output=True, timeout=120)
        rows = []
        decoded_path = Path(cls.tmp.name) / "network_decoded_payloads.jsonl"
        if decoded_path.exists():
            rows = [json.loads(line) for line in decoded_path.read_text().splitlines() if line.strip()]
        cls.rows = rows

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_a_record_script_is_deframed(self):
        row = next(item for item in self.rows if item.get("kind") == "dns_a_record_cramming")
        self.assertIn("_DnsInit.bat@echo off", row["decoded_preview"])
        self.assertIn("%computername%", row["decoded_preview"])
        self.assertNotIn("$%^!", row["decoded_preview"])
        self.assertIn("strip-$%^!", row["transforms"])

    def test_chained_cname_script_is_recovered(self):
        row = next(item for item in self.rows if item.get("kind") == "dns_cname_hex_cramming")
        self.assertIn("_GetFlag.bat@echo off", row["decoded_preview"])
        self.assertIn("certutil -f -encode", row["decoded_preview"])
        self.assertIn("WScript.Arguments(0)", row["decoded_preview"])
        self.assertGreaterEqual(row["fragment_count"], 8)

    def test_alma_hex_to_base64_ciphertext_chain_is_preserved(self):
        alma_rows = [item for item in self.rows if item.get("kind") == "alma_dns_exfiltration" and item.get("filename") == "_GetFlag"]
        self.assertGreaterEqual(len(alma_rows), 2)
        hex_stage = next(item for item in alma_rows if item.get("encoding") == "hex")
        self.assertEqual(hex_stage["fragment_count"], 4)
        self.assertIn("repeating-key-XOR manual cryptanalysis", hex_stage["manual_next_step"])
        final_stage = next((item for item in alma_rows if item.get("transforms", "").endswith("/base64")), None)
        self.assertIsNotNone(final_stage)
        self.assertEqual(final_stage["decoded_sha256"], __import__("hashlib").sha256(base64.b64decode(hex_stage["decoded_preview"].strip())).hexdigest())

    def test_repeating_xor_plaintext_is_recovered_without_embedding_solution(self):
        row = next(item for item in self.rows if item.get("kind") == "dns_repeating_xor_plaintext")
        self.assertRegex(row["decoded_preview"], r"^BarSides\{[^}\r\n]+\}$")
        self.assertEqual(row["xor_key_length"], 13)
        self.assertGreater(row["xor_language_score"], 20)
        self.assertIn("repeating-xor-crib", row["transforms"])


if __name__ == "__main__":
    unittest.main()

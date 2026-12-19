import json
import subprocess
import tempfile
import unittest
from pathlib import Path

FIXTURE = Path("/tmp/public-forensic-corpus/git/ark-sys__ctf/rootme/forensic/ch12forensic/ch12.pcap")
WORKER = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "network_worker.py"
NETWORK_PYTHON = Path("/home/ubuntu/.macdfir/toolchain/venvs/network-tools/bin/python")


@unittest.skipUnless(FIXTURE.exists() and NETWORK_PYTHON.exists(), "Root-me ch12 fixture or network toolchain unavailable")
class GppCpasswordTest(unittest.TestCase):
    def test_unpadded_cpassword_values_decrypt_with_user_correlation(self):
        with tempfile.TemporaryDirectory() as td:
            subprocess.run([str(NETWORK_PYTHON), str(WORKER), str(FIXTURE), td], check=True, capture_output=True, timeout=120)
            rows = [json.loads(line) for line in (Path(td) / "network_decoded_payloads.jsonl").read_text().splitlines() if line.strip()]
            plaintext_rows = [row for row in rows if row.get("kind") == "gpp_cpassword_plaintext"]
            by_user = {row.get("username"): row.get("decoded_preview") for row in plaintext_rows}
            self.assertEqual(by_user.get("Helpdesk"), "R00tm333")
            self.assertEqual(by_user.get("Administrateur"), "TuM@sTrouv3")
            self.assertEqual(len(plaintext_rows), 2)
            indicators = [json.loads(line) for line in (Path(td) / "network_attack_indicators.jsonl").read_text().splitlines() if line.strip()]
            self.assertEqual(sum(1 for row in indicators if row.get("type") == "gpp_cpassword_decrypted"), 2)


if __name__ == "__main__":
    unittest.main()

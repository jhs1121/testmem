import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

NETWORK_PYTHON = Path("/home/ubuntu/.macdfir/toolchain/venvs/network-tools/bin/python")
FIXTURE = Path("/tmp/public-forensic-corpus/git/aymanbenayad__MCSC2026-CTF/forensics/Robal/capture.pcapng")
WORKER = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "network_worker.py"


@unittest.skipUnless(FIXTURE.exists() and NETWORK_PYTHON.exists(), "MCSC Robal fixture or network toolchain unavailable")
class HttpQueryXorExfilTest(unittest.TestCase):
    def test_robal_chunked_http_xor_exfil_records_are_recovered(self):
        with tempfile.TemporaryDirectory() as td:
            output = Path(td)
            completed = subprocess.run(
                [str(NETWORK_PYTHON), str(WORKER), str(FIXTURE), str(output)],
                cwd=str(WORKER.parent),
                capture_output=True,
                timeout=180,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr.decode("utf-8", "replace")[-2000:])
            rows = [json.loads(line) for line in (output / "network_http_query_xor_exfil.jsonl").read_text().splitlines() if line.strip()]
            self.assertEqual(len(rows), 1)
            row = rows[0]
            self.assertEqual(row["status"], "repeating_xor_structured_plaintext_validated")
            self.assertEqual(row["chunk_count"], 564)
            self.assertEqual(row["ciphertext_size"], 30447)
            self.assertEqual(row["xor_key_length"], 24)
            self.assertEqual(row["record_count"], 60)
            self.assertEqual(row["valid_record_count"], 60)
            self.assertIn("Work.keyy", row["record_names"])
            decoded_rows = [json.loads(line) for line in (output / "network_decoded_payloads.jsonl").read_text().splitlines() if line.strip()]
            files = [item for item in decoded_rows if item.get("kind") == "http_query_xor_exfiltrated_file"]
            self.assertEqual(len(files), 62)
            self.assertTrue(all(item.get("exported_path") for item in files))
            token_rows = [item for item in files if item.get("name") == "Work.keyy"]
            self.assertTrue(token_rows)
            token_text = Path(token_rows[0]["exported_path"]).read_text(encoding="utf-8", errors="replace")
            self.assertTrue(token_text.startswith("github_pat_"))
            handoff = (output / "network_analyst_handoff.md").read_text(encoding="utf-8", errors="replace")
            self.assertIn("http_query_xor_exfiltrated_file", handoff)
            self.assertIn("record-split/base64-decode", handoff)


if __name__ == "__main__":
    unittest.main()

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.memory_secret_leads import analyze_memory_secret_leads

SECRET = "mysuper*s4F3pwd78224DB"


class MemorySecretLeadsTest(unittest.TestCase):
    def test_keepass_openssl_contexts_and_masked_password_candidate(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            image = root / "mem.dmp"
            prefix = b"A" * 4096
            payload = (
                b"Recovery file for password manager Database.kdbx\x00"
                b"openssl aes-256-cbc pbkdf2 2048 iterations\x00"
                + SECRET.encode()
                + b"\x00Thunderbird MIME-Version multipart/mixed\x00"
            )
            image.write_bytes(prefix + payload)
            out = root / "out"
            result = analyze_memory_secret_leads(image, out)
            self.assertEqual(result["status"], "completed")
            rows = [json.loads(line) for line in (out / "memory_secret_leads.jsonl").open(encoding="utf-8")]
            kinds = {row["kind"] for row in rows}
            self.assertIn("openssl_enc_hint", kinds)
            self.assertIn("password_manager_context", kinds)
            self.assertIn("memory_password_shape_candidate", kinds)
            serialized = json.dumps(rows)
            self.assertNotIn(SECRET, serialized)
            candidate = next(row for row in rows if row["kind"] == "memory_password_shape_candidate")
            self.assertEqual(candidate["candidate_length"], len(SECRET))
            self.assertIn("original evidence image", candidate["manual_next_step"])
            offsets = [row["offset"] for row in rows]
            self.assertTrue(all(value >= 4096 for value in offsets))


if __name__ == "__main__":
    unittest.main()

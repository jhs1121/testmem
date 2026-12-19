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



    def test_sliver_session_key_pattern_is_masked_and_controlled(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            key = bytes(range(32))
            image = root / "mem.dmp"
            image.write_bytes(b"A" * 4096 + b"\x00\x00" + key + b"abc\x00\xc0\x00" + b"Z" * 100)
            out = root / "out"
            result = analyze_memory_secret_leads(image, out)
            rows = [json.loads(line) for line in (out / "memory_secret_leads.jsonl").open(encoding="utf-8")]
            row = next(item for item in rows if item["kind"] == "sliver_session_key_candidate")
            self.assertEqual(row["offset"], 4098)
            self.assertNotIn(key.hex(), json.dumps(rows))
            controlled = Path(result["sliver_controlled_keys_path"])
            self.assertTrue(controlled.exists())
            self.assertEqual(oct(controlled.stat().st_mode & 0o777), "0o600")
            entries = json.loads(controlled.read_text(encoding="utf-8"))
            self.assertEqual(entries[0]["key_hex"], key.hex())
            self.assertEqual(entries[0]["offset"], 4098)

    def test_gmsa_blob_is_recovered_with_controlled_secret_export(self):
        import struct
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            password = "Em3rg3ncyPa$$2026"
            current = password.encode("utf-16-le") + b"\x00\x00"
            current_offset = 16
            query_offset = current_offset + len(current)
            unchanged_offset = query_offset + 8
            length = unchanged_offset + 8
            blob = struct.pack("<HHLHHHH", 1, 0, length, current_offset, 0, query_offset, unchanged_offset) + current + b"\x00" * 16
            image = root / "mem.dmp"
            image.write_bytes(b"A" * 4096 + blob)
            out = root / "out"
            result = analyze_memory_secret_leads(image, out)
            rows = [json.loads(line) for line in (out / "memory_secret_leads.jsonl").open(encoding="utf-8")]
            row = next(item for item in rows if item["kind"] == "gmsa_managed_password_blob")
            self.assertEqual(row["offset"], 4096)
            self.assertNotIn(password, json.dumps(rows))
            controlled = Path(result["controlled_secrets_path"])
            self.assertTrue(controlled.exists())
            self.assertIn(password, controlled.read_text(encoding="utf-8"))
            self.assertIn("fbeb47c9c100020d3b9ebaf1ce839fb3", controlled.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

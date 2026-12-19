import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.age_forensics import decrypt_age_bytes
from macdfir_sidecar.db import create_case
from macdfir_sidecar.encrypted_containers import decrypt_container
from macdfir_sidecar.evidence import detect_evidence_type, import_evidence

PASSPHRASE_AGE_B64 = "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IHNjcnlwdCBHeUZhUlNjYzk2MURYUUprNW0wQ3dRIDE5CmI0NG03RkJIWitaOXNRL3JDQWZob1BabEpQUkx6amFKR2Y0NWxiVzZVQXMKLS0tIGZjeFZBQ3R1SnlHL2IyME5TSzB5VEt6d255NFYyV3M5WVk2Z3F3UXZBUlUKT4+5MR13iOpIxqlNDVAeXsNS4hjYxCtUJyHznjMHrUfX0/R37/MLpRJOiFO2FGI0EdhN3MivRQ1Za3M8y2sw7rW2"
X25519_AGE_B64 = "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSB0aURqMFJybWUzU3g4R0tEOU44R3gzTGQwdldhcUZqZlRRcDBweEUwVFhJCkFrNHpEOTB2TDk3ZExMRC9ZVW5DNTVTbUJKNzYyU0UvZGpDeERqakJ4QTgKLT4gZidFdVVeLWdyZWFzZSBvVV1gIGcqY2gsCkpCQk1ES0hjVjBxOVpkL2JlYTJheUN5OE13MlU2SjJ4eGpBVXF5L1VvYThNZlFNZ2RPSjlTdlJTd3YwCi0tLSA3aVBYMlpCOFgzMnM2TW1JRTZFTCtiNXNDQlRwUHJGU3hZZTdsT20xWEJ3ClYye9xx3zYBJ+9wcjj9IWkdhErD2aIVSRQBooJVvhlKxj5k28Zus5fuDFgcF1k6Y2EEveREgm6jNk+lxFMZ/IFepA=="
X25519_IDENTITY = "AGE-SECRET-KEY-1344585N4N74HTMCQCDCE9J5687X0DQL2TKRESW5QESHM8QCGHU9QHQ35GJ"
EXPECTED = b"flag{age_authenticated_plaintext}\n"


class AgeForensicsTest(unittest.TestCase):
    def test_scrypt_passphrase_age_file_decrypts_with_authentication(self):
        plaintext, metadata = decrypt_age_bytes(base64.b64decode(PASSPHRASE_AGE_B64), passphrase="correct-horse-battery-staple")
        self.assertEqual(plaintext, EXPECTED)
        self.assertEqual(metadata["recipient"]["recipient_type"], "scrypt")
        self.assertTrue(metadata["header_mac_verified"])

    def test_x25519_identity_decrypts_and_ignores_grease_stanza(self):
        plaintext, metadata = decrypt_age_bytes(base64.b64decode(X25519_AGE_B64), identity=X25519_IDENTITY)
        self.assertEqual(plaintext, EXPECTED)
        self.assertEqual(metadata["recipient"]["recipient_type"], "X25519")

    def test_age_file_detected_and_decrypt_container_exports_authenticated_plaintext(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            encrypted = root / "flag.age"
            encrypted.write_bytes(base64.b64decode(PASSPHRASE_AGE_B64))
            evidence_type, _ = detect_evidence_type(encrypted)
            self.assertEqual(evidence_type, "encrypted_container")
            case = root / "case"
            create_case(case, "age")
            evidence = import_evidence(str(case), str(encrypted), "age")
            result = decrypt_container(str(case), evidence["id"], "correct-horse-battery-staple", recursive=False)
            self.assertEqual(result["status"], "completed")
            self.assertEqual(result["container_kind"], "age-v1")
            self.assertIn("header HMAC", result["authentication"])
            rows_path = root / "case" / "artifacts" / f"job_{result['job_id']}" / "age_forensics.jsonl"
            row = json.loads(rows_path.read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual(row["plaintext_preview"].strip(), "flag{age_authenticated_plaintext}")
            self.assertNotIn("correct-horse", json.dumps(row))
            self.assertIn("per-chunk ChaCha20-Poly1305", row["manual_next_step"])


if __name__ == "__main__":
    unittest.main()

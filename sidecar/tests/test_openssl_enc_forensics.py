import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import create_case
from macdfir_sidecar.encrypted_containers import decrypt_container
from macdfir_sidecar.evidence import detect_evidence_type, import_evidence
from macdfir_sidecar.openssl_enc_forensics import decrypt_openssl_enc_blob, decrypt_openssl_enc_legacy_blob

PASSWORD = "mysuper*s4F3pwd78224DB"
EXPECTED = b"PDFPASSWORD satellitespwd4ISSc&c\n"


class OpensslEncForensicsTest(unittest.TestCase):
    def encrypt_fixture(self, plain: Path, encrypted: Path) -> None:
        result = subprocess.run(
            ["openssl", "enc", "-aes-256-cbc", "-md", "sha256", "-pbkdf2", "-iter", "2048", "-in", str(plain), "-out", str(encrypted), "-pass", "stdin"],
            input=PASSWORD + "\n",
            text=True,
            capture_output=True,
        )
        if result.returncode != 0:
            self.skipTest("openssl CLI unavailable or lacks pbkdf2")

    def test_openssl_pbkdf2_blob_decrypts_with_padding_validation(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plain = root / "plain.txt"
            encrypted = root / "savecipher.pdf"
            plain.write_bytes(EXPECTED)
            self.encrypt_fixture(plain, encrypted)
            plaintext, metadata = decrypt_openssl_enc_blob(encrypted.read_bytes(), PASSWORD, iterations=2048)
            self.assertEqual(plaintext, EXPECTED)
            self.assertEqual(metadata["kdf"], "PBKDF2-HMAC-SHA256-2048")
            self.assertTrue(metadata["padding_validated"])

    def test_decrypt_container_integration_imports_plaintext_without_secret(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plain = root / "plain.txt"
            encrypted = root / "savecipher.pdf"
            plain.write_bytes(EXPECTED)
            self.encrypt_fixture(plain, encrypted)
            evidence_type, _ = detect_evidence_type(encrypted)
            self.assertEqual(evidence_type, "encrypted_container")
            case = root / "case"
            create_case(case, "openssl")
            evidence = import_evidence(str(case), str(encrypted), "openssl")
            result = decrypt_container(str(case), evidence["id"], PASSWORD, recursive=False)
            self.assertEqual(result["status"], "completed")
            self.assertEqual(result["container_kind"], "openssl-enc")
            rows_path = root / "case" / "artifacts" / f"job_{result['job_id']}" / "openssl_enc_forensics.jsonl"
            row = json.loads(rows_path.read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual(row["plaintext_preview"].strip(), "PDFPASSWORD satellitespwd4ISSc&c")
            self.assertNotIn("mysuper", json.dumps(row))
            self.assertIn("not a full modern AEAD proof", row["manual_next_step"])

    def test_openssl_legacy_evp_bytes_to_key_decrypts_with_padding_validation(self):
        ciphertext = b"U2FsdGVkX19ZjF9+BEQe8OtPJ3D5JqGuSUgahDS+gJ8BtqwHl6goysY7t/JSld8tlxkd6T4vQS9yMbOxctXafQ=="
        plaintext, metadata = decrypt_openssl_enc_legacy_blob(ciphertext, "Omar", digest="md5")
        self.assertEqual(plaintext, b"flag{1ts_4ll_1n_th3_g4m3_th0ugh_r1ght??}")
        self.assertEqual(metadata["kdf"], "legacy-EVP_BytesToKey-MD5")
        self.assertTrue(metadata["padding_validated"])

    def test_decrypt_container_falls_back_to_legacy_openssl(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            encrypted = root / "flag.openssl.b64"
            encrypted.write_bytes(b"U2FsdGVkX19ZjF9+BEQe8OtPJ3D5JqGuSUgahDS+gJ8BtqwHl6goysY7t/JSld8tlxkd6T4vQS9yMbOxctXafQ==")
            case = root / "case"
            create_case(case, "openssl-legacy")
            evidence = import_evidence(str(case), str(encrypted), "openssl")
            result = decrypt_container(str(case), evidence["id"], "Omar", recursive=False)
            self.assertEqual(result["status"], "completed")
            rows_path = root / "case" / "artifacts" / f"job_{result['job_id']}" / "openssl_enc_forensics.jsonl"
            row = json.loads(rows_path.read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual(row["plaintext_preview"], "flag{1ts_4ll_1n_th3_g4m3_th0ugh_r1ght??}")
            self.assertEqual(row["kdf"], "legacy-EVP_BytesToKey-MD5")



if __name__ == "__main__":
    unittest.main()

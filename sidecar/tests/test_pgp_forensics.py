import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import create_case
from macdfir_sidecar.encrypted_containers import decrypt_container
from macdfir_sidecar.evidence import detect_evidence_type, import_evidence
from macdfir_sidecar.pgp_forensics import analyze_pgp_encrypted_file

EXPECTED = b"PK payload flag{pgp_test}\n"


class PgpForensicsTest(unittest.TestCase):
    def make_fixture(self, root: Path) -> tuple[Path, Path]:
        gpg = shutil.which("gpg")
        if not gpg:
            self.skipTest("gpg unavailable")
        home = root / "gpghome"
        home.mkdir(mode=0o700)
        config = root / "keyconf"
        config.write_text("Key-Type: RSA\nKey-Length: 2048\nName-Real: Test Forensic\nName-Email: test@example.com\nExpire-Date: 0\n%no-protection\n%commit\n", encoding="utf-8")
        env = {"GNUPGHOME": str(home)}
        proc = subprocess.run([gpg, "--batch", "--generate-key", str(config)], capture_output=True, text=True, env=env, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        plain = root / "plain.txt"
        encrypted = root / "design.docx.gpg"
        plain.write_bytes(EXPECTED)
        proc = subprocess.run([gpg, "--batch", "--yes", "-r", "test@example.com", "-o", str(encrypted), "-e", str(plain)], capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        private = root / "private.asc"
        proc = subprocess.run([gpg, "--batch", "--armor", "--export-secret-keys", "test@example.com"], capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        private.write_text(proc.stdout, encoding="utf-8")
        return encrypted, private

    def test_pgp_decrypts_with_sibling_private_key(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            encrypted, _ = self.make_fixture(root)
            result = analyze_pgp_encrypted_file(encrypted, root / "out")
            self.assertEqual(result["status"], "decrypted")
            self.assertEqual(Path(result["output_path"]).read_bytes(), EXPECTED)
            self.assertTrue(result["key_id_evidence"])
            self.assertNotIn("correct horse battery staple", json.dumps(result).lower())

    def test_pgp_metadata_only_handoff_without_key(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            encrypted, private = self.make_fixture(root)
            private.unlink()
            result = analyze_pgp_encrypted_file(encrypted, root / "out")
            self.assertEqual(result["status"], "secret-key-unavailable")
            self.assertTrue(result["key_id_evidence"])
            self.assertTrue(Path(result["handoff_path"]).exists())

    def test_decrypt_container_integration_imports_plaintext(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            encrypted, _ = self.make_fixture(root)
            evidence_type, _ = detect_evidence_type(encrypted)
            self.assertEqual(evidence_type, "encrypted_container")
            case = root / "case"
            create_case(case, "pgp")
            evidence = import_evidence(str(case), str(encrypted), "pgp")
            result = decrypt_container(str(case), evidence["id"], "", recursive=False)
            self.assertEqual(result["status"], "completed")
            self.assertEqual(result["container_kind"], "openpgp-message")
            self.assertEqual(result["pgp_status"], "decrypted")
            self.assertTrue(result["child_evidence_id"])


if __name__ == "__main__":
    unittest.main()

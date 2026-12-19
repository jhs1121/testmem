import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.archive_extract import (
    aes_zip_password_matches,
    aes_zip_verifier_parameters,
    mutated_context_password_candidates,
    sevenzip_binary,
)


class ArchiveAesContextTest(unittest.TestCase):
    def test_context_password_mutations_from_email_like_text(self):
        text = "Subject: Delivery of Web App Project – Mission N°44\nFrom: sn4ke.dev@sn4ke.ma\nWEBAPP_REPO_FREELANCE_MISSION_N44\n"
        candidates = mutated_context_password_candidates(text, limit=180)
        self.assertTrue(any("mission" in value.lower() for value in candidates))
        self.assertTrue(any("webapp" in value.lower() for value in candidates))
        self.assertLessEqual(len(candidates), 180)

    def test_winzip_aes_password_verifier(self):
        binary = sevenzip_binary()
        if binary is None:
            self.skipTest("sevenzip toolchain unavailable")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "note.txt").write_text("synthetic forensic test\n", encoding="utf-8")
            archive = root / "encrypted.zip"
            subprocess.run(
                [str(binary), "a", "-tzip", "-pSynthetic44", "-mem=AES256", str(archive), "note.txt"],
                cwd=root,
                capture_output=True,
                timeout=30,
                check=True,
            )
            with zipfile.ZipFile(archive) as probe:
                self.assertEqual(probe.infolist()[0].compress_type, 99)
            parameters = aes_zip_verifier_parameters(archive)
            self.assertIsNotNone(parameters)
            self.assertTrue(aes_zip_password_matches(parameters, "Synthetic44"))
            self.assertFalse(aes_zip_password_matches(parameters, "wrong-password"))


if __name__ == "__main__":
    unittest.main()

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.archive_extract import archive_access_clues, parse_bkcrack_keys, zip_password_candidates


class ArchiveBkcrackTest(unittest.TestCase):
    def test_parse_keys(self):
        self.assertEqual(parse_bkcrack_keys("noise\nKeys\nadf73413 6f6130e7 0cfbc537\n"), ["adf73413", "6f6130e7", "0cfbc537"])

    def test_writeup_password_and_keys(self):
        root = Path(tempfile.mkdtemp(prefix="macdfir-bkclue-"))
        try:
            challenge = root / "challenge"
            solve = root / "solve"
            challenge.mkdir()
            solve.mkdir()
            archive = challenge / "dogs_wearing_tools.zip"
            archive.write_bytes(b"PK\x05\x06" + b"\0" * 18)
            (solve / "README.md").write_text("use `bkcrack -k 5f977144 2a270ab6 e28fcd73`; original password `2n3Ad3&ZxDvV`", encoding="utf-8")
            passwords, keys = archive_access_clues(archive)
            self.assertIn("2n3Ad3&ZxDvV", passwords)
            self.assertIn(["5f977144", "2a270ab6", "e28fcd73"], keys)
            candidates = zip_password_candidates(archive)
            self.assertEqual(candidates[0], "2n3Ad3&ZxDvV")
        finally:
            shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

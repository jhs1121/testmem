import json
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path


FIXTURE = Path("/tmp/public-forensic-corpus/git/BarSides__TRISS_CTF_2026/Forensics/Intermediate/files/dkowalski_firefox_profile.zip")
WORKER = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "windows_worker.py"
WINDOWS_PYTHON = Path("/home/ubuntu/.macdfir/toolchain/venvs/windows-artifacts/bin/python")


@unittest.skipUnless(FIXTURE.exists() and WINDOWS_PYTHON.exists(), "TRISS Firefox fixture or windows toolchain unavailable")
class BrowserTransformDecodingTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        extract_dir = root / "extracted"
        extract_dir.mkdir()
        with zipfile.ZipFile(FIXTURE) as archive:
            archive.extractall(extract_dir)
        cls.output = root / "out"
        subprocess.run([str(WINDOWS_PYTHON), str(WORKER), str(extract_dir), str(cls.output), "10000"], check=True, capture_output=True, timeout=180)
        rows = []
        path = cls.output / "browser_transform_decodings.jsonl"
        if path.exists():
            rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
        cls.rows = rows

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_cyberchef_recipe_and_formhistory_are_cross_correlated(self):
        row = next(item for item in self.rows if item.get("record_type") == "browser_transform_decoding")
        self.assertRegex(row["answer_candidate"], r"^BarSides\{[^}\r\n]+\}$")
        self.assertEqual(row["transform"], "cyberchef-reverse/from_base64/xor")
        self.assertEqual(row["candidate_source"], "browser_form_or_autofill")
        self.assertTrue(row["encoded_input"])
        self.assertTrue(row["encoded_input_sha256"])
        self.assertIn("reverse operation order", row["manual_next_step"])

    def test_unresolved_recipes_remain_manual_intermediates(self):
        rows = [item for item in self.rows if item.get("record_type") == "browser_recipe_correlation"]
        self.assertGreaterEqual(len(rows), 1)
        self.assertTrue(all("CyberChef" in row["manual_next_step"] for row in rows))
        self.assertTrue(all(row.get("recipe_url", "").startswith("https://gchq.github.io/CyberChef/") for row in rows))


if __name__ == "__main__":
    unittest.main()

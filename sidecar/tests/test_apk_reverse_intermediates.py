import json
import subprocess
import tempfile
import unittest
from pathlib import Path


CORPUS = Path("/tmp/public-forensic-corpus/git/BarSides__TRISS_CTF_2026/Mobile")
INTERMEDIATE_APK = CORPUS / "Intermediate/files/pothole_patrol.apk"
ADVANCED_APK = CORPUS / "Advanced/files/ride_all_day.apk"
WORKER = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "apk_worker.py"
APK_PYTHON = Path("/home/ubuntu/.macdfir/toolchain/venvs/apk-python/bin/python")


@unittest.skipUnless(INTERMEDIATE_APK.exists() and ADVANCED_APK.exists() and APK_PYTHON.exists(), "TRISS APK fixtures or apk toolchain unavailable")
class ApkReverseIntermediatesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.output = Path(cls.tmp.name) / "apk_results.json"
        subprocess.run([str(APK_PYTHON), str(WORKER), str(cls.output), str(INTERMEDIATE_APK), str(ADVANCED_APK)], check=True, capture_output=True, timeout=180)
        cls.data = json.loads(cls.output.read_text(encoding="utf-8"))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def rows_for(self, path: Path):
        return self.data["files"][str(path)]

    def test_runtime_assembled_xor_flag_is_recovered_with_provenance(self):
        rows = self.rows_for(INTERMEDIATE_APK)["interesting_strings"]
        row = next(item for item in rows if item.get("transform") == "dex-fill-array/repeating-xor-key")
        self.assertRegex(row["decoded_value"], r"^BarSides\{[^}\r\n]+\}$")
        self.assertEqual(row["array_length"], 38)
        self.assertEqual(len(row["xor_key_material"]), 15)
        self.assertTrue(row["array_hex"])
        self.assertTrue(Path(row["disassembly_file"]).exists())

    def test_native_library_exports_preserve_manual_reverse_intermediates(self):
        rows = self.rows_for(ADVANCED_APK)["native_intermediates"]
        self.assertEqual(len(rows), 2)
        for row in rows:
            self.assertTrue(Path(row["exported_library"]).exists())
            self.assertTrue(Path(row["rodata_hex_file"]).exists())
            self.assertTrue(Path(row["rodata_strings_file"]).exists())
            self.assertIn(".rodata", row["section_names"])
            self.assertGreaterEqual(len(row["ascii_key_candidates"]), 1)
            self.assertGreaterEqual(len(row["entropy_windows"]), 1)
            self.assertIn("Ghidra/rizin", row["manual_next_step"])


if __name__ == "__main__":
    unittest.main()

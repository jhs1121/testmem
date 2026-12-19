import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.mft_slack_forensics import parse_mft_slack_file

MFT = Path("/tmp/macdfir-mvs-vhdx/case/artifacts/job_3/filesystem-tree/$MFT")


class MftSlackForensicsTests(unittest.TestCase):
    def test_mvs_mft_slack_reconstructs_fragmented_url(self):
        if not MFT.exists():
            self.skipTest("public MVS extracted $MFT fixture unavailable")
        with tempfile.TemporaryDirectory() as temp:
            rows, error = parse_mft_slack_file(MFT, Path(temp))
        self.assertFalse(error)
        row = next((item for item in rows if item.get("record_number") == 33), None)
        self.assertIsNotNone(row)
        self.assertEqual(row["file_name"], "readme.txt")
        self.assertEqual(row["slack_size_bytes"], 564)
        self.assertIn("readme.txt", row["utf16le_strings"])
        variants = row["concatenated_binary_decodings"]
        self.assertTrue(any("ttps://github.com/mandiant/macos-UnifiedLogs" in item.get("decoded_text", "") for item in variants))
        self.assertTrue(any("https://github.com/mandiant/macos-UnifiedLogs" in item.get("reconstructed_url_candidates", []) for item in variants))
        self.assertIn("outside logical file content", row["manual_next_step"])


if __name__ == "__main__":
    unittest.main()

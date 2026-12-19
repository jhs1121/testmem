from pathlib import Path
import unittest
import zipfile

from macdfir_sidecar.dedup_forensics import parse_mft_dedup_records, scan_dedup_chunkstore
from macdfir_sidecar.xpress_codec import xpress_decompress, xpress_huffman_decompress


FIXTURE_ROOT = Path("/tmp/public-forensic-corpus/git/7h3kn0w3r__DedupInspector/TEST")


class DedupForensicsTests(unittest.TestCase):
    def test_parse_public_mft_reparse_records(self):
        if not (FIXTURE_ROOT / "$MFT").exists():
            self.skipTest("public DedupInspector fixture unavailable")
        records, names, error = parse_mft_dedup_records(FIXTURE_ROOT / "$MFT")
        self.assertEqual(error, "")
        self.assertEqual(len(records), 165)
        self.assertGreater(len(names), 300)
        first = records[0]
        self.assertEqual(first["name"], "Audited Consolidated Financial Statements 2024.docx")
        self.assertEqual(len(first["reparse_data"]), 132)

    def test_reconstruct_public_dedup_files(self):
        if not FIXTURE_ROOT.exists():
            self.skipTest("public DedupInspector fixture unavailable")
        import tempfile
        with tempfile.TemporaryDirectory() as temp:
            rows, summary = scan_dedup_chunkstore(FIXTURE_ROOT, Path(temp), max_files=8)
            self.assertEqual(summary["reparse_records"], 165)
            self.assertEqual(summary["recovered_files"], 8)
            self.assertEqual(len(rows), 8)
            first = rows[0]
            self.assertEqual(first["kind"], "dedup_reconstructed_file")
            self.assertTrue(first["size_match"])
            self.assertEqual(first["reconstructed_size"], first["expected_size"])
            self.assertEqual(first["chunks"][0]["compression_mode"], "stored_raw")
            output = Path(first["reconstructed_path"])
            self.assertTrue(output.exists())
            self.assertEqual(output.read_bytes()[:4], b"PK\x03\x04")
            self.assertTrue(zipfile.is_zipfile(output))
            self.assertTrue((Path(temp) / "windows_dedup_handoff.md").exists())

    def test_ms_xca_plain_xpress_vectors(self):
        compressed = bytes.fromhex("ffffff1f61626317000fff2601")
        self.assertEqual(xpress_decompress(compressed, 300), b"abc" * 100)
        literals = bytes.fromhex("3f000000") + b"abcdefghijklmnopqrstuvwxyz"
        self.assertEqual(xpress_decompress(literals, 26), b"abcdefghijklmnopqrstuvwxyz")

    def test_ms_xca_xpress_huffman_vector(self):
        compressed = bytes.fromhex(
            "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000050555555555555555555554544040000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000400000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000d8523ed794115be9195ff9d67cdf8d0400000000"
        )
        self.assertEqual(xpress_huffman_decompress(compressed, 26), b"abcdefghijklmnopqrstuvwxyz")


if __name__ == "__main__":
    unittest.main()

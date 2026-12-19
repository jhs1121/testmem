import sys
import tempfile
import unittest
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.reverse_worker import analyze_python_source_transforms


class ReversePythonTransformsTest(unittest.TestCase):
    def test_hex_encoded_zlib_python_payload_is_exported(self):
        payload = bytes(range(200)) + b"print('manual analysis target')\n# exec marshal pickle\n"
        hex_blob = zlib.compress(payload).hex()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = root / "malware.py"
            source.write_text("import zlib\nexec(zlib.decompress(bytes.fromhex('" + hex_blob + "')))\n", encoding="utf-8")
            rows = analyze_python_source_transforms(source, source.read_bytes(), source.name, root)
            self.assertEqual(len(rows), 1)
            row = rows[0]
            self.assertEqual(row["decompressed_size"], len(payload))
            self.assertTrue(Path(row["export_path"]).read_bytes() == payload)
            self.assertIn("marshal", row["python_markers"])
            self.assertIn("before executing", row["manual_next_step"])


if __name__ == "__main__":
    unittest.main()

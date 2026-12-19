import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.memory_secret_leads import analyze_memory_secret_leads


class MemoryEmailFragmentTest(unittest.TestCase):
    def test_mime_fragment_exports_bounded_window(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            memory = root / "ram.bin"
            email = b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=abc\r\nSubject: Q3 sales recap\r\nContent-Disposition: attachment; filename=\"inquiry.js\"\r\n"
            memory.write_bytes(b"\x00" * 1000 + email + b"JVBERi0xLjQ" + b"\x00" * 1000)
            result = analyze_memory_secret_leads(memory, root / "out")
            self.assertGreaterEqual(result["email_fragments"], 1)
            rows = (root / "out" / "memory_secret_leads.jsonl").read_text()
            self.assertIn("memory_email_fragment", rows)
            self.assertIn("Q3 sales recap", rows)
            self.assertIn("inquiry.js", rows)
            exports = list((root / "out" / "memory_email_windows").glob("*.bin"))
            self.assertTrue(exports)
            self.assertIn(email[:40], exports[0].read_bytes())


if __name__ == "__main__":
    unittest.main()

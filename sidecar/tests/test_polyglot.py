import io
import shutil
import sys
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.polyglot import scan_polyglot_file


class PolyglotTest(unittest.TestCase):
    def test_appended_zip_is_carved_exactly(self):
        root = Path("/tmp/macdfir-polyglot-unit")
        shutil.rmtree(root, ignore_errors=True)
        root.mkdir()
        archive_buffer = io.BytesIO()
        with zipfile.ZipFile(archive_buffer, "w") as archive:
            archive.writestr("secret.txt", "CTF{h1dd3n_1n_pl41n_s1ght}")
        sample = root / "evidence.jpg"
        sample.write_bytes(b"\xff\xd8\xff\xe0jpeg" + archive_buffer.getvalue() + b"trailing")
        rows, carved = scan_polyglot_file(sample, root)
        self.assertEqual(len(carved), 1)
        with zipfile.ZipFile(carved[0]) as archive:
            self.assertIn("CTF{h1dd3n_1n_pl41n_s1ght}", archive.read("secret.txt").decode())
        self.assertTrue(any(row.get("kind") == "carved_embedded_file" and row.get("valid") for row in rows))
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

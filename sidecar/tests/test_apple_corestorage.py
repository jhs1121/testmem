import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.disk import analyze_apple_corestorage


class AppleCoreStorageTest(unittest.TestCase):
    def test_corestorage_sample_and_filevault_path_leads(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            image = root / "ssd.dd"
            image.write_bytes(b"\x00" * 409640 * 512 + b"CoreStorage synthetic metadata UUID-LEAD" + b"\x00" * 1024)
            partitions = [{"offset_sectors": 409640, "length_sectors": 1000, "description": "Apple CoreStorage", "raw": "test"}]
            files = [{"path": "/.hidden/.fvault_key", "inode": "119", "partition_offset": 40, "deleted": False}]
            rows = analyze_apple_corestorage(image, partitions, files, root / "out")
            kinds = {row["kind"] for row in rows}
            self.assertIn("apple_corestorage_partition", kinds)
            self.assertIn("apple_filevault_key_material_lead", kinds)
            partition = next(row for row in rows if row["kind"] == "apple_corestorage_partition")
            self.assertTrue(Path(partition["sample_export"]).exists())
            self.assertIn("UUID-LEAD", " ".join(partition["ascii_leads"]))
            self.assertTrue((root / "out" / "apple_corestorage" / "apple_corestorage_analyst_handoff.md").exists())


if __name__ == "__main__":
    unittest.main()

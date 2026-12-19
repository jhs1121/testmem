import gzip
import io
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.firmware import scan_firmware_bytes


class FirmwareCarvingTest(unittest.TestCase):
    def test_embedded_zip_and_gzip_are_exported_with_exact_bytes(self):
        zip_buffer = io.BytesIO()
        with zipfile.ZipFile(zip_buffer, "w") as archive:
            archive.writestr("flag.txt", "flag{firmware-carve}")
        zip_bytes = zip_buffer.getvalue()
        gzip_bytes = gzip.compress(b"firmware gzip payload")
        firmware = b"HEADER" + zip_bytes + b"pad" + gzip_bytes + b"TAIL"
        with tempfile.TemporaryDirectory() as tmp:
            rows, _, summary = scan_firmware_bytes(firmware, "fw.bin", output_dir=Path(tmp))
            exports = {row["file_type"]: row for row in rows if row.get("kind") == "firmware_embedded_object_export"}
            self.assertEqual(summary["embedded_object_exports"], 2)
            self.assertEqual(Path(exports["zip"]["export_path"]).read_bytes(), zip_bytes)
            self.assertEqual(Path(exports["gzip"]["export_path"]).read_bytes(), gzip_bytes)
            self.assertEqual(exports["zip"]["boundary_method"], "format-aware-end")

    def test_embedded_squashfs_is_carved_and_extracted_when_tool_available(self):
        import shutil
        import subprocess
        if not shutil.which("mksquashfs") or not shutil.which("unsquashfs"):
            self.skipTest("squashfs tools unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "rootfs-src"
            source.mkdir()
            (source / "flag.txt").write_text("flag{squashfs-root}")
            image = root / "rootfs.sqsh"
            subprocess.run(["mksquashfs", str(source), str(image), "-noappend"], check=True, capture_output=True)
            firmware = b"BOOT" + image.read_bytes() + b"TRAIL"
            rows, _, summary = scan_firmware_bytes(firmware, "fw.bin", output_dir=root / "out")
            hit = next(row for row in rows if row.get("kind") == "firmware_embedded_object_export" and row.get("file_type") == "squashfs-le")
            self.assertIn("squashfs_extract_dir", hit)
            self.assertIn("flag.txt", {item["path"] for item in hit["squashfs_extracted_files"]})


if __name__ == "__main__":
    unittest.main()

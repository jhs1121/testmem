import hashlib
import hmac
import json
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.ext4_forensics import Ext4Image, MARKED_FILES, permute, scan_ext4_image, tag16

MKE2FS = shutil.which("mke2fs") or ("/usr/sbin/mke2fs" if Path("/usr/sbin/mke2fs").exists() else "")


@unittest.skipUnless(MKE2FS, "mke2fs unavailable")
class Ext4CrtimeForensicsTest(unittest.TestCase):
    def make_chronoglyph_image(self, root: Path) -> tuple[Path, bytes, str]:
        image = root / "fs.img"
        image.write_bytes(b"\x00" * 8 * 1024 * 1024)
        subprocess.run([MKE2FS, "-q", "-t", "ext4", "-F", str(image)], check=True, capture_output=True)
        data = bytearray(image.read_bytes())
        fs = Ext4Image(bytes(data))
        for inode in range(12, 182):
            struct.pack_into("<H", data, fs.inode_offset(inode), 0o100644)
        candidates = list(range(12, 182))
        marked = permute(candidates, fs.uuid)[:MARKED_FILES]
        body = bytearray(168)
        body[:8] = b"CGLYPHv1"
        struct.pack_into("<Q", body, 8, 6 * 1024 * 1024)
        struct.pack_into("<Q", body, 16, 65536)
        passphrase = b"testpass123"
        body[24:24 + len(passphrase)] = passphrase
        payload = bytes(body) + hmac.new(fs.uuid, bytes(body), hashlib.sha256).digest()
        bitstring = "".join(format(byte, "08b") for byte in payload)
        for index, inode in enumerate(marked):
            bits10 = int(bitstring[index * 10:(index + 1) * 10], 2)
            tag_value = int.from_bytes(tag16(fs.uuid, inode), "little")
            nanoseconds = (bits10 << 16) | tag_value
            struct.pack_into("<I", data, fs.inode_offset(inode) + 0x94, nanoseconds << 2)
        image.write_bytes(data)
        return image, payload, hashlib.sha256(passphrase).hexdigest()

    def test_chronoglyph_v1_crtime_channel_decodes_with_authentication(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            image, payload, passphrase_sha256 = self.make_chronoglyph_image(root)
            output = root / "out"
            result = scan_ext4_image(image, output)
            self.assertEqual(result["status"], "completed")
            self.assertEqual(result["chronoglyph_status"], "decoded-authenticated")
            self.assertEqual((output / "chronoglyph_payload.bin").read_bytes(), payload)
            rows = [json.loads(line) for line in (output / "ext4_crtime_covert_channel.jsonl").open(encoding="utf-8")]
            self.assertEqual(rows[0]["verified_tags"], 160)
            self.assertEqual(rows[0]["passphrase_sha256"], passphrase_sha256)
            self.assertNotIn("testpass123", json.dumps(rows[0]))
            self.assertEqual(rows[0]["inner_offset"], 6 * 1024 * 1024)
            self.assertTrue(Path(rows[0]["inner_region_path"]).is_file())
            inode_rows = (output / "ext4_inode_crtime_rows.jsonl").read_text(encoding="utf-8")
            self.assertIn("crtime_extra_nanoseconds", inode_rows)
            handoff = (output / "ext4_analyst_handoff.md").read_text(encoding="utf-8")
            self.assertIn("plaintext secrets are intentionally not rendered", handoff)

    def test_unallocated_zlib_git_blob_carving(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            image = root / "fs.img"
            image.write_bytes(b"\x00" * 8 * 1024 * 1024)
            subprocess.run([MKE2FS, "-q", "-t", "ext4", "-F", str(image)], check=True, capture_output=True)
            data = bytearray(image.read_bytes())
            content = b"secret deleted note\n"
            git_object = b"blob " + str(len(content)).encode() + b"\x00" + content
            compressed = zlib.compress(git_object)
            start = 1500 * 4096
            data[start:start + len(compressed)] = compressed
            image.write_bytes(data)
            output = root / "out"
            result = scan_ext4_image(image, output)
            self.assertEqual(result["git_objects_carved"], 1)
            rows = [json.loads(line) for line in (output / "ext4_unallocated_carved_objects.jsonl").open(encoding="utf-8")]
            row = rows[0]
            self.assertEqual(row["object_kind"], "git_blob")
            self.assertEqual(Path(row["exported_path"]).read_bytes(), content)
            self.assertEqual(row["git_object_id"], hashlib.sha1(git_object).hexdigest())
            self.assertIn("not proof of original contiguity", row["manual_next_step"])


if __name__ == "__main__":
    unittest.main()

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.polyglot import scan_polyglot_file

MVS_WAV = Path("/tmp/public-forensic-corpus/downloads/mvs26/ciphers/HideNSeek.wav")


class PolyglotStructuralPrecheckTests(unittest.TestCase):
    def test_pcm_audio_mz_bytes_are_not_carved_as_pe(self):
        if not MVS_WAV.exists():
            self.skipTest("public MVS WAV sample unavailable")
        with tempfile.TemporaryDirectory() as temp:
            rows, carved = scan_polyglot_file(MVS_WAV, Path(temp))
        magic = [row for row in rows if row.get("kind") == "embedded_magic" and row.get("embedded_type") == "pe"]
        self.assertGreater(len(magic), 5)
        self.assertFalse(any(row.get("precheck_passed") for row in magic))
        self.assertFalse(any(row.get("kind") == "carved_embedded_file" for row in rows))
        self.assertEqual(carved, [])

    def test_structurally_valid_embedded_pe_still_carves(self):
        sample = bytearray(b"A" * 512)
        pe = bytearray(512)
        pe[:2] = b"MZ"
        pe[0x3C:0x40] = (0x80).to_bytes(4, "little")
        pe[0x80:0x84] = b"PE\0\0"
        pe[0x86:0x88] = (1).to_bytes(2, "little")
        pe[0x94:0x96] = (224).to_bytes(2, "little")
        sample[100:100 + len(pe)] = pe
        path = Path("/tmp/macdfir-polyglot-precheck.bin")
        path.write_bytes(sample)
        try:
            with tempfile.TemporaryDirectory() as temp:
                rows, carved = scan_polyglot_file(path, Path(temp))
            carved_rows = [row for row in rows if row.get("kind") == "carved_embedded_file" and row.get("embedded_type") == "pe"]
            self.assertEqual(len(carved_rows), 1)
            self.assertEqual(len(carved), 1)
        finally:
            path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()

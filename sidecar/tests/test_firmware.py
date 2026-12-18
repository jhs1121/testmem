import shutil
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import create_case
from macdfir_sidecar.evidence import detect_evidence_type, import_evidence
from macdfir_sidecar.firmware import run_firmware_scan


def uf2_block(payload: bytes, target: int, block_no: int, total: int) -> bytes:
    block = bytearray(512)
    struct.pack_into("<IIIIIIII", block, 0, 0x0A324655, 0x9E5D5157, 0, target, len(payload), block_no, total, 0xE48BFF56)
    block[32:32 + len(payload)] = payload
    struct.pack_into("<I", block, 508, 0x0AB16F30)
    return bytes(block)


class FirmwareForensicsTest(unittest.TestCase):
    def test_uf2_extraction_and_secret_strings(self):
        root = Path("/tmp/macdfir-firmware-unit")
        shutil.rmtree(root, ignore_errors=True)
        root.mkdir()
        payload = b"\x7fELF" + b"\x00" * 60 + b"https://example.com token=secret flag{uf2-test}" + b"\xff" * 128
        uf2 = root / "firmware.uf2"
        uf2.write_bytes(uf2_block(payload, 0x1000, 0, 1))
        detected, _ = detect_evidence_type(uf2)
        self.assertEqual(detected, "firmware_image")
        create_case(str(root / "case"), "firmware")
        evidence = import_evidence(str(root / "case"), str(uf2), "uf2")
        result = run_firmware_scan(str(root / "case"), evidence["id"])
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["blocks"], 1)
        self.assertTrue(Path(result["extracted_path"]).read_bytes().startswith(payload))
        self.assertGreaterEqual(result["total_rows"], 2)
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

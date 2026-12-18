import shutil
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import create_case, connect
from macdfir_sidecar.evidence import import_evidence
from macdfir_sidecar.triage import triage_evidence


class PngBitplaneTest(unittest.TestCase):
    def test_rgb_lsb_payload_is_detected(self):
        try:
            import numpy as np
            from PIL import Image
        except Exception:
            self.skipTest("media dependencies unavailable")
        root = Path("/tmp/macdfir-png-bitplane-unit")
        shutil.rmtree(root, ignore_errors=True)
        root.mkdir()
        payload = b"flag{png-zsteg-unit}" + b"\x00" * 16
        bits = [(byte >> shift) & 1 for byte in payload for shift in range(7, -1, -1)]
        rng = np.random.default_rng(3)
        arr = rng.integers(0, 256, (64, 64, 4), dtype=np.uint8)
        arr[:, :, 3] = 255
        flat = arr.reshape(-1, 4)[:, :3].reshape(-1)
        for index, bit in enumerate(bits):
            flat[index] = (flat[index] & 254) | bit
        arr.reshape(-1, 4)[:, :3] = flat.reshape(-1, 3)
        image_path = root / "hidden.png"
        Image.fromarray(arr, "RGBA").save(image_path)
        create_case(str(root / "case"), "bitplane")
        evidence = import_evidence(str(root / "case"), str(image_path), "image")
        result = triage_evidence(str(root / "case"), evidence["id"], execute=True)
        self.assertFalse(result["errors"])
        conn = connect(str(root / "case"))
        text = "\n".join(Path(row[0]).read_text(encoding="utf-8", errors="replace") for row in conn.execute("SELECT storage_path FROM artifacts") if Path(row[0]).exists())
        self.assertIn("png_bitplane_zsteg_candidates", text)
        self.assertIn("flag{png-zsteg-unit}", text)
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

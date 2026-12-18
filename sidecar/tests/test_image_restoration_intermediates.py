import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import create_case
from macdfir_sidecar.evidence import import_evidence
from macdfir_sidecar.media_analysis import run_media_analysis


FIXTURE = Path("/tmp/public-forensic-corpus/git/Fly-Tan__Outback-Overflow-CTF-2026/forensics/The Flag I/blurred.png")
MEDIA_PYTHON = Path("/home/ubuntu/.macdfir/toolchain/venvs/media-tools/bin/python")


@unittest.skipUnless(FIXTURE.exists() and MEDIA_PYTHON.exists(), "Outback blurred-image fixture or media toolchain unavailable")
class ImageRestorationIntermediatesTest(unittest.TestCase):
    def test_blurred_image_exports_deconvolution_variants_for_manual_review(self):
        with tempfile.TemporaryDirectory() as td:
            case = Path(td) / "case"
            create_case(str(case), "restoration")
            evidence = import_evidence(str(case), str(FIXTURE), "blurred.png")
            result = run_media_analysis(str(case), evidence["id"], mode="ocr", timeout=240, max_files=3)
            self.assertEqual(result["status"], "completed")
            rows_path = case / "artifacts" / f"job_{result['job_id']}" / "rows.jsonl"
            row = json.loads(rows_path.read_text().splitlines()[0])
            exports = row.get("image_restoration_exports", [])
            kinds = {item["kind"] for item in exports}
            self.assertIn("nearest4x", kinds)
            self.assertIn("lanczos4x_unsharp", kinds)
            self.assertTrue(any(kind.startswith("wiener_gaussian") for kind in kinds))
            self.assertEqual(len(exports), 9)
            for item in exports:
                self.assertTrue(Path(item["path"]).exists())
            self.assertIn("not proof of the original pixels", row["restoration_manual_next_step"])
            handoff = case / "artifacts" / f"job_{result['job_id']}" / "media_analyst_handoff.md"
            self.assertIn("wiener_g", handoff.read_text(encoding="utf-8", errors="replace"))


if __name__ == "__main__":
    unittest.main()

import json
import shutil
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import create_case
from macdfir_sidecar.evidence import import_evidence
from macdfir_sidecar.media_analysis import run_media_analysis


FIXTURE = Path("/tmp/public-forensic-corpus/git/Fly-Tan__Outback-Overflow-CTF-2026/forensics/The Flag II/out.zip")
MEDIA_PYTHON = Path("/home/ubuntu/.macdfir/toolchain/venvs/media-tools/bin/python")


@unittest.skipUnless(FIXTURE.exists() and MEDIA_PYTHON.exists(), "Outback pixel-shift fixture or media toolchain unavailable")
class PixelshiftIntermediatesTest(unittest.TestCase):
    def test_copy_set_exports_aligned_manual_composites(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            extracted = root / "extracted"
            extracted.mkdir()
            with zipfile.ZipFile(FIXTURE) as archive:
                archive.extractall(extracted)
            target = extracted / "out"
            case = root / "case"
            create_case(str(case), "pixelshift")
            evidence = import_evidence(str(case), str(FIXTURE), "out.zip")
            result = run_media_analysis(str(case), evidence["id"], mode="ocr", target_path=str(target), timeout=240, max_files=50)
            self.assertEqual(result["status"], "completed")
            rows_path = case / "artifacts" / f"job_{result['job_id']}" / "rows.jsonl"
            rows = [json.loads(line) for line in rows_path.read_text().splitlines() if line.strip()]
            row = next(item for item in rows if item.get("record_type") == "pixelshift_image_set")
            self.assertEqual(row["image_count"], 10)
            self.assertEqual(len(row["estimated_integer_shifts"]), 10)
            self.assertTrue(Path(row["contact_sheet"]).exists())
            kinds = {item["kind"] for item in row["composite_exports"]}
            self.assertEqual(kinds, {"registered_mean", "registered_median", "registered_min", "registered_max"})
            for item in row["composite_exports"]:
                self.assertTrue(Path(item["nearest"]).exists())
                self.assertTrue(Path(item["sharpened"]).exists())
            self.assertIn("no unique inverse is assumed", row["manual_next_step"])
            handoff = case / "artifacts" / f"job_{result['job_id']}" / "media_analyst_handoff.md"
            self.assertIn("registered_min", handoff.read_text(encoding="utf-8", errors="replace"))


if __name__ == "__main__":
    unittest.main()

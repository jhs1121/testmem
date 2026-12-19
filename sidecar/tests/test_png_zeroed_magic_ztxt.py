import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import connect, create_case
from macdfir_sidecar.evidence import import_evidence
from macdfir_sidecar.media_analysis import run_media_analysis

FIXTURE = Path("/tmp/public-forensic-corpus/git/KAT4NA-007__NCTF-2026/challenges/png-magic-fix/evidence.png")


@unittest.skipUnless(FIXTURE.exists(), "NCTF png-magic-fix fixture unavailable")
class PngZeroedMagicZtxtTest(unittest.TestCase):
    def test_zeroed_signature_repaired_and_ztxt_comment_decoded(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            evidence_file = root / "evidence.png"
            shutil.copy2(FIXTURE, evidence_file)
            case = root / "case"
            create_case(case, "png")
            evidence = import_evidence(str(case), str(evidence_file), "png")
            result = run_media_analysis(str(case), evidence["id"], mode="exif")
            self.assertEqual(result["status"], "completed")
            conn = connect(case)
            storage = conn.execute("select storage_path from artifacts where artifact_type='media_analysis'").fetchone()[0]
            rows = [json.loads(line) for line in Path(storage).open(encoding="utf-8")]
            row = rows[0]
            self.assertTrue(row["png_magic_fixed"])
            self.assertTrue(Path(row["png_repaired_path"]).is_file())
            self.assertEqual(row["answer_candidate"], "NCTF{png_m4gic_byt3s_r3st0r3d}")
            ztxt = next(item for item in row["png_text_chunks"] if item["type"] == "zTXt")
            self.assertEqual(ztxt["keyword"], "Comment")
            self.assertEqual(ztxt["text"], "NCTF{png_m4gic_byt3s_r3st0r3d}")
            self.assertIn("original file", row["metadata_manual_next_step"])


if __name__ == "__main__":
    unittest.main()

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.archive_extract import extract_archive, extract_orphan_zip_local_members
from macdfir_sidecar.db import create_case
from macdfir_sidecar.evidence import import_evidence

FIXTURE = Path("/tmp/public-forensic-corpus/git/KAT4NA-007__NCTF-2026/challenges/zip-carve/archive_1.zip")


@unittest.skipUnless(FIXTURE.exists(), "NCTF zip-carve fixture unavailable")
class ZipOrphanLocalMemberTest(unittest.TestCase):
    def test_orphan_member_crc_verified_and_exported(self):
        with tempfile.TemporaryDirectory() as td:
            count, rows = extract_orphan_zip_local_members(FIXTURE, Path(td), 20, 1024 * 1024)
            self.assertEqual(count, 1)
            row = rows[0]
            self.assertEqual(row["name"], "secret.txt")
            self.assertEqual(row["offset"], 100)
            self.assertEqual(row["extraction_status"], "extracted-crc-verified")
            payload = Path(row["exported_path"]).read_text(encoding="utf-8")
            self.assertIn("NCTF{orphan3d_l0cal_h34d3r_c4rv3d}", payload)
            self.assertIn("central directory", row["manual_next_step"])

    def test_normal_valid_zip_still_exports_central_invisible_member(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            copied = root / "archive_1.zip"
            shutil.copy2(FIXTURE, copied)
            case = root / "case"
            create_case(case, "zip orphan")
            evidence = import_evidence(str(case), str(copied), "archive")
            result = extract_archive(str(case), evidence["id"])
            self.assertEqual(result["status"], "completed")
            output_dir = Path(result["output_dir"])
            orphan_file = output_dir / "payload" / "zip_orphaned_local" / "secret.txt"
            self.assertTrue(orphan_file.is_file())
            self.assertIn("NCTF{orphan3d_l0cal_h34d3r_c4rv3d}", orphan_file.read_text(encoding="utf-8"))
            summary = json.loads((output_dir / "extract-summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["zip_orphaned_local_members"], 1)
            rows = [json.loads(line) for line in (output_dir / "rows.jsonl").open(encoding="utf-8")]
            orphan_rows = [row for row in rows if row.get("kind") == "zip_orphan_local_header"]
            self.assertEqual(orphan_rows[0]["name"], "secret.txt")


if __name__ == "__main__":
    unittest.main()

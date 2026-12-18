import shutil
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import connect, create_case
from macdfir_sidecar.evidence import detect_evidence_type, import_evidence
from macdfir_sidecar.tabular import run_tabular_scan


class TabularForensicsTest(unittest.TestCase):
    def test_csv_profile_and_keyword_hit(self):
        root = Path("/tmp/macdfir-tabular-unit")
        shutil.rmtree(root, ignore_errors=True)
        root.mkdir()
        csv_path = root / "ledger.csv"
        csv_path.write_text("date,account,amount,note\n2025-01-01,12345,100,invoice\n2025-01-02,offshore-1,200,secret routing\n", encoding="utf-8")
        detected, _ = detect_evidence_type(csv_path)
        self.assertEqual(detected, "tabular_data")
        create_case(str(root / "case"), "tabular")
        evidence = import_evidence(str(root / "case"), str(csv_path), "ledger")
        result = run_tabular_scan(str(root / "case"), evidence["id"])
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["data_rows"], 2)
        storage = connect(str(root / "case")).execute("SELECT storage_path FROM artifacts WHERE artifact_type='tabular_data'").fetchone()[0]
        text = Path(storage).read_text(encoding="utf-8")
        self.assertIn("secret routing", text)
        self.assertIn("timestamp-like", text)
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

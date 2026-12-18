import shutil
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import connect, create_case
from macdfir_sidecar.evidence import detect_evidence_type, import_evidence
from macdfir_sidecar.pdf_forensics import run_pdf_scan


class PdfForensicsTest(unittest.TestCase):
    def test_incremental_hex_hidden_text(self):
        root = Path("/tmp/macdfir-pdf-unit")
        shutil.rmtree(root, ignore_errors=True)
        root.mkdir()
        hidden = b"part1_flag{pdf-hidden}".hex().encode()
        pdf = b"%PDF-1.4\n1 0 obj<<>>endobj\n%%EOF\n2 0 obj<</Contents <" + hidden + b">>>\nendobj\n%%EOF\n"
        path = root / "sample.pdf"
        path.write_bytes(pdf)
        detected, _ = detect_evidence_type(path)
        self.assertEqual(detected, "pdf_document")
        create_case(str(root / "case"), "pdf")
        evidence = import_evidence(str(root / "case"), str(path), "pdf")
        result = run_pdf_scan(str(root / "case"), evidence["id"])
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["incremental_updates"], 1)
        storage = connect(str(root / "case")).execute("SELECT storage_path FROM artifacts WHERE artifact_type='pdf_forensics'").fetchone()[0]
        self.assertIn("part1_flag{pdf-hidden}", Path(storage).read_text(encoding="utf-8"))
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

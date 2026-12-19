import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.pdf_forensics import scan_pdf


class PdfRevisionTest(unittest.TestCase):
    def test_free_object_reference_and_trailing_update_are_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pdf = root / "damaged.pdf"
            base = b"""%PDF-1.4
1 0 obj
<< /Type /Catalog >>
endobj
10 0 obj
<< /Decoy true >>
endobj
xref
0 11
0000000000 65535 f 
0000000009 00000 n 
0000000000 00000 f 
0000000000 00000 f 
0000000000 00000 f 
0000000000 00000 f 
0000000000 00000 f 
0000000000 00000 f 
0000000000 00000 f 
0000000000 00000 f 
0000000000 00000 f 
trailer
<< /Size 11 >>
startxref
50
%%EOF
20 0 obj
<< /Overlay 10 0 R >>
endobj
"""
            pdf.write_bytes(base)
            result = scan_pdf(pdf, root / "exports")
            rows = result["rows"]
            trailing = next(row for row in rows if row["kind"] == "pdf_trailing_revision_data")
            risk = next(row for row in rows if row["kind"] == "pdf_free_object_resurrection_risk")
            self.assertEqual(trailing["objects_after_last_eof"], 1)
            self.assertTrue(Path(trailing["export_path"]).exists())
            self.assertEqual(risk["objects"][0]["object"], 10)
            self.assertTrue(Path(risk["objects"][0]["export_path"]).exists())
            self.assertIn("Scan-based PDF repair", risk["manual_next_step"])


if __name__ == "__main__":
    unittest.main()

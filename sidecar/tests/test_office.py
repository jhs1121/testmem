import shutil
import sys
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import create_case
from macdfir_sidecar.evidence import detect_evidence_type, import_evidence
from macdfir_sidecar.office import run_office_scan
from macdfir_sidecar.office_worker import decode_wps_coordinate


class OfficeForensicsTest(unittest.TestCase):
    def test_wps_coordinate_inverse(self):
        # FIC/AutoForensicAI documented encoding: ((x+100)^85)*1000+((y+100)^85)
        x, y = 123, 45
        encoded = (((x + 100) ^ 85) * 1000) + ((y + 100) ^ 85)
        self.assertEqual(decode_wps_coordinate(encoded), (x, y))

    def test_xlsx_hidden_sheet_row_and_metadata(self):
        root = Path("/tmp/macdfir-office-unit")
        shutil.rmtree(root, ignore_errors=True)
        root.mkdir()
        xlsx = root / "workbook.xlsx"
        workbook = '''<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Visible" sheetId="1" r:id="rId1"/><sheet name="Secret" sheetId="2" state="veryHidden" r:id="rId2"/></sheets></workbook>'''
        sheet = '''<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c><v>public</v></c></row><row r="2" hidden="1"><c><v>flag{hidden-row}</v></c></row></sheetData></worksheet>'''
        core = '''<?xml version="1.0"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>alice</dc:creator></cp:coreProperties>'''
        with zipfile.ZipFile(xlsx, "w") as archive:
            archive.writestr("xl/workbook.xml", workbook)
            archive.writestr("xl/worksheets/sheet1.xml", sheet)
            archive.writestr("docProps/core.xml", core)
        detected, _ = detect_evidence_type(xlsx)
        self.assertEqual(detected, "office_document")
        create_case(str(root / "case"), "office")
        evidence = import_evidence(str(root / "case"), str(xlsx), "workbook")
        result = run_office_scan(str(root / "case"), evidence["id"])
        self.assertEqual(result["status"], "completed")
        rows = [line for line in open(result["storage_path"] if "storage_path" in result else str(Path(result.get("output_dir", "")) / "office_rows.jsonl"), encoding="utf-8")] if False else []
        from macdfir_sidecar.db import connect
        artifact = connect(str(root / "case")).execute("SELECT storage_path FROM artifacts WHERE artifact_type='office_document'").fetchone()
        text = Path(artifact[0]).read_text(encoding="utf-8")
        self.assertIn("veryHidden", text)
        self.assertIn("flag{hidden-row}", text)
        self.assertIn("alice", text)
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

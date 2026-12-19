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

FIXTURE = Path('/tmp/public-forensic-corpus/git/tinhatinh__CTFWU/SunshineCTF 2026/you-cut-me-off/files/hereyougo.png')
REFERENCE = FIXTURE.parents[1] / 'analysis' / 'full.png'


@unittest.skipUnless(FIXTURE.exists(), 'SunshineCTF you-cut-me-off fixture unavailable')
class PngHiddenScanlineRowsTest(unittest.TestCase):
    def test_extra_idat_scanlines_rebuild_cropped_png(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            evidence_file = root / 'hereyougo.png'
            shutil.copy2(FIXTURE, evidence_file)
            case = root / 'case'
            create_case(case, 'png')
            evidence = import_evidence(str(case), str(evidence_file), 'png')
            result = run_media_analysis(str(case), evidence['id'], mode='exif', timeout=240, max_files=2)
            self.assertEqual(result['status'], 'completed')
            conn = connect(case)
            storage = conn.execute("select storage_path from artifacts where artifact_type='media_analysis'").fetchone()[0]
            row = json.loads(Path(storage).read_text().splitlines()[0])
            self.assertEqual(row['png_dimension_fix'], {'original': [492, 382], 'repaired': [492, 418], 'decompressed_bytes': 823042})
            repaired = Path(row['png_repaired_path'])
            self.assertTrue(repaired.is_file())
            from PIL import Image
            with Image.open(repaired) as image:
                self.assertEqual(image.size, (492, 418))
                self.assertEqual(image.mode, 'RGBA')
                if REFERENCE.exists():
                    with Image.open(REFERENCE) as reference:
                        self.assertEqual(list(image.getdata()), list(reference.convert('RGBA').getdata()))
            self.assertIn('analyst inspection', row.get('manual_next_step', '').lower())


if __name__ == '__main__':
    unittest.main()

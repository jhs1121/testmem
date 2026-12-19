import json
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip('oletools')

FIXTURE = Path('/tmp/public-forensic-corpus/git/tinhatinh__CTFWU/SunshineCTF 2026/nas-coal/files/gem_collection.pptm')
EXPECTED = 'sun{yup_issa_gem}'


@pytest.mark.skipif(not FIXTURE.exists(), reason='public SunshineCTF nas-coal fixture not downloaded')
def test_pptm_base64_encodedcommand_decodes_utf16le_flag(tmp_path):
    script = Path(__file__).resolve().parents[1] / 'macdfir_sidecar' / 'office_worker.py'
    rows_path = tmp_path / 'rows.jsonl'
    out = tmp_path / 'out'
    completed = subprocess.run([sys.executable, str(script), str(FIXTURE), str(rows_path), str(out)], capture_output=True, text=True, timeout=90)
    assert completed.returncode == 0, completed.stderr[-1000:]
    rows = [json.loads(line) for line in rows_path.read_text().splitlines()]
    decodes = [row for row in rows if row.get('kind') == 'vba_literal_base64_decode']
    assert decodes
    row = next(row for row in decodes if EXPECTED in row.get('decoded_preview', ''))
    assert row['decoded_encoding'] == 'utf-16le'
    assert row['flags'] == [EXPECTED]
    assert 'EncodedCommand' not in row['decoded_preview'] or 'sun{' in row['decoded_preview']

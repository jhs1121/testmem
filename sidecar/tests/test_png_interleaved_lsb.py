import json
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import create_case
from macdfir_sidecar.evidence import import_evidence
from macdfir_sidecar.media_analysis import run_media_analysis
from macdfir_sidecar.toolchain import tool_python


@pytest.mark.skipif(not tool_python("media-tools"), reason="media tools unavailable")
def test_interleaved_rgb_lsb_flag_handoff(tmp_path):
    fixture = Path('/tmp/public-forensic-corpus/git/Abdelkad3r__hackastra-ctf-2026/forensics/ink/humm.png')
    if not fixture.exists():
        pytest.skip('public Hackastra Ink fixture unavailable')
    case = tmp_path / 'case'
    create_case(str(case), 'ink')
    evidence = import_evidence(str(case), str(fixture), 'image')
    started = time.time()
    result = run_media_analysis(str(case), evidence['id'], 'steg', timeout=90)
    elapsed = time.time() - started
    assert result['status'] == 'completed'
    rows_path = case / 'artifacts' / 'job_1' / 'rows.jsonl'
    row = json.loads(rows_path.read_text().splitlines()[0])
    assert row['answer_candidate'] == 'FLAG{LSB_1s_n0t_d34d}'
    assert row['png_zsteg_flag_candidates'] == ['FLAG{LSB_1s_n0t_d34d}']
    candidate = row['png_bitplane_zsteg_candidates'][0]
    assert candidate['scan_order'] == 'xy'
    assert candidate['channels'] == 'rgb'
    assert candidate['bits'] == 1
    assert candidate['bit_order'] == 'msb'
    assert candidate['text_candidates'][0].startswith('FLAG{LSB_1s_n0t_d34d}<<<END>>>')
    payload = Path(candidate['payload_path'])
    assert payload.exists()
    assert payload.read_bytes().startswith(b'FLAG{LSB_1s_n0t_d34d}<<<END>>>')
    assert len(candidate['payload_sha256']) == 64
    assert elapsed < 60
    handoff = (case / 'artifacts' / 'job_1' / 'media_analyst_handoff.md').read_text(encoding='utf-8')
    assert 'png_bitplane_payloads' in handoff

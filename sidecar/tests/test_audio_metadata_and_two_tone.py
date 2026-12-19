import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import create_case
from macdfir_sidecar.evidence import import_evidence
from macdfir_sidecar.media_analysis import run_media_analysis
from macdfir_sidecar.toolchain import tool_python

ROOT = Path('/tmp/public-forensic-corpus/git/quanddoan__DoD-Sentinel-Cyber-2025')


def analyze(case_root, fixture, name):
    create_case(str(case_root), name)
    evidence = import_evidence(str(case_root), str(fixture), 'media')
    result = run_media_analysis(str(case_root), evidence['id'], 'steg', timeout=180)
    assert result['status'] == 'completed'
    rows_path = case_root / 'artifacts' / 'job_1' / 'rows.jsonl'
    return json.loads(rows_path.read_text().splitlines()[0])


@pytest.mark.skipif(not tool_python('media-tools'), reason='media tools unavailable')
def test_mp3_container_metadata_flag(tmp_path):
    fixture = ROOT / 'Forensics' / 'Behind the beat' / 'message.mp3'
    if not fixture.exists():
        pytest.skip('public DoD Sentinel metadata fixture unavailable')
    row = analyze(tmp_path / 'case', fixture, 'metadata')
    assert row['format_tags']['encoded_by'] == 'C1{metadata_tells_more}'
    assert row['metadata_flag_candidates'] == ['C1{metadata_tells_more}']
    assert row['answer_candidate'] == 'C1{metadata_tells_more}'
    assert 'metadata is trivially editable' in row['metadata_manual_next_step']


@pytest.mark.skipif(not tool_python('media-tools'), reason='media tools unavailable')
def test_two_tone_bitstream_inverted_flag(tmp_path):
    fixture = ROOT / 'Forensics' / 'Listening post' / 'radio.wav'
    if not fixture.exists():
        pytest.skip('public DoD Sentinel radio fixture unavailable')
    row = analyze(tmp_path / 'case', fixture, 'radio')
    assert row['answer_candidate'] == 'C1{r4d1o_k1ll3d_th3_t0rb1a_st4r}'
    assert row['two_tone_bitstream_symbol_count'] == 256
    assert row['two_tone_bit_count'] == 256
    assert 690 < row['two_tone_low_frequency_hz'] < 705
    assert 935 < row['two_tone_high_frequency_hz'] < 950
    best = row['two_tone_bitstream_variants'][0]
    assert best['inverted'] is True
    assert best['bit_order'] == 'msb'
    assert best['printable_ratio'] == 1.0
    assert best['preview'].startswith('C1{r4d1o_k1ll3d_th3_t0rb1a_st4r}')
    assert Path(best['path']).read_bytes().startswith(b'C1{r4d1o_k1ll3d_th3_t0rb1a_st4r}')
    assert Path(row['two_tone_bitstream_symbols_csv']).exists()
    assert 'polarity and bit order are hypotheses' in row['two_tone_manual_next_step']

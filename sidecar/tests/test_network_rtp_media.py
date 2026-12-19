import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

pytest.importorskip("scapy")

PCAP = Path('/tmp/public-forensic-corpus/git/tinhatinh__CTFWU/SunshineCTF 2026/welcome-call/files/welcomecall.pcap')
ROOT = PCAP.parents[1]
EXPECTED_PAYLOAD = '5c116f56fe1ac11915ab891767bd2afb2eca24bbcc0fa908c929c40f85310e6c'


@pytest.mark.skipif(not PCAP.exists(), reason='public SunshineCTF welcome-call fixture not downloaded')
def test_public_g711_rtp_stream_exports_manual_audio_intermediates(tmp_path):
    script = Path(__file__).resolve().parents[1] / 'macdfir_sidecar' / 'network_worker.py'
    out = tmp_path / 'out'
    completed = subprocess.run([sys.executable, str(script), str(PCAP), str(out)], capture_output=True, text=True, timeout=90)
    assert completed.returncode == 0, completed.stderr[-1000:]
    rows = [json.loads(line) for line in (out / 'network_rtp_media.jsonl').read_text().splitlines()]
    assert len(rows) == 1
    row = rows[0]
    assert row['payload_type'] == 0
    assert row['payload_type_name'] == 'pcmu-g711-mulaw'
    assert row['packet_count'] == 778
    assert row['payload_bytes'] == 124480
    assert row['sequence_gaps'] == 0
    assert row['duplicate_sequences'] == 0
    assert row['estimated_duration_seconds'] == 15.54
    raw = Path(row['raw_payload_export'])
    decoded = Path(row['decoded_audio_export'])
    reversed_wav = Path(row['reversed_audio_export'])
    assert raw.read_bytes() == (ROOT / 'analysis' / 'payload.raw').read_bytes()
    assert decoded.read_bytes() == (ROOT / 'analysis' / 'call_decoded.wav').read_bytes()
    assert reversed_wav.read_bytes() == (ROOT / 'analysis' / 'call_reversed.wav').read_bytes()
    assert 'Listen to normal and reversed WAV exports' in row['manual_next_step']
    summary = json.loads((out / 'summary.json').read_text())
    assert summary['rtp_media_streams'] == 1

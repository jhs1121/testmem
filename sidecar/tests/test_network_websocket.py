import json
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip('scapy')

FIXTURE = Path('/tmp/public-forensic-corpus/git/fnet/tests/data/websocket.pcap')


@pytest.mark.skipif(not FIXTURE.exists(), reason='public fnet WebSocket fixture not cloned')
def test_websocket_masking_fragmentation_and_permessage_deflate(tmp_path):
    out = tmp_path / 'out'
    worker = Path(__file__).resolve().parents[1] / 'macdfir_sidecar' / 'network_worker.py'
    completed = subprocess.run([sys.executable, str(worker), str(FIXTURE), str(out)], capture_output=True, text=True, timeout=90)
    assert completed.returncode == 0, completed.stderr[-1000:]
    rows = [json.loads(line) for line in (out / 'network_websocket_messages.jsonl').read_text().splitlines()]
    assert len(rows) == 5
    text = next(row for row in rows if row['opcode'] == 1 and row['sport'] == 40020)
    assert text['masked'] is True
    fragmented = next(row for row in rows if row['opcode'] == 2 and row['frame_count'] == 2)
    assert fragmented['wire_bytes'] == len(b'bin:flag{ws_fragment}')
    compressed = next(row for row in rows if row['compressed'])
    assert compressed['compression_result'] == 'permessage-deflate-inflated'
    assert compressed['wire_bytes'] == compressed['payload_bytes'] == 27
    assert compressed['payload_sha256'] != compressed['body_sha256']
    exported = Path(compressed['exported_path']).read_bytes()
    assert exported.startswith(b'K\xce\xcf')
    assert len(exported) == 27
    assert 'permessage-deflate' in compressed['manual_next_step']
    ping = next(row for row in rows if row['opcode'] == 9)
    assert ping['exported_path'] == ''
    server_text = next(row for row in rows if row['sport'] == 80)
    assert server_text['masked'] is False
    previews = '\n'.join(json.loads(line).get('decoded_preview', '') for line in (out / 'network_decoded_payloads.jsonl').read_text().splitlines())
    for expected in ('flag{ws_text}', 'bin:flag{ws_fragment}', 'compressed flag{ws_deflate}', 'welcome'):
        assert expected in previews
    summary = json.loads((out / 'summary.json').read_text())
    assert summary['websocket_messages'] == 5
    assert summary['websocket_text_messages'] == 2
    assert summary['websocket_compressed_messages'] == 1

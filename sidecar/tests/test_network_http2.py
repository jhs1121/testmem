import json
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip('scapy')
pytest.importorskip('hpack')

FIXTURE = Path('/tmp/public-forensic-corpus/git/fnet/tests/data/http2_deep.pcap')


@pytest.mark.skipif(not FIXTURE.exists(), reason='public fnet HTTP/2 fixture not cloned')
def test_http2_hpack_data_and_grpc_reconstruction(tmp_path):
    out = tmp_path / 'out'
    worker = Path(__file__).resolve().parents[1] / 'macdfir_sidecar' / 'network_worker.py'
    completed = subprocess.run([sys.executable, str(worker), str(FIXTURE), str(out)], capture_output=True, text=True, timeout=90)
    assert completed.returncode == 0, completed.stderr[-1000:]
    rows = [json.loads(line) for line in (out / 'network_http2_streams.jsonl').read_text().splitlines()]
    headers = [row for row in rows if row.get('kind') == 'http2_headers']
    bodies = [row for row in rows if row.get('kind') == 'http2_stream_data']
    assert len(headers) == 4
    assert len(bodies) == 4
    request = next(row for row in headers if row.get('sport') == 40100 and row.get('stream_id') == 1)
    assert [':path', '/flag{http2_deep}'] in request['headers']
    assert [':method', 'GET'] in request['headers']
    response = next(row for row in headers if row.get('sport') == 8448 and row.get('dport') == 40100)
    assert [':status', '200'] in response['headers']
    grpc_request = next(row for row in bodies if row.get('sport') == 40101)
    assert grpc_request['grpc_framed'] is True
    assert grpc_request['wire_bytes'] == 22
    assert grpc_request['body_bytes'] == 17
    assert Path(grpc_request['exported_path']).read_bytes().startswith(b'\x00\x00\x00\x00\x11')
    assert 'HPACK state' in grpc_request['manual_next_step']
    decoded_rows = [json.loads(line) for line in (out / 'network_decoded_payloads.jsonl').read_text().splitlines()]
    previews = '\n'.join(str(row.get('decoded_preview') or '') for row in decoded_rows)
    for expected in ('flag{http2_deep}', 'flag{http2_body}', 'flag{http2_response}', 'flag{grpc}'):
        assert expected in previews
    summary = json.loads((out / 'summary.json').read_text())
    assert summary['http2_stream_rows'] == 14
    assert summary['http2_header_blocks'] == 4
    assert summary['http2_data_streams'] == 4

import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

pytest.importorskip("scapy")

PCAP = Path('/tmp/public-forensic-corpus/git/tinhatinh__CTFWU/H7CTF 2026 Quals/patient-exfil/files/capture.pcap')
EXPECTED = 'H7CTF{6787b86cc777f426b9c0}'


@pytest.mark.skipif(not PCAP.exists(), reason='public H7CTF patient-exfil fixture not downloaded')
def test_public_indexed_base32_dns_tunnel_is_reassembled(tmp_path):
    script = Path(__file__).resolve().parents[1] / 'macdfir_sidecar' / 'network_worker.py'
    out = tmp_path / 'out'
    completed = subprocess.run([sys.executable, str(script), str(PCAP), str(out)], capture_output=True, text=True, timeout=90)
    assert completed.returncode == 0, completed.stderr[-1000:]
    rows = [json.loads(line) for line in (out / 'network_decoded_payloads.jsonl').read_text().splitlines()]
    dns_rows = [row for row in rows if row.get('kind') == 'dns_query_sequence_base32' and row.get('name') == 'sync.cdn-telemetry-lab.net']
    assert dns_rows
    row = dns_rows[0]
    assert row['sequence_count'] == 3
    assert row['sequences'] == [0, 1, 2]
    assert row['decoded_bytes'] == len(EXPECTED)
    assert row['decoded_preview'] == EXPECTED
    assert row['decoded_sha256'] == '4e0be10d12df245bb3b51c2863039b0130cb4c845590665a41f79bf4f343c760'

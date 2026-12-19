import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

pytest.importorskip("scapy")

PCAP = Path('/tmp/public-forensic-corpus/git/tinhatinh__CTFWU/CDCTF 2026/diggity-network/files/network_traffic_with_a_flag_in_there.pcapng')
REFERENCE = PCAP.parents[1] / 'analysis' / 'recovered_flag.png'
EXPECTED_SHA256 = '540817516af01796883ddd5a2cc490e012422cc17d3698ba60c51ae1247fb689'


@pytest.mark.skipif(not PCAP.exists(), reason='public CDCTF diggity-network fixture not downloaded')
def test_public_netcat_png_transfer_is_reassembled_byte_exactly(tmp_path):
    script = Path(__file__).resolve().parents[1] / 'macdfir_sidecar' / 'network_worker.py'
    out = tmp_path / 'out'
    completed = subprocess.run([sys.executable, str(script), str(PCAP), str(out)], capture_output=True, text=True, timeout=60)
    assert completed.returncode == 0, completed.stderr[-1000:]
    rows = [json.loads(line) for line in (out / 'network_raw_tcp_files.jsonl').read_text().splitlines()]
    assert len(rows) == 1
    row = rows[0]
    assert row['file_type'] == 'png'
    assert row['src'] == '172.21.0.3'
    assert row['dst'] == '172.21.0.2'
    assert row['packet_count'] == 30
    assert row['exported_bytes'] == 98061
    assert row['sha256'] == EXPECTED_SHA256
    export = Path(row['export_path'])
    assert export.read_bytes() == REFERENCE.read_bytes()
    assert 'Open the exported file manually' in row['manual_next_step']
    summary = json.loads((out / 'summary.json').read_text())
    assert summary['raw_tcp_file_transfers'] == 1

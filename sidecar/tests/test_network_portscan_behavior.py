import json
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip('scapy')

FIXTURE = Path('/tmp/public-forensic-corpus/git/w-index-m__syslog-analyzer/test_pcaps/attack_syn_portscan.pcap')


@pytest.mark.skipif(not FIXTURE.exists(), reason='public syslog-analyzer SYN scan fixture not cloned')
def test_syn_portscan_behavior_rows(tmp_path):
    out = tmp_path / 'out'
    worker = Path(__file__).resolve().parents[1] / 'macdfir_sidecar' / 'network_worker.py'
    completed = subprocess.run([sys.executable, str(worker), str(FIXTURE), str(out)], capture_output=True, text=True, timeout=60)
    assert completed.returncode == 0, completed.stderr[-500:]

    rows = [json.loads(line) for line in (out / 'network_portscan_behavior.jsonl').read_text().splitlines()]
    row = rows[0]
    assert row['src'] == '10.10.5.66' and row['dst'] == '10.10.5.10'
    assert row['scan_kind'] == 'half_open_syn_scan_or_filtered_probe'
    assert row['unique_destination_ports'] == 60
    assert row['open_reply_ports'] == [22, 53]
    assert row['service_names'] == ['dns', 'ssh']
    assert row['answer_candidate'] == '22,53'
    assert row['probes_per_second'] > 100
    assert 'half-open and connect scans look similar' in row['manual_next_step']

    summary = json.loads((out / 'summary.json').read_text())
    assert summary['attack_indicators'] >= 1

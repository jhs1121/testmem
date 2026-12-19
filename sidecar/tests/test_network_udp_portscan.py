import json
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip('scapy')

FIXTURE = Path('/tmp/public-forensic-corpus/git/w-index-m__syslog-analyzer/test_pcaps/attack_udp_scan.pcap')


@pytest.mark.skipif(not FIXTURE.exists(), reason='public syslog-analyzer UDP scan fixture not cloned')
def test_udp_portscan_icmp_correlation(tmp_path):
    out = tmp_path / 'out'
    worker = Path(__file__).resolve().parents[1] / 'macdfir_sidecar' / 'network_worker.py'
    completed = subprocess.run([sys.executable, str(worker), str(FIXTURE), str(out)], capture_output=True, text=True, timeout=60)
    assert completed.returncode == 0, completed.stderr[-500:]

    rows = [json.loads(line) for line in (out / 'network_portscan_behavior.jsonl').read_text().splitlines()]
    row = rows[0]
    assert row['kind'] == 'udp_portscan_behavior'
    assert row['src'] == '10.10.5.68' and row['dst'] == '10.10.5.12'
    assert row['scan_kind'] == 'sequential_udp_probe_scan'
    assert row['unique_destination_ports'] == 30
    assert row['port_ranges'] == ['1000-1029']
    assert row['icmp_port_unreachable_count'] == 12
    assert row['icmp_unreachable_ports'] == list(range(1000, 1012))
    assert row['possibly_open_or_filtered_ports'] == list(range(1012, 1030))
    assert row['small_payload_ratio'] == 1.0 and row['sequential_ratio'] == 1.0
    assert 'intrinsically ambiguous' in row['manual_next_step']
    summary = json.loads((out / 'summary.json').read_text())
    assert summary['attack_indicators'] >= 1

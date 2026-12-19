import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

pytest.importorskip('scapy')

from scapy.all import DNS, DNSQR, Ether, IP, UDP, PcapWriter

EXPECTED = 'TUCTF{wow_d0n1_yo3_l0V3_w1R3s@rk}'


def query_packet(label: str, txid: int, timestamp: float):
    packet = Ether() / IP(src='192.168.1.50', dst='8.8.8.8') / UDP(sport=5353, dport=53) / DNS(id=txid, qr=0, qd=DNSQR(qname=f'{label}.ordering.com'))
    packet.time = timestamp
    return packet


def test_unsequenced_dns_hex_fragments_use_timestamp_order(tmp_path):
    # Correct temporal order, deliberately written to the capture out of order.
    chunks = [
        ('54554354467b776f', 41, 0.000000),
        ('775f64306e315f79', 42, 0.000593),
        ('6f335f6c3056335f', 43, 0.001000),
        ('773152337340726b', 44, 0.001345),
        ('7d', 45, 0.001743),
    ]
    frame_order = [chunks[0], chunks[3], chunks[1], chunks[4], chunks[2]]
    pcap = tmp_path / 'dns.pcap'
    with PcapWriter(str(pcap), sync=True) as writer:
        for label, txid, timestamp in frame_order:
            writer.write(query_packet(label, txid, timestamp))
    out = tmp_path / 'out'
    script = Path(__file__).resolve().parents[1] / 'macdfir_sidecar' / 'network_worker.py'
    completed = subprocess.run([sys.executable, str(script), str(pcap), str(out)], capture_output=True, text=True, timeout=60)
    assert completed.returncode == 0, completed.stderr[-1000:]
    rows = [json.loads(line) for line in (out / 'network_decoded_payloads.jsonl').read_text().splitlines()]
    matches = [row for row in rows if row.get('kind') == 'dns_query_unsequenced_hex_timestamp_ordered' and row.get('decoded_preview') == EXPECTED]
    assert matches
    row = matches[0]
    assert row['fragment_count'] == 5
    assert row['order_hypothesis'] == 'timestamp'
    assert row['packet_indexes'] != sorted(row['packet_indexes'])
    assert 'ordering hypothesis' in row['order_manual_caveat']

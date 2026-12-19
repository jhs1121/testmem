import json
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip('scapy')
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import PcapWriter


def write_ddos_fixture(path: Path):
    victim = '10.0.55.200'
    pivot = '172.16.80.99'
    reflectors = ['198.51.100.22', '203.0.113.5', '192.0.2.17', '198.51.100.10', '203.0.113.88']
    packets = []
    epoch = 1_700_000_000.0

    def add(packet):
        nonlocal epoch
        epoch += 0.05
        packet.time = epoch
        packets.append(Ether(src='02:00:00:00:00:01', dst='02:00:00:00:00:02') / packet)

    # Small victim-appearing DNS ANY trigger queries and large reflected responses.
    for i in range(10):
        reflector = reflectors[i % len(reflectors)]
        add(IP(src=victim, dst=reflector) / UDP(sport=40000 + i, dport=53) / DNS(id=i, qr=0, qd=DNSQR(qname='big-record.example.org', qtype=255)))
    for i in range(50):
        reflector = reflectors[i % len(reflectors)]
        add(IP(src=reflector, dst=victim) / UDP(sport=53, dport=40000 + (i % 10)) / DNS(id=i, qr=1, qd=DNSQR(qname='big-record.example.org', qtype=255), an=DNSRR(rrname='big-record.example.org', type=16, rdata='A' * 850)))

    # A TCP SYN flood in which the pivot is one participant.
    syn_sources = [pivot] + [f'10.99.1.{i}' for i in range(2, 12)]
    for i in range(110):
        add(IP(src=syn_sources[i % len(syn_sources)], dst=victim) / TCP(sport=20000 + i, dport=443, flags='S', seq=1000 + i))

    # A loud ICMP vector that does not include the pivot.
    icmp_sources = [f'10.99.0.{i}' for i in range(2, 12)]
    for i in range(100):
        add(IP(src=icmp_sources[i % len(icmp_sources)], dst=victim) / ICMP(type=8, id=1, seq=i) / Raw(load=b'B' * 24))

    # DNS ANY orchestration by the pivot across multiple resolvers.
    for i in range(6):
        resolver = reflectors[:3][i % 3]
        add(IP(src=pivot, dst=resolver) / UDP(sport=53000 + i, dport=53) / DNS(id=500 + i, qr=0, qd=DNSQR(qname='big-record.example.org', qtype=255)))

    with PcapWriter(str(path), sync=True) as writer:
        for packet in packets:
            writer.write(packet)


def test_ddos_reflection_and_multivector_correlation(tmp_path):
    pcap = tmp_path / 'ddos.pcap'
    out = tmp_path / 'out'
    write_ddos_fixture(pcap)
    worker = Path(__file__).resolve().parents[1] / 'macdfir_sidecar' / 'network_worker.py'
    completed = subprocess.run([sys.executable, str(worker), str(pcap), str(out)], capture_output=True, text=True, timeout=60)
    assert completed.returncode == 0, completed.stderr[-1000:]

    rows = [json.loads(line) for line in (out / 'network_ddos_attack_patterns.jsonl').read_text().splitlines()]
    reflection = next(row for row in rows if row['kind'] == 'udp_reflection_amplification_flood')
    assert reflection['victim'] == '10.0.55.200'
    assert reflection['service'] == 'dns'
    assert reflection['incoming_packets'] >= 50
    assert reflection['reflector_count'] == 5
    assert reflection['outgoing_trigger_query_packets'] >= 10
    assert reflection['amplification_ratio_ip_total_length'] > 3
    assert reflection['answer_candidate'] == '10.0.55.200_5_reflectors'
    assert reflection['evidence_export'].endswith('.json')
    assert (out / reflection['evidence_export']).exists()

    syn = next(row for row in rows if row['kind'] == 'tcp_syn_flood')
    assert syn['distinct_sources'] == 11
    icmp = next(row for row in rows if row['kind'] == 'icmp_echo_flood')
    assert icmp['distinct_sources'] == 10
    orchestration = next(row for row in rows if row['kind'] == 'dns_any_amplification_orchestration')
    assert orchestration['orchestrator'] == '172.16.80.99'
    assert orchestration['resolver_count'] == 3

    correlation = next(row for row in rows if row['kind'] == 'ddos_multivector_correlation')
    assert correlation['pivot'] == '172.16.80.99'
    assert set(correlation['pivot_vectors']) == {'tcp_syn', 'dns_any'}
    assert correlation['decoy_vector'] == 'icmp'
    assert correlation['answer_candidate'] == 'decoy_icmp_pivot_172.16.80.99'
    assert (out / correlation['evidence_export']).exists()

    summary = json.loads((out / 'summary.json').read_text())
    assert summary['ddos_attack_pattern_rows'] == len(rows)
    assert summary['ddos_multivector_correlations'] == 1

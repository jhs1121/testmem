import base64
import json
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip('scapy.all')
from scapy.all import DNS, DNSQR, Ether, IP, UDP, Raw, wrpcap


def udp_packet(src, sport, dst, dport, payload, ts):
    pkt = Ether() / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport) / Raw(payload)
    pkt.time = ts
    return pkt


def dns_query(src, resolver, qname, ts, ident):
    pkt = Ether() / IP(src=src, dst=resolver) / UDP(sport=53000 + ident, dport=53) / DNS(id=ident, qr=0, qd=DNSQR(qname=qname, qtype=1))
    pkt.time = ts
    return pkt


def test_sequenced_dns_labels_recover_leafsync_and_keyed_verdant_udp_archive(tmp_path):
    packets = []
    resolver = '10.55.10.53'
    # LeafSync oracle: numbered base64 labels directly decode to the public flag.
    leaf_chunks = ['U2VjTGVh', 'ZntkbnNf', 'bGFiZWxz', 'X2hpZGVf', 'dGhlX3Ry', 'dXRofQ==']
    for index, chunk in enumerate(leaf_chunks, 1):
        packets.append(dns_query('10.20.30.15', '10.20.30.53', f'{index:02d}.{chunk}.sync-cache.training.local', 1.0 + index / 100, index))

    # Verdant oracle: another DNS label sequence carries the key, and UDP carries XORed base64.
    key = b'foliage'
    encoded_key = base64.b64encode(key).decode()
    key_chunks = [encoded_key[index:index + 4] for index in range(0, len(encoded_key), 4)]
    assert key_chunks == ['Zm9s', 'aWFn', 'ZQ==']
    for index, chunk in enumerate(key_chunks, 1):
        packets.append(dns_query('10.55.10.15', resolver, f'{index:02d}.{chunk}.alpha.verdant-lab.local', 2.0 + index / 100, 100 + index))

    flag = b'SecLeaf{multistage_network_forensics_mastery}'
    intermediate = base64.b64encode(flag)
    ciphertext = bytes(byte ^ key[index % len(key)] for index, byte in enumerate(intermediate))
    assert ciphertext.hex() == '335d3a033520330e35021d1503321e5f0d312f573c310b00315352090227081f020a1100350150183d3253150d3e2f1d3d545e040a52350905010050'
    chunks = [ciphertext[index:index + 6].hex() for index in range(0, len(ciphertext), 6)]
    for index, chunk in enumerate(chunks, 1):
        payload = f'channel=leafsync;source=research-27;seq={index:02d};chunk={chunk};status=queued\n'.encode()
        packets.append(udp_packet('10.55.10.27', 50000 + index, '198.51.100.77', 6060, payload, 3.0 + index / 100))

    pcap = tmp_path / 'dns-udp-chain.pcap'
    wrpcap(str(pcap), packets)
    out = tmp_path / 'out'
    worker = Path(__file__).resolve().parents[1] / 'macdfir_sidecar' / 'network_worker.py'
    result = subprocess.run([sys.executable, str(worker), str(pcap), str(out)], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr + result.stdout

    dns_rows = [json.loads(line) for line in (out / 'network_dns_label_exfiltration.jsonl').read_text().splitlines()]
    assert len(dns_rows) == 2
    leaf = next(row for row in dns_rows if row['domain_suffix'] == 'sync-cache.training.local')
    assert leaf['fragment_count'] == 6
    assert leaf['encoding'] == 'base64'
    assert leaf['answer_candidate'] == 'SecLeaf{dns_labels_hide_the_truth}'
    assert (out / leaf['payload_export']).read_bytes() == b'SecLeaf{dns_labels_hide_the_truth}'
    key_row = next(row for row in dns_rows if row['domain_suffix'] == 'alpha.verdant-lab.local')
    assert key_row['decoded_preview'].startswith('<withheld: recovered key material')
    assert key_row['key_material_withheld'] is True
    assert 'foliage' not in json.dumps(key_row)

    udp_rows = [json.loads(line) for line in (out / 'network_udp_channel_chunks.jsonl').read_text().splitlines()]
    assert len(udp_rows) == 1
    assert udp_rows[0]['channel'] == 'leafsync'
    assert udp_rows[0]['chunk_count'] == 10
    assert udp_rows[0]['contiguous_sequence_order'] is True
    assert (out / udp_rows[0]['ciphertext_export']).read_bytes() == ciphertext

    chains = [json.loads(line) for line in (out / 'network_dns_udp_chains.jsonl').read_text().splitlines()]
    assert len(chains) == 1
    chain = chains[0]
    assert chain['answer_candidate'] == flag.decode()
    assert chain['flag_candidate'] == flag.decode()
    assert 'foliage' not in json.dumps(chain)
    evidence = json.loads((out / chain['evidence_export']).read_text())
    assert evidence['transform_chain'] == ['dns-sequenced-label-key-recovery', 'udp-channel-seq-hex-concat', 'repeating-key-xor', 'base64-decode']
    assert (out / evidence['xored_intermediate']).read_bytes() == intermediate
    assert (out / evidence['decoded_plaintext']).read_bytes() == flag
    controlled = out / evidence['controlled_key_export']
    assert controlled.read_text().strip() == 'foliage'
    assert controlled.stat().st_mode & 0o777 == 0o600

    summary = json.loads((out / 'summary.json').read_text())
    assert summary['dns_sequenced_label_rows'] == 2
    assert summary['udp_channel_chunk_transfers'] == 1
    assert summary['dns_udp_chain_rows'] == 1

import base64
import json
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip('scapy.all')
from scapy.all import Ether, IP, TCP, Raw, wrpcap


def tcp_packet(src, sport, dst, dport, flags, seq, ack=0, payload=b'', ts=1.0):
    pkt = Ether() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack)
    if payload:
        pkt = pkt / Raw(payload)
    pkt.time = ts
    return pkt


def test_manifest_mail_key_tcp_record_blob_chain_decodes_public_blackroot_oracle(tmp_path):
    client = '10.88.12.15'
    docs = '10.88.12.80'
    mail_client = '10.88.12.22'
    mail_server = '10.88.12.25'
    archive = '198.51.100.144'

    flag = b'SecLeaf{exported_objects_reveal_the_archive_key}'
    intermediate = base64.b64encode(flag)
    key = b'rootleaf'
    ciphertext = bytes(byte ^ key[index % len(key)] for index, byte in enumerate(intermediate))
    assert ciphertext.hex() == '275d391e3822370e28011b18092d231011013d18362358102b021f183556331c2a5c25180808370e102956440d2237002b37251e0d220d5428395606363d0d5f'

    packets = []
    # HTTP manifest.
    request = b'GET /exports/ledger-sync.manifest HTTP/1.1\r\nHost: docs.blackroot.internal\r\n\r\n'
    manifest = b'artifact=ledger-sync-2026\nencoding=base64\nkey_source=mail:archive-notice\nnext_service=tcp/4711\n'
    response = b'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: ' + str(len(manifest)).encode() + b'\r\n\r\n' + manifest
    packets.extend([
        tcp_packet(client, 40000, docs, 80, 'S', 1000, ts=1.0),
        tcp_packet(docs, 80, client, 40000, 'SA', 5000, 1001, ts=1.1),
        tcp_packet(client, 40000, docs, 80, 'PA', 1001, 5001, request, 1.2),
        tcp_packet(docs, 80, client, 40000, 'PA', 5001, 1001 + len(request), response, 1.3),
    ])

    # SMTP archive notice carrying the key.
    message = (b'From: archive-notice@blackroot.internal\r\n'
               b'To: operations@blackroot.internal\r\n'
               b'Subject: archive notice\r\n'
               b'Content-Type: text/plain\r\n\r\n'
               b'Archive route confirmed.\r\nRecovery key: rootleaf\r\nUse the key only with the ledger synchronization service.\r\n')
    smtp = (b'EHLO ops\r\nMAIL FROM:<archive-notice@blackroot.internal>\r\n'
            b'RCPT TO:<operations@blackroot.internal>\r\nDATA\r\n' + message + b'\r\n.\r\nQUIT\r\n')
    packets.extend([
        tcp_packet(mail_client, 41000, mail_server, 25, 'S', 2000, ts=2.0),
        tcp_packet(mail_server, 25, mail_client, 41000, 'SA', 8000, 2001, ts=2.1),
        tcp_packet(mail_client, 41000, mail_server, 25, 'PA', 2001, 8001, smtp, 2.2),
    ])

    # Custom TCP/4711 ordered record blob transfer.
    chunks = [ciphertext[index:index + 7].hex() for index in range(0, len(ciphertext), 7)]
    blob_lines = ''.join(f'record={ordinal:02d};blob={chunk};state=ready\n' for ordinal, chunk in enumerate(chunks, 1)).encode() + b'commit=true\n'
    packets.extend([
        tcp_packet(client, 42000, archive, 4711, 'S', 3000, ts=3.0),
        tcp_packet(archive, 4711, client, 42000, 'SA', 9000, 3001, ts=3.1),
        tcp_packet(archive, 4711, client, 42000, 'PA', 9001, 3001, blob_lines, 3.2),
    ])

    pcap = tmp_path / 'blackroot.pcap'
    wrpcap(str(pcap), packets)
    out = tmp_path / 'out'
    worker = Path(__file__).resolve().parents[1] / 'macdfir_sidecar' / 'network_worker.py'
    result = subprocess.run([sys.executable, str(worker), str(pcap), str(out)], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr + result.stdout

    blobs = [json.loads(line) for line in (out / 'network_record_blob_transfers.jsonl').read_text().splitlines()]
    assert len(blobs) == 1
    assert blobs[0]['record_count'] == 10
    assert blobs[0]['contiguous_record_order'] is True
    assert blobs[0]['ciphertext_bytes'] == len(ciphertext)
    assert (out / blobs[0]['ciphertext_export']).read_bytes() == ciphertext

    rows = [json.loads(line) for line in (out / 'network_cross_protocol_chains.jsonl').read_text().splitlines()]
    assert len(rows) == 1
    row = rows[0]
    assert row['kind'] == 'cross_protocol_manifest_keyed_archive'
    assert row['artifact'] == 'ledger-sync-2026'
    assert row['service_port'] == 4711
    assert row['flag_candidate'] == flag.decode()
    assert row['answer_candidate'] == flag.decode()
    assert 'rootleaf' not in json.dumps(row)
    evidence = json.loads((out / row['evidence_export']).read_text())
    assert evidence['transform_chain'] == ['ordered-record-hex-concat', 'repeating-key-xor', 'base64-decode']
    assert (out / evidence['xored_intermediate']).read_bytes() == intermediate
    assert (out / evidence['decoded_plaintext']).read_bytes() == flag
    controlled = out / evidence['controlled_key_export']
    assert controlled.read_text().strip() == 'rootleaf'
    assert controlled.stat().st_mode & 0o777 == 0o600
    handoff = (out / row['analyst_handoff']).read_text()
    assert 'ordered `record=N;blob=<hex>` chunks' in handoff

    summary = json.loads((out / 'summary.json').read_text())
    assert summary['record_blob_transfers'] == 1
    assert summary['cross_protocol_chain_rows'] == 1

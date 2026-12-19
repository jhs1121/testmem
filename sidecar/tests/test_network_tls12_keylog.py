import hashlib
import hmac
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip('scapy')
pytest.importorskip('cryptography')
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402
from scapy.all import Ether, IP, TCP, Raw, wrpcap  # noqa: E402


def prf(secret, label, seed, length, digest='sha256'):
    result = b''
    a = hmac.new(secret, label + seed, digest).digest()
    while len(result) < length:
        result += hmac.new(secret, a + label + seed, digest).digest()
        a = hmac.new(secret, a, digest).digest()
    return result[:length]


def rec(record_type, payload, version=b'\x03\x03'):
    return bytes([record_type]) + version + len(payload).to_bytes(2, 'big') + payload


def handshake(message_type, body):
    return rec(22, bytes([message_type]) + len(body).to_bytes(3, 'big') + body)


def encrypt_record(key, static_iv, sequence, plaintext, explicit):
    aad = sequence.to_bytes(8, 'big') + b'\x17\x03\x03' + len(plaintext).to_bytes(2, 'big')
    encrypted = AESGCM(key).encrypt(static_iv + explicit, plaintext, aad)
    return rec(23, explicit + encrypted)


def test_tls12_client_random_keylog_decrypts_gcm_stream(tmp_path):
    client_random = bytes.fromhex('11' * 32)
    server_random = bytes.fromhex('22' * 32)
    master = bytes.fromhex('33' * 48)
    key_block = prf(master, b'key expansion', server_random + client_random, 40)
    client_key, server_key = key_block[:16], key_block[16:32]
    client_iv, server_iv = key_block[32:36], key_block[36:40]

    client_hello_body = b'\x03\x03' + client_random + b'\x00' + b'\x00\x02\xc0\x2f' + b'\x01\x00'
    server_hello_body = b'\x03\x03' + server_random + b'\x00' + b'\xc0\x2f' + b'\x00'
    client_plaintext = b'GET /secret HTTP/1.1\r\nHost: example.test\r\n\r\n'
    server_plaintext = b'HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nFLAG'
    client_wire = handshake(1, client_hello_body) + encrypt_record(client_key, client_iv, 0, client_plaintext, b'12345678')
    server_wire = handshake(2, server_hello_body) + encrypt_record(server_key, server_iv, 0, server_plaintext, b'abcdefgh')

    frames = [
        Ether() / IP(src='10.0.0.2', dst='10.0.0.1') / TCP(sport=4444, dport=443, flags='S', seq=1000),
        Ether() / IP(src='10.0.0.1', dst='10.0.0.2') / TCP(sport=443, dport=4444, flags='SA', seq=2000),
        Ether() / IP(src='10.0.0.2', dst='10.0.0.1') / TCP(sport=4444, dport=443, flags='PA', seq=1001) / Raw(load=client_wire),
        Ether() / IP(src='10.0.0.1', dst='10.0.0.2') / TCP(sport=443, dport=4444, flags='PA', seq=2001) / Raw(load=server_wire),
    ]
    pcap = tmp_path / 'tls12.pcap'
    wrpcap(str(pcap), frames)
    out = tmp_path / 'out'
    out.mkdir()
    (out / 'keys.log').write_text(f'CLIENT_RANDOM {client_random.hex()} {master.hex()}\n')
    worker = Path(__file__).resolve().parents[1] / 'macdfir_sidecar' / 'network_worker.py'
    completed = subprocess.run([sys.executable, str(worker), str(pcap), str(out)], capture_output=True, text=True, timeout=60)
    assert completed.returncode == 0, completed.stderr[-900:]

    rows = [json.loads(line) for line in (out / 'network_tls12_decrypted_records.jsonl').read_text().splitlines()]
    good = [row for row in rows if row.get('kind') == 'tls12_decrypted_record']
    assert len(good) == 2
    assert {row['direction_role'] for row in good} == {'client', 'server'}
    assert all(row['cipher_suite'] == 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256' for row in good)
    assert not [row for row in rows if row.get('kind') == 'tls12_decryption_gap']
    assert not any(master.hex() in json.dumps(row) for row in rows)

    decoded = [json.loads(line) for line in (out / 'network_decoded_payloads.jsonl').read_text().splitlines()]
    tls_rows = [row for row in decoded if row.get('kind') == 'tls12_decrypted_application_stream']
    previews = '\n'.join(row.get('decoded_preview', '') for row in tls_rows)
    assert 'GET /secret HTTP/1.1' in previews
    assert 'HTTP/1.1 200 OK' in previews
    assert any(Path(row.get('exported_path', '')).exists() for row in tls_rows)
    summary = json.loads((out / 'summary.json').read_text())
    assert summary['tls12_decrypted_records'] == 2
    assert summary['tls12_decryption_gaps'] == 0

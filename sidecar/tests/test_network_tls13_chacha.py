import json
import pytest

pytest.importorskip("scapy")
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from scapy.all import Ether, IP, TCP, Raw, wrpcap
from macdfir_sidecar.network_worker import tls13_hkdf_expand_label, tls13_record_nonce


def rec(record_type, payload):
    return bytes([record_type]) + b'\x03\x03' + len(payload).to_bytes(2, 'big') + payload


def handshake(message_type, body):
    msg = bytes([message_type]) + len(body).to_bytes(3, 'big') + body
    return rec(22, msg)


def encrypt_tls13_chacha(secret, sequence, content, inner_type=23):
    key = tls13_hkdf_expand_label(secret, 'key', b'', 32)
    iv = tls13_hkdf_expand_label(secret, 'iv', b'', 12)
    inner = content + bytes([inner_type])
    # Ciphertext length is inner plaintext plus the 16-byte Poly1305 tag.
    header = bytes([23]) + b'\x03\x03' + (len(inner) + 16).to_bytes(2, 'big')
    ciphertext = ChaCha20Poly1305(key).encrypt(tls13_record_nonce(iv, sequence), inner, header)
    return header + ciphertext


def test_tls13_chacha20_poly1305_keylog_decrypts_both_directions(tmp_path):
    client_random = bytes.fromhex('aa' * 32)
    client_secret = bytes.fromhex('bb' * 32)
    server_secret = bytes.fromhex('cc' * 32)
    client_hello_body = b'\x03\x03' + client_random + b'\x00' + b'\x00\x02\x13\x03' + b'\x01\x00'
    client_plaintext = b'GET /tls13-chacha HTTP/1.1\r\nHost: chacha13.test\r\n\r\n'
    server_plaintext = b'HTTP/1.1 200 OK\r\n\r\nTLS13-CHACHA-FLAG'
    client_wire = handshake(1, client_hello_body) + encrypt_tls13_chacha(client_secret, 0, client_plaintext)
    updated_client_secret = tls13_hkdf_expand_label(client_secret, 'traffic upd', b'', len(client_secret))
    client_wire += encrypt_tls13_chacha(updated_client_secret, 0, b'POST /after-key-update HTTP/1.1\r\n\r\n')
    server_wire = encrypt_tls13_chacha(server_secret, 0, server_plaintext)

    frames = [
        Ether() / IP(src='10.0.0.2', dst='10.0.0.1') / TCP(sport=4444, dport=443, flags='S', seq=1000),
        Ether() / IP(src='10.0.0.1', dst='10.0.0.2') / TCP(sport=443, dport=4444, flags='SA', seq=2000),
        Ether() / IP(src='10.0.0.2', dst='10.0.0.1') / TCP(sport=4444, dport=443, flags='PA', seq=1001) / Raw(load=client_wire),
        Ether() / IP(src='10.0.0.1', dst='10.0.0.2') / TCP(sport=443, dport=4444, flags='PA', seq=2001) / Raw(load=server_wire),
    ]
    pcap = tmp_path / 'tls13chacha.pcap'
    wrpcap(str(pcap), frames)
    out = tmp_path / 'out'
    out.mkdir()
    (out / 'keys.log').write_text(
        f'CLIENT_TRAFFIC_SECRET_0 {client_random.hex()} {client_secret.hex()}\n'
        f'SERVER_TRAFFIC_SECRET_0 {client_random.hex()} {server_secret.hex()}\n'
    )
    worker = Path(__file__).resolve().parents[1] / 'macdfir_sidecar' / 'network_worker.py'
    completed = subprocess.run([sys.executable, str(worker), str(pcap), str(out)], capture_output=True, text=True, timeout=60)
    assert completed.returncode == 0, completed.stderr[-900:]

    rows = [json.loads(line) for line in (out / 'network_tls13_decrypted_records.jsonl').read_text().splitlines()]
    good = [row for row in rows if row.get('kind') == 'tls13_decrypted_record']
    assert len(good) == 3
    assert all(row['cipher_suite'] == 'chacha20-poly1305-sha256' for row in good)
    assert any('/traffic-upd-1' in row['secret_label'] for row in good)
    assert not [row for row in rows if row.get('kind') == 'tls13_decryption_gap']
    decoded = [json.loads(line) for line in (out / 'network_decoded_payloads.jsonl').read_text().splitlines()]
    previews = '\n'.join(row.get('decoded_preview', '') for row in decoded if row.get('kind') == 'tls13_decrypted_application_data')
    assert 'GET /tls13-chacha HTTP/1.1' in previews
    assert 'TLS13-CHACHA-FLAG' in previews
    assert 'POST /after-key-update HTTP/1.1' in previews
    assert client_secret.hex() not in json.dumps(rows)
    assert server_secret.hex() not in json.dumps(rows)

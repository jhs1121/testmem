import base64
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

pytest.importorskip("scapy")
from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Raw
from scapy.utils import PcapWriter


def post(body: bytes) -> bytes:
    return b'POST /upload HTTP/1.1\r\nHost: c2.example\r\nContent-Type: text/plain\r\n\r\n' + body


def test_digit_context_xor_key_recovers_fragmented_http_post_payload(tmp_path):
    plaintext = b'picoCTF{rogue_cell_tower_test}\n'
    key = b'89012345'
    encrypted = bytes(byte ^ key[index % len(key)] for index, byte in enumerate(plaintext))
    encoded = base64.b64encode(encrypted)
    capture = tmp_path / 'rogue.pcap'
    with PcapWriter(str(capture), sync=True) as writer:
        writer.write(IP(src='10.0.0.20', dst='255.255.255.255') / UDP(sport=55000, dport=55000) / Raw(load=b'CELL IMSI=123456789012345'))
        midpoint = len(encoded) // 2
        seq = 100
        for part in (encoded[:midpoint], encoded[midpoint:]):
            writer.write(IP(src='10.0.0.10', dst='10.0.0.20') / TCP(sport=40000, dport=80, seq=seq, flags='PA') / Raw(load=post(part)))
            seq += len(post(part))
    out = tmp_path / 'out'
    script = Path(__file__).resolve().parents[1] / 'macdfir_sidecar' / 'network_worker.py'
    completed = subprocess.run([sys.executable, str(script), str(capture), str(out)], capture_output=True, text=True, timeout=60)
    assert completed.returncode == 0, completed.stderr[-1000:]
    rows = [json.loads(line) for line in (out / 'network_http_post_reassembly.jsonl').read_text().splitlines()]
    assert rows[0]['fragment_count'] == 2
    assert rows[0]['xor_digit_key_candidate'] is True
    assert rows[0]['xor_key_provenance'].startswith('last-8-digits')
    assert rows[0]['answer_candidate'] == 'picoCTF{rogue_cell_tower_test}'
    assert Path(rows[0]['xor_plaintext_export']).read_bytes() == plaintext
    assert key.decode() not in json.dumps(rows)

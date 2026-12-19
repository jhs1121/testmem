import json
import struct
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip('scapy')
from scapy.all import Ether, IP, TCP, Raw, wrpcap  # noqa: E402


def xor_bytes(data: bytes, key: bytes) -> bytes:
    return bytes(value ^ key[index % len(key)] for index, value in enumerate(data))


def tlv(tlv_type: int, value: bytes) -> bytes:
    return struct.pack('>II', len(value) + 8, tlv_type) + value


def modern_packet(ptype: int = 0) -> bytes:
    payload_tlvs = (
        tlv(0x00020001, struct.pack('>I', 1010)) +
        tlv(0x00010002, b'12345678901234567890123456789012\x00') +
        tlv(0x0001000A, b'C:\\windows\\system32\x00')
    )
    inner = struct.pack('>II', len(payload_tlvs) + 8, ptype) + payload_tlvs
    wire = bytes(range(16)) + struct.pack('>I', 0) + inner
    key = b'\x37\x41\x5e\x02'
    return key + xor_bytes(wire, key)


def test_meterpreter_xor_tlv_detection(tmp_path):
    packet = modern_packet()
    frames = [
        Ether() / IP(src='10.0.0.2', dst='10.0.0.1') / TCP(sport=4444, dport=443, flags='S', seq=1000),
        Ether() / IP(src='10.0.0.1', dst='10.0.0.2') / TCP(sport=443, dport=4444, flags='SA', seq=2000),
        Ether() / IP(src='10.0.0.2', dst='10.0.0.1') / TCP(sport=4444, dport=443, flags='PA', seq=1001) / Raw(load=packet),
    ]
    pcap = tmp_path / 'meterpreter.pcap'
    wrpcap(str(pcap), frames)
    out = tmp_path / 'out'
    worker = Path(__file__).resolve().parents[1] / 'macdfir_sidecar' / 'network_worker.py'
    completed = subprocess.run([sys.executable, str(worker), str(pcap), str(out)], capture_output=True, text=True, timeout=60)
    assert completed.returncode == 0, completed.stderr[-800:]

    rows = [json.loads(line) for line in (out / 'network_meterpreter_packets.jsonl').read_text().splitlines()]
    row = rows[0]
    assert row['version'] == 'modern'
    assert row['packet_kind'] == 'request'
    assert row['command_id'] == 1010
    assert row['command_name'] == 'core_loadlib'
    assert row['xor_key_hex'] == '37415e02'
    assert row['decrypt_status'] == 'plaintext'
    assert 'C:\\windows\\system32' in row['answer_candidate']
    assert 'COMMAND_ID' in row['tlv_names'] and 'REQUEST_ID' in row['tlv_names']
    assert Path(row['exported_plaintext_path']).read_bytes() == Path(row['exported_plaintext_path']).read_bytes()
    assert 'do not execute exported channel data' in row['manual_next_step']

    decoded = [json.loads(line) for line in (out / 'network_decoded_payloads.jsonl').read_text().splitlines()]
    assert any(item.get('kind') == 'meterpreter_tlv_plaintext' for item in decoded)
    summary = json.loads((out / 'summary.json').read_text())
    assert summary['attack_indicators'] >= 1
    assert summary['meterpreter_packets'] == 1

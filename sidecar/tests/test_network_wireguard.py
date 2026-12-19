import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

pytest.importorskip("scapy")
from macdfir_sidecar.network_worker import parse_wireguard_datagram


def test_wireguard_handshake_and_transport_metadata_are_extracted():
    initiation = (1).to_bytes(4, 'little') + (7).to_bytes(4, 'little') + bytes(range(140))
    row = parse_wireguard_datagram(initiation)
    assert row['wireguard_message_type'] == 'handshake-initiation'
    assert row['sender_index'] == 7
    assert 'encrypted_static_sha256' in row
    transport = (4).to_bytes(4, 'little') + (9).to_bytes(4, 'little') + (123).to_bytes(8, 'little') + b'ciphertext-cipher1234'
    row = parse_wireguard_datagram(transport)
    assert row['wireguard_message_type'] == 'transport-data'
    assert row['receiver_index'] == 9
    assert row['counter'] == 123
    assert row['encrypted_payload_length'] == len(b'ciphertext-cipher1234')
    assert 'cryptographically protected' in row['manual_next_step']


def test_wireguard_rejects_invalid_lengths():
    assert parse_wireguard_datagram((1).to_bytes(4, 'little') + b'x') is None
    assert parse_wireguard_datagram((9).to_bytes(4, 'little') + b'x' * 100) is None

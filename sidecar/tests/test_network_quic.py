import sys

sys.path.insert(0, '/home/ubuntu/repos/macdfir/sidecar')

import pytest

pytest.importorskip("scapy")
from macdfir_sidecar.network_worker import parse_quic_long_header, quic_varint


def test_quic_initial_long_header_metadata_is_extracted():
    dcid = bytes.fromhex('0011223344556677')
    scid = bytes.fromhex('8899aabb')
    packet = bytes([0xC0]) + (1).to_bytes(4, 'big') + bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid + b"\x00" + b"\x04" + b"\x00abc"
    row = parse_quic_long_header(packet)
    assert row is not None
    assert row['long_packet_type'] == 'initial'
    assert row['quic_version'] == '0x1'
    assert row['dcid'] == dcid.hex()
    assert row['scid'] == scid.hex()
    assert row['token_length'] == 0
    assert row['packet_number_and_payload_length'] == 4
    assert 'remain encrypted' in row['manual_next_step']


def test_quic_varint_two_byte_form():
    encoded = bytes([0x40 | 0x3, 0xE8])
    assert quic_varint(encoded, 0) == (1000, 2)

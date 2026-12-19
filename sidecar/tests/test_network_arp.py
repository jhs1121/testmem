import sys

sys.path.insert(0, '/home/ubuntu/repos/macdfir/sidecar')

import pytest

pytest.importorskip("scapy")
from macdfir_sidecar.network_worker import parse_arp_frame


def test_arp_request_identity_fields_are_extracted():
    sender_mac = bytes.fromhex('001122334455')
    target_mac = b'\x00' * 6
    arp = (
        (1).to_bytes(2, 'big') + (0x0800).to_bytes(2, 'big') + bytes([6, 4]) + (1).to_bytes(2, 'big') +
        sender_mac + bytes([10, 0, 0, 2]) + target_mac + bytes([10, 0, 0, 1])
    )
    frame = target_mac + sender_mac + b'\x08\x06' + arp
    row = parse_arp_frame(frame)
    assert row is not None
    assert row['operation'] == 'request'
    assert row['sender_mac'] == '00:11:22:33:44:55'
    assert row['sender_ip'] == '10.0.0.2'
    assert row['target_ip'] == '10.0.0.1'
    assert row['gratuitous'] is False

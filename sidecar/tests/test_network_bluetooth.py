import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

pytest.importorskip("scapy")
from macdfir_sidecar.network_worker import parse_ble_ad_structures, parse_hci_h4_frame, scan_hci_h4_frames


def test_ble_advertising_report_extracts_address_name_uuid_and_rssi():
    ad = bytes([5, 9]) + b'test' + bytes([3, 3, 0x0f, 0x18])
    report = bytes([0x02, 1, 0, 1]) + bytes.fromhex('665544332211') + bytes([len(ad)]) + ad + bytes([0xC4])
    frame = bytes([4, 0x3E, len(report)]) + report
    row = parse_hci_h4_frame(frame)
    assert row['kind'] == 'ble_advertising_report'
    item = row['reports'][0]
    assert item['address'] == '11:22:33:44:55:66'
    assert item['complete_local_name'] == 'test'
    assert item['service_uuids'] == ['180f']
    assert item['rssi_dbm'] == -60
    assert 'not identity proof' in row['manual_next_step']


def test_hci_command_and_scan_with_prefix():
    frame = bytes([1, 0x0C, 0x20, 2, 1, 0])
    row = parse_hci_h4_frame(frame)
    assert row['operation'] == 'le-set-scan-enable'
    assert row['parameter_sha256']
    rows = scan_hci_h4_frames(b'\x00\x00' + frame)
    assert rows and rows[0]['capture_offset'] == 2


def test_ble_ad_structure_parser():
    parsed = parse_ble_ad_structures(bytes([2, 1, 6, 4, 9]) + b'dev')
    assert parsed['flags'] == '06'
    assert parsed['complete_local_name'] == 'dev'

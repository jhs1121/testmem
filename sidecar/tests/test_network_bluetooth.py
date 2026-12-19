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


def test_att_read_response_value_format_has_no_handle_field(tmp_path):
    import json
    import subprocess
    from macdfir_sidecar.bluetooth_acl_forensics import analyze_bluetooth_acl_payloads

    # ATT Read Response is opcode + value, unlike notifications/writes which include a handle.
    payload = bytes.fromhex("080004000b") + b"flag{x}"
    rows, stats = analyze_bluetooth_acl_payloads([{"timestamp": "t", "packet_index": 0, "connection_handle": 64, "pb_flag": 2, "hci_direction": "controller-to-host", "payload": payload}], tmp_path)
    att = next(row for row in rows if row["kind"] == "bluetooth_att_value")
    assert att["att_value_preview"] == "flag{x}"
    assert "att_handle" not in att
    assert stats["att_values"] == 1
    assert (tmp_path / "bluetooth_acl_group_0001.bin").exists()


def test_public_bluetooth_fixture_exports_exact_att_values(tmp_path):
    source = Path("/tmp/public-forensic-corpus/git/fnet/tests/data/bluetooth.pcap")
    if not source.exists():
        return
    import json
    import subprocess
    worker = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "network_worker.py"
    subprocess.run([sys.executable, str(worker), str(source), str(tmp_path)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
    rows = [json.loads(line) for line in (tmp_path / "network_bluetooth_acl_payloads.jsonl").read_text().splitlines()]
    values = [row.get("att_value_preview") for row in rows if row.get("kind") == "bluetooth_att_value"]
    assert "flag{ble_ctf}" in values
    assert "Device Name" in values
    summary = next(row for row in rows if row.get("kind") == "bluetooth_acl_payload_summary")
    assert "flag{ble_ctf}" in summary["printable_strings"]
    assert summary["export_path"].endswith(".bin")
    assert "not proof of application-layer message ordering" in summary["manual_next_step"]

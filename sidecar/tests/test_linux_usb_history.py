import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.linux_artifacts import parse_usb_log


def test_linux_usb_history_reconstructs_connect_identity_mass_storage_and_disconnect():
    text = """Jun  4 10:00:01 host kernel: usb 1-2: new high-speed USB device number 5 using xhci_hcd
Jun  4 10:00:02 host kernel: usb 1-2: New USB device found, idVendor=0781, idProduct=5567, bcdDevice=1.00
Jun  4 10:00:02 host kernel: usb 1-2: Product: Cruzer Blade
Jun  4 10:00:02 host kernel: usb 1-2: Manufacturer: SanDisk
Jun  4 10:00:02 host kernel: usb 1-2: SerialNumber: SERIAL123
Jun  4 10:00:03 host kernel: usb-storage 1-2:1.0: USB Mass Storage device detected
Jun  4 10:00:04 host kernel: sd 3:0:0:0: [sdb] Attached SCSI removable disk
Jun  4 10:05:00 host kernel: usb 1-2: USB disconnect, device number 5
"""
    rows = parse_usb_log('/var/log/syslog', text, 2024)
    assert any(row['event_type'] == 'usb-connect' and row['device_number'] == '5' for row in rows)
    assert any(row['event_type'] == 'usb-block-device-correlation-hint' and row['block_device'] == 'sdb' for row in rows)
    summary = next(row for row in rows if row['event_type'] == 'usb-device-summary')
    assert summary['id_vendor'] == '0781'
    assert summary['id_product'] == '5567'
    assert summary['manufacturer'] == 'SanDisk'
    assert summary['product'] == 'Cruzer Blade'
    assert summary['serial_number'] == 'SERIAL123'
    assert summary['mass_storage'] is True
    assert any(row['event_type'] == 'usb-disconnect' for row in rows)
    assert 'spoofed' in summary['manual_next_step']

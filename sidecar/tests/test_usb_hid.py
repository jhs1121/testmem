import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

try:
    from macdfir_sidecar.network_worker import parse_usbmon_hid_report
except ModuleNotFoundError:
    parse_usbmon_hid_report = None



class UsbHidTest(unittest.TestCase):
    def test_usbmon_mmapped_keyboard_frame(self):
        if parse_usbmon_hid_report is None:
            self.skipTest("scapy unavailable in host python")
        frame = bytes.fromhex(
            "020000000088ffff4301810a01002d0000000000000000003075000000000000080000000800000000000000000000000a00000000000000000000000000000002000b0000000000"
        )
        report = parse_usbmon_hid_report(frame)
        self.assertIsNotNone(report)
        self.assertEqual(report["modifiers"], 2)
        self.assertEqual(report["keys"], [0x0B])
        self.assertEqual(report["report_length"], 8)

    def test_network_worker_decodes_usbmon_keyboard_capture(self):
        python = Path("/home/ubuntu/.macdfir/toolchain/venvs/network-tools/bin/python")
        source = Path("/tmp/usbtests/afterimage/usb_capture.pcap")
        if not python.exists() or not source.exists():
            self.skipTest("network worker fixture or toolchain unavailable")
        output = Path("/tmp/macdfir-usbhid-unit")
        shutil.rmtree(output, ignore_errors=True)
        output.mkdir()
        completed = subprocess.run([str(python), str(Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "network_worker.py"), str(source), str(output)], capture_output=True, text=True, timeout=30)
        self.assertEqual(completed.returncode, 0, completed.stderr[-500:])
        rows = [json.loads(line) for line in (output / "network_usb_hid.jsonl").read_text().splitlines() if line.strip()]
        self.assertTrue(any("THJCC{hid_k3y5tr0k3_l34k}" in row.get("typed_text", "") for row in rows))
        shutil.rmtree(output, ignore_errors=True)


    def test_usbmon_keyboard_cursor_editing(self):
        python = Path("/home/ubuntu/.macdfir/toolchain/venvs/network-tools/bin/python")
        source = Path("/tmp/public-forensic-corpus/git/BarSides__TRISS_CTF_2026/Forensics/Advanced/files/keyboard.pcap")
        if not python.exists() or not source.exists():
            self.skipTest("TRISS USB keyboard fixture or network toolchain unavailable")
        output = Path("/tmp/macdfir-usbhid-cursor-unit")
        shutil.rmtree(output, ignore_errors=True)
        output.mkdir()
        completed = subprocess.run([str(python), str(Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "network_worker.py"), str(source), str(output)], capture_output=True, text=True, timeout=30)
        self.assertEqual(completed.returncode, 0, completed.stderr[-500:])
        rows = [json.loads(line) for line in (output / "network_usb_hid.jsonl").read_text().splitlines() if line.strip()]
        typed = next(row.get("typed_text", "") for row in rows if row.get("kind") == "usb_hid_keyboard_stream")
        self.assertIn("Monongahela_R1ver!1758", typed)
        self.assertNotIn("Monongahlae_R1ver", typed)
        shutil.rmtree(output, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

import json
import os
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.winhello_forensics import redact_winhello_line, scan_winhello

GUID = "{11111111-2222-3333-4444-555555555555}"


def utf16(value: str) -> bytes:
    return value.encode("utf-16-le") + b"\x00\x00"


def make_cryptokey(path: Path, description: str) -> None:
    blobs = [b"A" * 20, b"B" * 740, b"C" * 1200]
    desc = description.encode("utf-16-le")
    header = bytearray(44)
    struct.pack_into("<I", header, 8, len(desc))
    struct.pack_into("<H", header, 14, 3)
    for index, blob in enumerate(blobs):
        struct.pack_into("<I", header, 16 + index * 4, len(blob))
    path.write_bytes(bytes(header) + desc + b"".join(blobs))


def make_windows(root: Path) -> Path:
    windows = root / "Windows"
    ngc = windows / "ServiceProfiles" / "LocalService" / "AppData" / "Local" / "Microsoft" / "Ngc" / GUID / "Protectors" / "1"
    ngc.mkdir(parents=True)
    (ngc.parent.parent / "1.dat").write_bytes(utf16("S-1-5-21-1001"))
    (ngc / "1.dat").write_bytes(utf16("Microsoft Software Key Storage Provider"))
    (ngc / "2.dat").write_bytes(utf16(GUID))
    (ngc / "9.dat").write_bytes(struct.pack("<Q", 133456320000000000))
    keys = windows / "ServiceProfiles" / "LocalService" / "AppData" / "Roaming" / "Microsoft" / "Crypto" / "Keys"
    keys.mkdir(parents=True)
    make_cryptokey(keys / "key1", GUID)
    (windows / "System32" / "Microsoft" / "Protect" / "S-1-5-18" / "User").mkdir(parents=True)
    for hive in ["SYSTEM", "SECURITY", "SOFTWARE"]:
        (windows / "System32" / "config").mkdir(parents=True, exist_ok=True)
        (windows / "System32" / "config" / hive).write_bytes(b"regf" + b"\x00" * 100)
    return windows


class WinHelloForensicsTests(unittest.TestCase):
    def test_inventory_matches_software_ngc_cryptokey(self):
        with tempfile.TemporaryDirectory() as td:
            windows = make_windows(Path(td))
            rows, summary = scan_winhello(Path(td), Path(td) / "out")
            protector = next(row for row in rows if row["kind"] == "windows_hello_pin_protector")
            self.assertEqual(protector["sid"], "S-1-5-21-1001")
            self.assertEqual(protector["provider"], "Microsoft Software Key Storage Provider")
            self.assertEqual(protector["protection_class"], "software-protected")
            self.assertTrue(protector["software_crackable_candidate"])
            self.assertEqual(protector["matched_cryptokey"]["description"], GUID)
            self.assertEqual(summary["pin_protectors"], 1)
            self.assertTrue(Path(summary["handoff_md"]).exists())

    def test_hashcat_redaction_never_exposes_key_material(self):
        secret_masterkey = "aa" * 64
        line = f"$WINHELLO$*SHA512*10000*{'11'*32}*{'22'*32}*{secret_masterkey}*{'33'*32}*{'44'*32}*785435725a5735715665627670754100"
        row = redact_winhello_line(line)
        serialized = json.dumps(row)
        self.assertNotIn(secret_masterkey, serialized)
        self.assertEqual(row["iterations"], "10000")
        self.assertEqual(row["system_masterkey_hex_length"], 128)
        self.assertEqual(row["hashcat_mode"], "28100")

    def test_windows_worker_integration_and_secret_permissions(self):
        with tempfile.TemporaryDirectory() as td:
            make_windows(Path(td))
            output = Path(td) / "worker-out"
            script = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "windows_worker.py"
            python = Path("/home/ubuntu/.macdfir/toolchain/venvs/windows-artifacts/bin/python")
            if not python.exists():
                self.skipTest("windows-artifacts venv unavailable")
            proc = subprocess.run([str(python), str(script), str(Path(td)), str(output), "50"], capture_output=True, text=True, timeout=180)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            summary = json.loads(proc.stdout.strip().splitlines()[-1])
            self.assertEqual(summary["winhello_pin_protectors"], 1)
            rows_text = (output / "windows_hello_pin.jsonl").read_text(encoding="utf-8")
            self.assertIn("Microsoft Software Key Storage Provider", rows_text)
            self.assertNotIn("$WINHELLO$*", rows_text)
            controlled = output / "windows_hello_pin" / "controlled-secret-material"
            if controlled.exists():
                mode = stat.S_IMODE(controlled.stat().st_mode)
                self.assertEqual(mode, 0o700)


if __name__ == "__main__":
    unittest.main()

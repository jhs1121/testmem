import gzip
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.onedrive_forensics import parse_odl_file, read_obfuscation_map, scan_onedrive


def lp(value: str) -> bytes:
    data = value.encode("utf-8")
    return struct.pack("<I", len(data)) + data


def make_v2(path: Path, records: list[tuple[int, str, str, str]], compress: bool = False) -> None:
    file_header = bytearray(0x100)
    file_header[:8] = b"EBFGONED"
    struct.pack_into("<I", file_header, 8, 2)
    file_header[28:28 + len(b"24.001.0001")] = b"24.001.0001"
    file_header[92:92 + len(b"10.0.19045")] = b"10.0.19045"
    payload = bytearray()
    for timestamp, code_file, function, params in records:
        body = lp(code_file) + struct.pack("<I", 0) + lp(function) + lp(params)
        header = b"\xcc\xdd\xee\xff" + struct.pack("<I", 0) + struct.pack("<Q", timestamp) + struct.pack("<II", 0, 0) + bytes(20) + struct.pack("<III", 1, len(body), 0)
        payload += header + body
    data = bytes(file_header) + (gzip.compress(bytes(payload)) if compress else bytes(payload))
    path.write_bytes(data)


def make_v3(path: Path, records: list[tuple[int, str, str, str]]) -> None:
    file_header = bytearray(0x100)
    file_header[:8] = b"EBFGONED"
    struct.pack_into("<I", file_header, 8, 3)
    payload = bytearray()
    for timestamp, code_file, function, params in records:
        body = lp(code_file) + struct.pack("<I", 0) + lp(function) + lp(params)
        data_len = len(body) + 24
        header = b"\xcc\xdd\xee\xff" + struct.pack("<HHQIII", 0, 0, timestamp, 0, 0, data_len) + struct.pack("<I", 0)
        payload += header + bytes(24) + body
    path.write_bytes(bytes(file_header) + bytes(payload))


class OneDriveForensicsTests(unittest.TestCase):
    def test_parse_v2_with_obfuscation_map(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "Users" / "neo" / "AppData" / "Local" / "Microsoft" / "OneDrive" / "logs" / "Business1"
            root.mkdir(parents=True)
            log = root / "SyncEngine-2024-01-01.0000.1234.1.odl"
            make_v2(log, [(1704067200123, "SyncEngine.cpp", "OnDownloadedFile", "JokeYakLog:\\RodOafGad\\SecretFile.txt downloaded")])
            (root / "ObfuscationStringMap.txt").write_text("JokeYakLog\tC\nRodOafGad\tUsers\nSecretFile\tneo\\secret\n", encoding="utf-8")
            rows, meta = parse_odl_file(log, read_obfuscation_map(root / "ObfuscationStringMap.txt"))
            self.assertEqual(meta["record_count"], 1)
            self.assertEqual(rows[0]["timestamp"], "2024-01-01T00:00:00.123000Z")
            self.assertIn("C:\\Users\\neo\\secret.txt", rows[0]["params_decoded"])
            self.assertTrue(rows[0]["deobfuscated"])
            self.assertEqual(rows[0]["path_indicators"], ["C:\\Users\\neo\\secret.txt"])


    def test_parse_v3_zero_context_record(self):
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "SyncEngine.odl"
            make_v3(log, [(1704067500000, "SyncRoot.cpp", "UploadStarted", "C:\\Users\\neo\\OneDrive\\v3.txt uploaded")])
            rows, meta = parse_odl_file(log, {})
            self.assertEqual(meta["format_version"], 3)
            self.assertEqual(meta["record_count"], 1)
            self.assertEqual(rows[0]["function"], "UploadStarted")
            self.assertIn("v3.txt", rows[0]["params_decoded"])

    def test_scan_gzipped_odl_and_handoff(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "OneDrive"
            logs = root / "logs" / "Personal"
            logs.mkdir(parents=True)
            make_v2(logs / "SyncEngine.odlgz", [(1704067300000, "SyncUploader.cpp", "UploadCompleted", "C:\\Users\\neo\\OneDrive\\plans.docx uploaded")], compress=True)
            rows, summary = scan_onedrive(root, Path(td) / "out")
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["format_version"], 2)
            self.assertEqual(rows[0]["function"], "UploadCompleted")
            self.assertTrue(Path(summary["handoff_md"]).exists())
            self.assertIn("plans.docx", Path(summary["handoff_md"]).read_text(encoding="utf-8"))

    def test_windows_worker_integration(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "evidence"
            logs = root / "Users" / "neo" / "AppData" / "Local" / "Microsoft" / "OneDrive" / "logs" / "Business1"
            logs.mkdir(parents=True)
            make_v2(logs / "SyncEngine.odl", [(1704067400000, "SyncEngine.cpp", "DeleteItem", "C:\\Users\\neo\\OneDrive\\stolen.xlsx deleted")])
            output = Path(td) / "worker-out"
            script = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "windows_worker.py"
            python = Path("/home/ubuntu/.macdfir/toolchain/venvs/windows-artifacts/bin/python")
            if not python.exists():
                self.skipTest("windows-artifacts venv unavailable")
            proc = subprocess.run([str(python), str(script), str(root), str(output), "50"], capture_output=True, text=True, timeout=120)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            summary = json.loads(proc.stdout.strip().splitlines()[-1])
            self.assertEqual(summary["onedrive_sync_rows"], 1)
            self.assertIn("stolen.xlsx", (output / "windows_onedrive_sync.jsonl").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

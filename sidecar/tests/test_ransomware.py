import shutil
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.evidence import detect_evidence_type


class RansomwareDetectionTest(unittest.TestCase):
    def test_incident_directory_and_encrypted_file_detection(self):
        root = Path("/tmp/macdfir-ransomware-unit")
        shutil.rmtree(root, ignore_errors=True)
        root.mkdir()
        (root / "database.db.enc").write_bytes(b"x" * 16)
        (root / "Security.evtx").write_bytes(b"ElfFile\x00")
        (root / "capture.pcapng").write_bytes(b"\x0a\x0d\x0d\x0a")
        (root / "encryptor.exe").write_bytes(b"MZ")
        detected, _ = detect_evidence_type(root)
        self.assertEqual(detected, "ransomware_incident")
        detected_file, _ = detect_evidence_type(root / "database.db.enc")
        self.assertEqual(detected_file, "ransomware_encrypted_file")
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

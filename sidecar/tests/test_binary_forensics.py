import shutil
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.binary_forensics import run_binary_scan
from macdfir_sidecar.db import create_case
from macdfir_sidecar.evidence import detect_evidence_type, import_evidence


class BinaryForensicsTest(unittest.TestCase):
    def test_host_elf_static_analysis(self):
        root = Path("/tmp/macdfir-binary-unit")
        shutil.rmtree(root, ignore_errors=True)
        root.mkdir()
        sample = root / "ls-sample"
        shutil.copy("/bin/ls", sample)
        detected, _ = detect_evidence_type(sample)
        self.assertEqual(detected, "program_binary")
        create_case(str(root / "case"), "binary")
        evidence = import_evidence(str(root / "case"), str(sample), "elf")
        result = run_binary_scan(str(root / "case"), evidence["id"])
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["format"], "elf")
        self.assertGreater(result["sections"], 10)
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

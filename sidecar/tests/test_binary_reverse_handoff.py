import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.binary_forensics import run_binary_scan
from macdfir_sidecar.db import create_case
from macdfir_sidecar.evidence import import_evidence

FIXTURE = Path("/tmp/public-forensic-corpus/git/KAT4NA-007__NCTF-2026/challenges/strings-lie/chall")


@unittest.skipUnless(FIXTURE.exists(), "NCTF strings-lie fixture unavailable")
class BinaryReverseHandoffTest(unittest.TestCase):
    def test_rodata_disassembly_and_decoy_warning_are_exported(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            binary = root / "chall"
            shutil.copy2(FIXTURE, binary)
            case = root / "case"
            create_case(case, "reverse")
            evidence = import_evidence(str(case), str(binary), "binary")
            result = run_binary_scan(str(case), evidence["id"])
            self.assertEqual(result["status"], "completed")
            output = Path(result["output_dir"])
            handoff = (output / "binary_analyst_handoff.md").read_text(encoding="utf-8")
            self.assertIn("NCTF{y0u_grepp3d_th3_f4ke_0ne}", handoff)
            self.assertIn("possible decoys", handoff)
            self.assertIn("Do not submit a bare strings/grep hit", handoff)
            rodata = (output / "elf_section_rodata.hex.txt").read_text(encoding="utf-8")
            self.assertIn("000020a0", rodata)
            self.assertIn("3b 2d 23 77", rodata)
            self.assertIn("32 3e 3e 83", rodata)
            disassembly = (output / "objdump_disassembly.txt").read_text(encoding="utf-8", errors="replace")
            self.assertIn("xor", disassembly.lower())


if __name__ == "__main__":
    unittest.main()

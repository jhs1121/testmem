import shutil
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import create_case
from macdfir_sidecar.evidence import import_evidence
from macdfir_sidecar.triage import triage_evidence


class TriageRoutingTest(unittest.TestCase):
    def test_specific_and_generic_scan_routing(self):
        root = Path("/tmp/macdfir-routing-unit")
        shutil.rmtree(root, ignore_errors=True)
        root.mkdir()
        create_case(str(root / "case"), "routing")
        midi = root / "song.mid"
        midi.write_bytes(b"MThd\x00\x00\x00\x06\x00\x00\x00\x01\x00\x60")
        evidence = import_evidence(str(root / "case"), str(midi), "midi")
        planned = triage_evidence(str(root / "case"), evidence["id"], execute=False)
        actions = [action["action"] for action in planned["recommendations"]]
        self.assertIn("midi_scan", actions)
        self.assertNotIn("pdf_scan", actions)
        directory = root / "directory"
        directory.mkdir()
        (directory / "a.csv").write_text("a,b\n1,2\n", encoding="utf-8")
        evidence = import_evidence(str(root / "case"), str(directory), "directory")
        planned = triage_evidence(str(root / "case"), evidence["id"], execute=False)
        actions = [action["action"] for action in planned["recommendations"]]
        for action in ["office_scan", "tabular_scan", "midi_scan", "pdf_scan"]:
            self.assertIn(action, actions)
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

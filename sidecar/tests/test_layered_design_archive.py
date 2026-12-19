import shutil
import sys
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import create_case
from macdfir_sidecar.evidence import import_evidence
from macdfir_sidecar.archive_extract import extract_archive

PXZ = Path("/tmp/public-forensic-corpus/downloads/mvs26/ciphers/ThisIsFine.pxz")


class LayeredDesignArchiveTests(unittest.TestCase):
    def test_mvs_pxz_manifest_layers_and_url_are_manual_handoff(self):
        if not PXZ.exists():
            self.skipTest("public MVS PXZ sample unavailable")
        root = Path("/tmp/macdfir-layered-design-unit")
        shutil.rmtree(root, ignore_errors=True)
        root.mkdir()
        create_case(str(root / "case"), "layered")
        evidence = import_evidence(str(root / "case"), str(PXZ), "archive")
        result = extract_archive(str(root / "case"), evidence["id"], timeout=300)
        self.assertEqual(result["status"], "completed")
        output_dir = Path(result["output_dir"])
        handoff = (output_dir / "archive_analyst_handoff.md").read_text(encoding="utf-8")
        self.assertIn("Layered design-project layers", handoff)
        self.assertIn("Flag???", handoff)
        self.assertIn("http://tiny.cc/7h5v001", handoff)
        self.assertIn("x=-242", handoff)
        self.assertIn("never open linked urls automatically", handoff.lower())
        self.assertIn("Flattened reconstruction hypotheses", handoff)
        render_dir = output_dir / "layered_design_renders"
        self.assertTrue((render_dir / "payload_manifest.json_stack_order.png").exists())
        self.assertTrue((render_dir / "payload_manifest.json_reverse_stack_order.png").exists())
        self.assertTrue(any(render_dir.glob("*layer_00*.png")))
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

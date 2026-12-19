import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import create_case
from macdfir_sidecar.evidence import import_evidence
from macdfir_sidecar.media_analysis import run_media_analysis


MEDIA_PYTHON = Path("/home/ubuntu/.macdfir/toolchain/venvs/media-tools/bin/python")
MINIMODEM = Path("/home/ubuntu/.macdfir/toolchain/binaries/minimodem/minimodem")


@unittest.skipUnless(MEDIA_PYTHON.exists() and MINIMODEM.exists(), "media/minimodem toolchain unavailable")
class RadioModeIntermediatesTest(unittest.TestCase):
    def test_minimodem_afsk_payload_is_exported_and_decoded(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wav = root / "signal.wav"
            subprocess.run(
                [str(MINIMODEM), "--tx", "-q", "-f", str(wav), "300"],
                input=b"flag{radio_test}\n",
                capture_output=True,
                timeout=20,
                check=True,
            )
            case = root / "case"
            create_case(str(case), "radio")
            evidence = import_evidence(str(case), str(wav), "signal.wav")
            result = run_media_analysis(str(case), evidence["id"], mode="steg", timeout=180, max_files=2)
            self.assertEqual(result["status"], "completed")
            rows_path = case / "artifacts" / f"job_{result['job_id']}" / "rows.jsonl"
            rows = [json.loads(line) for line in rows_path.read_text().splitlines() if line.strip()]
            row = rows[0]
            radio_rows = row.get("radio_decode_results", [])
            exact = [item for item in radio_rows if item.get("decoder") == "minimodem" and item.get("baud_mode") == "300"]
            self.assertTrue(exact)
            self.assertTrue(exact[0]["plausible"])
            self.assertIn("flag{radio_test}", Path(exact[0]["output_path"]).read_bytes().decode("utf-8", "replace"))
            self.assertIn("compare printable ratio", row["radio_decode_manual_next_step"])
            handoff = case / "artifacts" / f"job_{result['job_id']}" / "media_analyst_handoff.md"
            self.assertIn("minimodem_", handoff.read_text(encoding="utf-8", errors="replace"))


if __name__ == "__main__":
    unittest.main()

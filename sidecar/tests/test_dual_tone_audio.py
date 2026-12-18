import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import create_case
from macdfir_sidecar.evidence import import_evidence
from macdfir_sidecar.media_analysis import run_media_analysis


FIXTURE = Path("/tmp/public-forensic-corpus/git/Fly-Tan__Outback-Overflow-CTF-2026/forensics/Transmission Received/tapped.mp3")
MEDIA_PYTHON = Path("/home/ubuntu/.macdfir/toolchain/venvs/media-tools/bin/python")


@unittest.skipUnless(FIXTURE.exists() and MEDIA_PYTHON.exists(), "Outback audio fixture or media toolchain unavailable")
class DualToneAudioTest(unittest.TestCase):
    def test_dual_tone_nibble_modem_exports_manual_byte_blocks(self):
        with tempfile.TemporaryDirectory() as td:
            case = Path(td) / "case"
            create_case(str(case), "dual-tone")
            evidence = import_evidence(str(case), str(FIXTURE), "tapped.mp3")
            result = run_media_analysis(str(case), evidence["id"], mode="steg", timeout=240, max_files=5)
            self.assertEqual(result["status"], "completed")
            rows_path = case / "artifacts" / f"job_{result['job_id']}" / "rows.jsonl"
            rows = [json.loads(line) for line in rows_path.read_text().splitlines() if line.strip()]
            row = next(item for item in rows if item.get("dual_tone_nibble_symbol_count"))
            self.assertEqual(row["dual_tone_nibble_symbol_count"], 98)
            self.assertEqual(row["dual_tone_nibble_group_count"], 5)
            self.assertEqual(row["dual_tone_nibble_start_frequency_hz"], 1875.0)
            self.assertEqual([item["symbol_count"] for item in row["dual_tone_nibble_blocks"]], [16, 1, 18, 4, 59])
            self.assertTrue(Path(row["dual_tone_nibble_symbols_csv"]).exists())
            segments = row.get("audio_activity_segments", [])
            self.assertGreaterEqual(len(segments), 5)
            self.assertEqual(segments[0]["kind"], "voice_or_wideband")
            self.assertIn("tone_or_modem_like", {item["kind"] for item in segments})
            for item in segments[:5]:
                self.assertTrue(Path(item["path"]).exists())
            combined = Path(row["dual_tone_nibble_combined_path"])
            self.assertTrue(combined.exists())
            self.assertEqual(hashlib.sha256(combined.read_bytes()).hexdigest(), "038ab2743ce32550af8f11e470532b0c55a216b161e6d3a997bb4e257d9c70c6")
            handoff = case / "artifacts" / f"job_{result['job_id']}" / "media_analyst_handoff.md"
            self.assertIn("dual_tone_symbols.csv", handoff.read_text(encoding="utf-8", errors="replace"))


if __name__ == "__main__":
    unittest.main()

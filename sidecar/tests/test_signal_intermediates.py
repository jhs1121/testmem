import io
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

from PIL import Image

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import create_case
from macdfir_sidecar.evidence import import_evidence
from macdfir_sidecar.media_analysis import run_media_analysis


ROOT = Path("/tmp/public-forensic-corpus/git/aymanbenayad__MCSC2026-CTF/misc/threestories")


@unittest.skipUnless((ROOT / "story1.wav").exists() and (ROOT / "story2.complex").exists(), "MCSC threestories fixtures unavailable")
class SignalIntermediatesTest(unittest.TestCase):
    def test_appended_png_zip_and_channel_lsb_intermediates(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            image = Image.new("RGB", (40, 8), (120, 80, 40))
            pixels = image.load()
            message = b"The image holds no story\x00"
            bits = "".join(f"{byte:08b}" for byte in message)
            bit_index = 0
            for y in range(image.height):
                for x in range(image.width):
                    if bit_index < len(bits):
                        r, g, b = pixels[x, y]
                        pixels[x, y] = (r, g, (b & 0xFE) | int(bits[bit_index]))
                        bit_index += 1
            png_buffer = io.BytesIO()
            image.save(png_buffer, format="PNG")
            zip_buffer = io.BytesIO()
            with zipfile.ZipFile(zip_buffer, "w") as archive:
                archive.writestr("inner.txt", "manual continuation evidence")
            fixture = root / "appended.png"
            fixture.write_bytes(png_buffer.getvalue() + zip_buffer.getvalue())
            case, rows = self.analyze(root, fixture, "appended")
            row = rows[0]
            appended = row.get("appended_payloads", [])
            self.assertTrue(appended)
            self.assertTrue(appended[0]["zip_valid"])
            self.assertEqual(appended[0]["zip_members"][0]["name"], "inner.txt")
            self.assertTrue(Path(appended[0]["zip_members"][0]["exported_path"]).exists())
            candidates = row.get("channel_lsb_text_candidates", [])
            self.assertTrue(any(item["channel"] == "blue" and "The image holds no story" in item["strings"] for item in candidates), candidates)
            handoff = (case / "artifacts" / "job_1" / "media_analyst_handoff.md").read_text(encoding="utf-8", errors="replace")
            self.assertIn("appended_zip_extract", handoff)

    def analyze(self, root, fixture, name):
        case = root / ("case_" + name)
        create_case(str(case), name)
        evidence = import_evidence(str(case), str(fixture), fixture.name)
        result = run_media_analysis(str(case), evidence["id"], mode="steg", timeout=240, max_files=2)
        self.assertEqual(result["status"], "completed")
        rows_path = case / "artifacts" / f"job_{result['job_id']}" / "rows.jsonl"
        rows = [json.loads(line) for line in rows_path.read_text().splitlines() if line.strip()]
        return case, rows

    def test_stereo_xy_oscilloscope_contact_sheet(self):
        with tempfile.TemporaryDirectory() as td:
            _, rows = self.analyze(Path(td), ROOT / "story1.wav", "xy")
            row = rows[0]
            self.assertGreaterEqual(len(row.get("xy_oscilloscope_tiles", [])), 10)
            self.assertTrue(Path(row["xy_oscilloscope_contact_sheet"]).exists())
            self.assertIn("read characters tile by tile", row["xy_oscilloscope_manual_next_step"])

    def test_sstv_image_export_and_manual_step(self):
        if not (ROOT / "story3.wav").exists():
            self.skipTest("story3 fixture unavailable")
        with tempfile.TemporaryDirectory() as td:
            _, rows = self.analyze(Path(td), ROOT / "story3.wav", "sstv")
            row = rows[0]
            images = row.get("sstv_images", [])
            self.assertTrue(images)
            self.assertTrue(Path(images[0]["path"]).exists())
            self.assertEqual((images[0]["width"], images[0]["height"]), (640, 496))
            self.assertIn("visually before trusting OCR", row["sstv_manual_next_step"])

    def test_complex64_fsk_marker_payload_and_frequency_hypothesis(self):
        with tempfile.TemporaryDirectory() as td:
            _, rows = self.analyze(Path(td), ROOT / "story2.complex", "iq")
            row = rows[0]
            self.assertEqual(row.get("media_kind"), "complex_iq")
            self.assertEqual(row.get("fsk_samples_per_symbol"), 500)
            self.assertEqual(row.get("fsk_bit_alignment_shift"), 7)
            markers = row.get("iqfsk_marker_payloads", [])
            self.assertTrue(markers)
            self.assertEqual(markers[0]["length"], 63)
            self.assertEqual(markers[0]["character_frequency_sorted"], "m4TrIx")
            self.assertTrue(Path(markers[0]["path"]).exists())
            self.assertTrue(Path(row["iqfsk_payload_path"]).exists())
            self.assertEqual(len(row.get("fsk_bit_alignment_candidates", [])), 8)


if __name__ == "__main__":
    unittest.main()

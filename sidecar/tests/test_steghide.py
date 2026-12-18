import math
import shutil
import struct
import subprocess
import sys
import unittest
import wave
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import create_case, connect
from macdfir_sidecar.evidence import import_evidence
from macdfir_sidecar.media_analysis import steghide_binary
from macdfir_sidecar.triage import triage_evidence


class SteghideTest(unittest.TestCase):
    def test_wav_steghide_payload_extracts_when_candidate_matches(self):
        binary = steghide_binary()
        if not binary:
            self.skipTest("steghide not installed")
        root = Path("/tmp/macdfir-steghide-unit")
        shutil.rmtree(root, ignore_errors=True)
        root.mkdir()
        wav_path = root / "cover.wav"
        with wave.open(str(wav_path), "wb") as handle:
            handle.setnchannels(1)
            handle.setsampwidth(2)
            handle.setframerate(44100)
            frames = b"".join(struct.pack("<h", int(10000 * math.sin(2 * math.pi * 440 * index / 44100))) for index in range(44100))
            handle.writeframes(frames)
        secret = root / "secret.txt"
        secret.write_text("flag{wav-steghide-unit}\n", encoding="utf-8")
        subprocess.run([binary, "embed", "-cf", str(wav_path), "-ef", str(secret), "-p", "pass123", "-f"], check=True, capture_output=True)
        create_case(str(root / "case"), "steghide")
        evidence = import_evidence(str(root / "case"), str(wav_path), "wav")
        result = triage_evidence(str(root / "case"), evidence["id"], execute=True)
        self.assertFalse(result["errors"])
        conn = connect(str(root / "case"))
        text = "\n".join(Path(row[0]).read_text(encoding="utf-8", errors="replace") for row in conn.execute("SELECT storage_path FROM artifacts") if Path(row[0]).exists())
        self.assertIn("flag{wav-steghide-unit}", text)
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

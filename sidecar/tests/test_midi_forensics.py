import shutil
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import connect, create_case
from macdfir_sidecar.evidence import detect_evidence_type, import_evidence
from macdfir_sidecar.midi_forensics import run_midi_scan


class MidiForensicsTest(unittest.TestCase):
    def test_midi_hidden_reverse_ascii(self):
        root = Path("/tmp/macdfir-midi-unit")
        shutil.rmtree(root, ignore_errors=True)
        root.mkdir()
        flag = "flag{midi-hidden}"
        # Deliberately malformed CTF-style printable byte/zero pairs whose reverse is the flag.
        encoded = b"".join(bytes([byte, 0]) for byte in flag[::-1].encode())
        track = b"\x00\xff\x2f\x00" + encoded
        midi = b"MThd" + struct.pack(">IHHH", 6, 0, 1, 96) + b"MTrk" + struct.pack(">I", len(track)) + track
        path = root / "song.mid"
        path.write_bytes(midi)
        detected, _ = detect_evidence_type(path)
        self.assertEqual(detected, "midi_file")
        create_case(str(root / "case"), "midi")
        evidence = import_evidence(str(root / "case"), str(path), "midi")
        result = run_midi_scan(str(root / "case"), evidence["id"])
        self.assertEqual(result["status"], "completed")
        self.assertIn(flag, result["flags"])
        storage = connect(str(root / "case")).execute("SELECT storage_path FROM artifacts WHERE artifact_type='midi_forensics'").fetchone()[0]
        self.assertIn(flag, Path(storage).read_text(encoding="utf-8"))
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

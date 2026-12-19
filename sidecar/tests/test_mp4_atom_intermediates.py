import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import create_case
from macdfir_sidecar.evidence import import_evidence
from macdfir_sidecar.media_analysis import run_media_analysis


MEDIA_PYTHON = Path("/home/ubuntu/.macdfir/toolchain/venvs/media-tools/bin/python")


def atom(atom_type, payload):
    return struct.pack(">I4s", len(payload) + 8, atom_type) + payload


@unittest.skipUnless(MEDIA_PYTHON.exists(), "media toolchain unavailable")
class Mp4AtomIntermediatesTest(unittest.TestCase):
    def test_hidden_free_atom_and_hex_elf_are_exported(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            elf_header = bytes.fromhex("7f454c4602010100000000000000000002003e0001000000") + bytes(48)
            hidden_text = b"A hidden riddle for analysts\n" + elf_header.hex().encode() + b"\n"
            mp4 = root / "hidden.mp4"
            mp4.write_bytes(
                atom(b"ftyp", b"isom\0\0\0\1isom")
                + atom(b"free", bytes(8))
                + atom(b"mdat", b"1234")
                + atom(b"free", hidden_text)
                + b"TRAIL"
            )
            case = root / "case"
            create_case(str(case), "mp4")
            evidence = import_evidence(str(case), str(mp4), "hidden.mp4")
            result = run_media_analysis(str(case), evidence["id"], mode="steg", timeout=120, max_files=3)
            self.assertEqual(result["status"], "completed")
            rows_path = case / "artifacts" / f"job_{result['job_id']}" / "rows.jsonl"
            rows = [json.loads(line) for line in rows_path.read_text().splitlines() if line.strip()]
            row = next(item for item in rows if item.get("mp4_atom_count"))
            self.assertEqual(row["mp4_atom_count"], 4)
            self.assertEqual(row["mp4_trailing_bytes_after_atoms"], 5)
            hidden = row["mp4_hidden_atom_payloads"][0]
            self.assertEqual(hidden["atom_type"], "free")
            self.assertTrue(Path(hidden["payload_path"]).exists())
            self.assertIn("hidden riddle", hidden["ascii_strings"][0])
            hex_row = hidden["hex_payloads"][0]
            self.assertEqual(hex_row["decoded_magic"][0]["kind"], "elf")
            self.assertTrue(Path(hex_row["decoded_path"]).read_bytes().startswith(b"\x7fELF"))
            self.assertIn("before executing anything", row["mp4_atom_manual_next_step"])
            handoff = case / "artifacts" / f"job_{result['job_id']}" / "media_analyst_handoff.md"
            self.assertIn("mp4hex_", handoff.read_text(encoding="utf-8", errors="replace"))


if __name__ == "__main__":
    unittest.main()

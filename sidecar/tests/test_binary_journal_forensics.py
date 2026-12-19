import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.binary_journal_forensics import analyze_binary_journal_file, infer_fixed_layout


def record(sequence: int, token: bytes, key: int = 0) -> bytes:
    payload = token + b"\x00" * (52 - len(token))
    if key:
        raw = token + b"\x00" * (52 - len(token))
        payload = bytes(byte ^ key for byte in raw)
    return b"\xde\xad\xbe\xef" + struct.pack(">I", sequence) + b"TXJ1" + payload


class BinaryJournalTest(unittest.TestCase):
    def test_fixed_records_xor_padding_and_text_gap(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            token = b"CTF{journal-gap-test}"
            records = [record(1, b"normal one"), record(2, b"normal two"), record(3, token, 0xDC), record(4, b"normal four"), record(5, b"normal five"), record(6, b"normal six")]
            journal = root / "journal_raw.bin"
            journal.write_bytes(b"".join(records))
            (root / "secure_transactions.log").write_text("TX_0001: a\nTX_0002: b\nTX_0004: d\nTX_0005: e\nTX_0006: f\n")
            layout = infer_fixed_layout(journal.read_bytes())
            self.assertIsNotNone(layout)
            self.assertEqual(layout["record_size"], 64)
            self.assertEqual(layout["sequence_offset"], 4)
            self.assertEqual(layout["endianness"], "big")
            rows = analyze_binary_journal_file(journal, root / "out")
            layout_row = next(row for row in rows if row["kind"] == "binary_journal_layout")
            self.assertEqual(layout_row["text_log_missing_sequences"], [3])
            target = next(row for row in rows if row.get("sequence") == 3)
            self.assertTrue(target["padding_anomaly"])
            self.assertTrue(target["missing_from_text_log"])
            self.assertEqual(target["xor_decoded_candidates"][0]["xor_key"], 0xDC)
            self.assertIn("CTF{journal-gap-test}", target["xor_decoded_candidates"][0]["plaintext"])
            self.assertTrue(Path(target["record_export"]).exists())
            self.assertTrue(Path(target["decoded_export"]).exists())


if __name__ == "__main__":
    unittest.main()

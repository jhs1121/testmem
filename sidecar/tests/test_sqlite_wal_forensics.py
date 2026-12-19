import hashlib
import json
import shutil
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import create_case
from macdfir_sidecar.evidence import import_evidence
from macdfir_sidecar.sqlite_extract import extract_sqlite_database
from macdfir_sidecar.sqlite_wal_forensics import parse_wal_frames, reconstruct_wal_snapshots


class SqliteWalForensicsTest(unittest.TestCase):
    def make_live_wal_pair(self, root: Path) -> tuple[Path, sqlite3.Connection]:
        db = root / "evidence.db"
        conn = sqlite3.connect(db)
        conn.execute("pragma journal_mode=WAL")
        conn.execute("pragma wal_autocheckpoint=0")
        conn.execute("create table events(v text)")
        conn.commit()
        conn.execute("insert into events values ('first')")
        conn.commit()
        conn.execute("insert into events values ('second')")
        conn.commit()
        conn.execute("delete from events where v='first'")
        conn.commit()
        return db, conn

    def test_commit_snapshots_preserve_historical_deleted_rows(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db, conn = self.make_live_wal_pair(root)
            copied = root / "copy.db"
            shutil.copy2(db, copied)
            shutil.copy2(str(db) + "-wal", str(copied) + "-wal")
            conn.close()
            header, frames = parse_wal_frames(Path(str(copied) + "-wal"))
            self.assertTrue(header["header_checksum_match"])
            self.assertEqual(header["checksum_mismatch_frames"], 0)
            self.assertEqual(len(frames), 5)
            output = root / "out"
            result = reconstruct_wal_snapshots(copied, Path(str(copied) + "-wal"), output)
            self.assertEqual(result["status"], "completed")
            self.assertEqual(result["frames"], 5)
            self.assertEqual(result["commits"], 4)
            row_text = {path.name: path.read_text(encoding="utf-8") for path in (output / "wal_snapshot_rows").glob("*.jsonl")}
            self.assertNotIn("first", row_text["commit_00001_events.jsonl"])
            self.assertIn("first", row_text["commit_00002_events.jsonl"])
            self.assertIn("second", row_text["commit_00003_events.jsonl"])
            self.assertNotIn("first", row_text["commit_00004_events.jsonl"])
            handoff = (output / "sqlite_wal_analyst_handoff.md").read_text(encoding="utf-8")
            self.assertIn("Never open the original database", handoff)

    def test_sqlite_extraction_stages_copy_and_does_not_checkpoint_original_wal(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db, conn = self.make_live_wal_pair(root)
            wal = Path(str(db) + "-wal")
            before = wal.read_bytes()
            case = root / "case"
            create_case(case, "wal")
            evidence = import_evidence(str(case), str(db), "db")
            result = extract_sqlite_database(str(case), evidence["id"])
            self.assertEqual(result["status"], "completed")
            self.assertEqual(wal.read_bytes(), before)
            wal_info = result["wal_forensics"]
            self.assertEqual(wal_info["status"], "completed")
            self.assertEqual(wal_info["commits"], 4)
            self.assertEqual(wal_info["snapshots_exported"], 4)
            output = Path(result["output_dir"])
            exported = (output / "sqlite_wal_forensics" / "wal_snapshot_rows" / "commit_00002_events.jsonl").read_text(encoding="utf-8")
            self.assertIn("first", exported)
            conn.close()


if __name__ == "__main__":
    unittest.main()

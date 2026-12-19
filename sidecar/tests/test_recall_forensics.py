import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.recall_forensics import scan_recall


def make_store(root: Path) -> Path:
    store = root / "AppData" / "Local" / "CoreAIPlatform.00" / "UKP" / "{GUID}"
    images = store / "ImageStore"
    images.mkdir(parents=True)
    db = store / "ukg.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE App (Id INTEGER PRIMARY KEY, Name TEXT, Path TEXT)")
    con.execute("CREATE TABLE Web (Id INTEGER PRIMARY KEY, Domain TEXT, Uri TEXT)")
    con.execute("CREATE TABLE File (Id INTEGER PRIMARY KEY, Path TEXT, Name TEXT)")
    con.execute("CREATE TABLE WindowCapture (Id INTEGER PRIMARY KEY, Name TEXT, ImageToken TEXT, IsForeground INTEGER, WindowId INTEGER, WindowBounds TEXT, WindowTitle TEXT, TimeStamp INTEGER)")
    con.execute("CREATE TABLE WindowCaptureAppRelation (WindowCaptureId INTEGER, AppId INTEGER, IsBackground INTEGER)")
    con.execute("CREATE TABLE WindowCaptureWebRelation (WindowCaptureId INTEGER, WebId INTEGER, IsBackground INTEGER)")
    con.execute("CREATE TABLE WindowCaptureFileRelation (WindowCaptureId INTEGER, FileId INTEGER)")
    con.execute("CREATE TABLE WindowCaptureTextIndex_content (c0 INTEGER, c1 TEXT, c2 TEXT)")
    con.execute("CREATE TABLE SearchHistory (SessionId TEXT, CorrelationId TEXT, TimeStamp INTEGER, Kind TEXT, Text TEXT, Language TEXT)")
    con.execute("INSERT INTO App VALUES (1,'Notepad','C:\\Windows\\System32\\notepad.exe')")
    con.execute("INSERT INTO Web VALUES (1,'example.test','https://example.test/secret')")
    con.execute("INSERT INTO File VALUES (1,'C:\\Users\\neo\\Documents\\secret.txt','secret.txt')")
    con.execute("INSERT INTO WindowCapture VALUES (10,'WindowCaptureEvent','snapshot-token-1',1,42,'0,0,100,100','secret.txt - Notepad',1704067200000)")
    con.execute("INSERT INTO WindowCaptureAppRelation VALUES (10,1,0)")
    con.execute("INSERT INTO WindowCaptureWebRelation VALUES (10,1,0)")
    con.execute("INSERT INTO WindowCaptureFileRelation VALUES (10,1)")
    con.execute("INSERT INTO WindowCaptureTextIndex_content VALUES (10,'secret.txt - Notepad','flag{recall-test} visible text')")
    con.execute("INSERT INTO SearchHistory VALUES ('session','corr',1704067210000,'UserQuery','recall secret search','en')")
    con.commit()
    con.close()
    image = images / "snapshot-token-1"
    image.write_bytes(b"\xff\xd8\xff\xe0" + b"\x00\x10JFIF\x00" + b"\x00" * 40 + b"\xff\xd9")
    return db


class RecallForensicsTests(unittest.TestCase):
    def test_recall_database_relations_and_image_export(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "Users" / "neo"
            make_store(root)
            rows, summary = scan_recall(root, Path(td) / "out")
            self.assertEqual(summary["window_events"], 1)
            self.assertEqual(summary["snapshots"], 1)
            event = next(row for row in rows if row["kind"] == "windows_recall_window_event")
            self.assertEqual(event["timestamp"], "2024-01-01T00:00:00Z")
            self.assertEqual(event["window_title"], "secret.txt - Notepad")
            self.assertEqual(event["apps"][0]["app"]["Path"], "C:\\Windows\\System32\\notepad.exe")
            self.assertEqual(event["web_entries"][0]["web"]["Domain"], "example.test")
            self.assertIn("flag{recall-test}", event["ocr_text"])
            self.assertTrue(Path(event["exported_image"]).exists())
            search = next(row for row in rows if row["kind"] == "windows_recall_search_history")
            self.assertEqual(search["text"], "recall secret search")
            self.assertTrue(Path(summary["handoff_md"]).exists())
            self.assertTrue((Path(td) / "out" / "store_0" / "windows_recall_schema.json").exists())

    def test_encrypted_store_is_explicit_handoff(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store = root / "CoreAIPlatform.00" / "UKP" / "guid"
            store.mkdir(parents=True)
            (store / "ukg.db").write_bytes(b"encrypted-not-sqlite" * 20)
            rows, summary = scan_recall(root, Path(td) / "out")
            self.assertEqual(summary["encrypted_stores"], 1)
            self.assertEqual(rows[0]["kind"], "windows_recall_encrypted_store")
            self.assertIn("SEE", rows[0]["manual_next_step"])

    def test_windows_worker_integration(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "evidence"
            make_store(root / "Users" / "neo")
            output = Path(td) / "worker-out"
            script = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "windows_worker.py"
            python = Path("/home/ubuntu/.macdfir/toolchain/venvs/windows-artifacts/bin/python")
            if not python.exists():
                self.skipTest("windows-artifacts venv unavailable")
            proc = subprocess.run([str(python), str(script), str(root), str(output), "50"], capture_output=True, text=True, timeout=120)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            summary = json.loads(proc.stdout.strip().splitlines()[-1])
            self.assertEqual(summary["recall_window_events"], 1)
            self.assertIn("recall-test", (output / "windows_recall.jsonl").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

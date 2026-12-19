import json
import tempfile
import unittest
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.teams_forensics import analyze_teams_records

FORENSICSIM_EXPORT = Path("/tmp/public-forensic-corpus/git/lxndrblz__forensicsim/export")


class TeamsForensicsTests(unittest.TestCase):
    def test_public_forensicsim_jane_export(self):
        if not (FORENSICSIM_EXPORT / "jane_doe_raw.json").exists():
            self.skipTest("public forensicsim export unavailable")
        records = json.loads((FORENSICSIM_EXPORT / "jane_doe_raw.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as td:
            rows, summary = analyze_teams_records(records, Path(td))
            self.assertEqual(summary["teams_version"], "v1")
            self.assertEqual(summary["contacts"], 3)
            self.assertEqual(summary["messages"], 1481)
            self.assertEqual(summary["calls"], 4)
            self.assertEqual(summary["meetings"], 1)
            message = next(row for row in rows if row["kind"] == "teams_message" and "Sherlock Holmes" in row["content_text"])
            self.assertEqual(message["direction"], "outgoing")
            self.assertIn("conversationId", message["raw_message"])
            self.assertTrue(Path(summary["handoff_md"]).exists())
            self.assertTrue(Path(summary["csv_path"]).exists())

    def test_public_forensicsim_john_export(self):
        if not (FORENSICSIM_EXPORT / "john_doe_raw.json").exists():
            self.skipTest("public forensicsim export unavailable")
        records = json.loads((FORENSICSIM_EXPORT / "john_doe_raw.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as td:
            rows, summary = analyze_teams_records(records, Path(td))
            self.assertEqual(summary["teams_version"], "v1")
            self.assertEqual(summary["contacts"], 3)
            self.assertEqual(summary["messages"], 1481)
            self.assertEqual(summary["calls"], 4)
            self.assertEqual(len(rows), 1500)

    def test_v2_message_map_links_call_and_deleted_state(self):
        records = [
            {"store": "replychains", "origin_file": "000001.ldb", "sequence": 99, "deleted": True, "value": {"messageMap": {"m1": {
                "messageType": "Text",
                "dedupeKey": "dedupe-1",
                "clientMessageId": "client-1",
                "clientArrivalTime": "2024-01-01T00:00:00Z",
                "isSentByCurrentUser": True,
                "creator": "8:orgid:user",
                "conversationId": "19:chat",
                "content": "<div>hello <a href=\"https://example.test/evidence\">link</a></div>",
                "properties": json.dumps({"links": [{"url": "https://example.test/file"}]})
            }}}},
            {"store": "people", "origin_file": "000001.ldb", "value": {"mri": "8:orgid:user", "displayName": "Neo", "email": "neo@example.test", "userPrincipalName": "neo@example.test"}},
        ]
        with tempfile.TemporaryDirectory() as td:
            rows, summary = analyze_teams_records(records, Path(td))
            self.assertEqual(summary["teams_version"], "v2")
            message = next(row for row in rows if row["kind"] == "teams_message")
            self.assertEqual(message["content_text"], "hello link")
            self.assertIn("https://example.test/evidence", message["links"])
            self.assertIn("https://example.test/file", message["links"])
            self.assertTrue(message["leveldb_deleted"])
            self.assertEqual(message["leveldb_sequence"], 99)
            contact = next(row for row in rows if row["kind"] == "teams_contact")
            self.assertEqual(contact["user_principal_name"], "neo@example.test")


if __name__ == "__main__":
    unittest.main()

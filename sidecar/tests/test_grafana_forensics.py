import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.grafana_forensics import scan_grafana_dataset_root


class GrafanaForensicsTest(unittest.TestCase):
    def test_duckdb_file_read_correlates_token_ip_and_user(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db = root / "grafana.db"
            conn = sqlite3.connect(db)
            conn.execute('create table "user"(id integer primary key, login text, email text, name text)')
            conn.execute('insert into "user" values(5, "editor2", "e@example.com", "Editor Two")')
            conn.commit()
            conn.close()
            log = root / "grafana.log"
            log.write_text(
                "t=2025-12-02T10:00:00Z level=info msg=boot GF_FEATURE_TOGGLES_ENABLE=sqlExpressions\n"
                "t=2025-12-02T10:19:55Z level=info msg=\"User auth token created\" tokenID=4 userID=5 clientIP=85.215.144.254 userAgent=python-requests/2.31.0\n"
                "t=2025-12-02T10:20:16Z level=info msg=\"SELECT content FROM read_blob('/etc/passwd')\"\n"
                "t=2025-12-02T10:20:37Z level=info msg=\"SELECT content FROM read_blob('/var/lib/grafana/ctf/secret.csv')\"\n",
                encoding="utf-8",
            )
            out = root / "out"
            result = scan_grafana_dataset_root(root, out)
            self.assertEqual(result["status"], "completed")
            self.assertEqual(result["file_read_queries"], 2)
            rows = [json.loads(line) for line in (out / "grafana_attack_correlation.jsonl").open(encoding="utf-8")]
            sensitive = [row for row in rows if row["sensitive_target"]][0]
            self.assertEqual(sensitive["cve"], "CVE-2024-9264")
            self.assertEqual(sensitive["file_path"], "/var/lib/grafana/ctf/secret.csv")
            self.assertEqual(sensitive["client_ip"], "85.215.144.254")
            self.assertEqual(sensitive["username"], "editor2")
            self.assertEqual(sensitive["answer_candidate"], "CVE-2024-9264:/var/lib/grafana/ctf/secret.csv:85.215.144.254:editor2")
            self.assertIn("not by itself", sensitive["manual_next_step"])
            handoff = (out / "grafana_analyst_handoff.md").read_text(encoding="utf-8")
            self.assertIn("copied DB preserves original evidence", handoff)


if __name__ == "__main__":
    unittest.main()

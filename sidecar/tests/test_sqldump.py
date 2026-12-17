import shutil
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import create_case
from macdfir_sidecar.evidence import detect_evidence_type, import_evidence
from macdfir_sidecar.sqldump import parse_sql_dump_text, run_sqldump_parse


class SqlDumpTest(unittest.TestCase):
    def test_maccms_dump_rows_and_integer_ip_semantics(self):
        text = """CREATE TABLE `mac_user` (`user_id` int, `user_name` varchar(20), `user_last_login_ip` int unsigned);
INSERT INTO `mac_user` (`user_id`,`user_name`,`user_last_login_ip`) VALUES (1,'alice',859467171),(2,'bob\\'s',3232235777);
"""
        tables, metadata = parse_sql_dump_text(text)
        self.assertTrue(metadata["maccms_detected"])
        self.assertEqual(tables["mac_user"][0]["user_last_login_ip_inet_ntoa"], "51.58.109.163")
        self.assertEqual(tables["mac_user"][1]["user_name"], "bob's")

    def test_sqldump_triage_parser_job(self):
        root = Path("/tmp/macdfir-sqldump-unit")
        shutil.rmtree(root, ignore_errors=True)
        root.mkdir()
        dump = root / "site.sql"
        dump.write_text("CREATE TABLE `mac_user` (`user_id` int, `user_last_login_ip` int unsigned); INSERT INTO `mac_user` VALUES (1,859467171);", encoding="utf-8")
        self.assertEqual(detect_evidence_type(dump)[0], "sqldump_database")
        create_case(str(root / "case"), "sqldump")
        evidence = import_evidence(str(root / "case"), str(dump), "sql")
        result = run_sqldump_parse(str(root / "case"), evidence["id"])
        self.assertEqual(result["status"], "completed")
        rows_path = root / "case" / "artifacts" / f"job_{result['job_id']}" / "sqldump_mac_user.jsonl"
        self.assertIn("51.58.109.163", rows_path.read_text(encoding="utf-8"))
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

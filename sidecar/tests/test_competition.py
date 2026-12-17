import json
import shutil
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.competition import answer_in_text, export_answer_sheet, grade_questions, import_question_manifest
from macdfir_sidecar.db import create_case
from macdfir_sidecar.evidence import import_evidence
from macdfir_sidecar.sqldump import run_sqldump_parse


class CompetitionTest(unittest.TestCase):
    def test_answer_matching_and_grading(self):
        self.assertEqual(answer_in_text("00:02:32.077", '{"elapsed":"00:02:32.077"}'), "00:02:32.077")
        self.assertEqual(answer_in_text("3", '{"estimated_external_contact_count":3}'), "3")
        self.assertEqual(answer_in_text("3", '{"count":13}'), "")
        root = Path("/tmp/macdfir-competition-unit")
        shutil.rmtree(root, ignore_errors=True)
        root.mkdir()
        dump = root / "site.sql"
        dump.write_text("CREATE TABLE `mac_user` (`user_id` int, `user_last_login_ip` int unsigned); INSERT INTO `mac_user` VALUES (1,859467171);", encoding="utf-8")
        manifest = root / "questions.json"
        manifest.write_text(json.dumps({"questions": [{"number": 1, "title": "ip", "category": "server_linux", "question": "IP?", "answer": "51.58.109.163"}]}, ensure_ascii=False), encoding="utf-8")
        create_case(str(root / "case"), "competition")
        evidence = import_evidence(str(root / "case"), str(dump), "sql")
        run_sqldump_parse(str(root / "case"), evidence["id"])
        imported = import_question_manifest(str(root / "case"), str(manifest))
        self.assertEqual(imported["questions_imported"], 1)
        graded = grade_questions(str(root / "case"))
        self.assertEqual(graded["questions_with_hits"], 1)
        exported = export_answer_sheet(str(root / "case"))
        self.assertIn("51.58.109.163", Path(exported["output_path"]).read_text(encoding="utf-8-sig"))
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

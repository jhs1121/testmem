import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import create_case
from macdfir_sidecar.encrypted_containers import decrypt_container
from macdfir_sidecar.evidence import detect_evidence_type, import_evidence

WINDOWS_PYTHON = Path("/home/ubuntu/.macdfir/toolchain/venvs/windows-artifacts/bin/python")
PASSWORD = "satellitespwd4ISSc&c"
FLAG = "THCON{p4ssw0rDS_4re_mY_favourite_things!}"


class KeepassForensicsTest(unittest.TestCase):
    def make_kdbx(self, target: Path) -> None:
        if not WINDOWS_PYTHON.exists():
            self.skipTest("windows-artifacts venv unavailable")
        script = target.parent / "make_kdbx.py"
        script.write_text(
            "from pykeepass import create_database, PyKeePass\n"
            "import sys\n"
            f"password={PASSWORD!r}\n"
            "p=sys.argv[1]\n"
            "create_database(p,password=password)\n"
            "kp=PyKeePass(p,password=password)\n"
            "g=kp.add_group(kp.root_group,'Secrets')\n"
            f"kp.add_entry(g,'flag','user',{FLAG!r},notes='recovery')\n"
            "kp.save()\n",
            encoding="utf-8",
        )
        try:
            subprocess.run([str(WINDOWS_PYTHON), str(script), str(target)], check=True, capture_output=True)
        except Exception as exc:
            self.skipTest(f"pykeepass fixture unavailable: {exc}")

    def test_kdbx_detection_decryption_redacted_rows_and_controlled_export(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            database = root / "Database.kdbx"
            self.make_kdbx(database)
            evidence_type, metadata = detect_evidence_type(database)
            self.assertEqual(evidence_type, "encrypted_container")
            self.assertIn("KeePass", str(metadata))
            case = root / "case"
            create_case(case, "keepass")
            evidence = import_evidence(str(case), str(database), "database")
            result = decrypt_container(str(case), evidence["id"], PASSWORD, recursive=False)
            self.assertEqual(result["status"], "completed")
            self.assertEqual(result["container_kind"], "keepass-kdbx")
            self.assertIn(FLAG, result["flag_candidates"])
            rows_path = case / "artifacts" / f"job_{result['job_id']}" / "keepass_entries_redacted.jsonl"
            row = json.loads(rows_path.read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual(row["title"], "flag")
            self.assertIn(FLAG, row["flag_candidates"])
            self.assertNotIn(PASSWORD, json.dumps(row))
            controlled = Path(row["controlled_plaintext_path"])
            self.assertTrue(controlled.exists())
            self.assertIn(FLAG, controlled.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

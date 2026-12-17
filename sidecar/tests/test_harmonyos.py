import json
import shutil
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import create_case
from macdfir_sidecar.evidence import detect_evidence_type, import_evidence
from macdfir_sidecar.harmonyos import run_harmonyos_scan, xor_tb


class HarmonyOSTest(unittest.TestCase):
    def test_backup_info_and_tb_vault_decryption(self):
        root = Path("/tmp/macdfir-harmonyos-unit")
        shutil.rmtree(root, ignore_errors=True)
        app = root / "evidence" / "com.koishi.fpt" / "haps" / "entry"
        app.mkdir(parents=True)
        (root / "evidence" / ".info.json").write_text(json.dumps({"BackupFileVersionInfo": {"versionName": "6.0.0.380"}}), encoding="utf-8")
        (app / "vault_prefs.xml").write_text('<map><string key="password_hash">217sr94q01679u39</string></map>', encoding="utf-8")
        plaintext = b'{"note":"hello"}'
        (app / "note.json.tb").write_bytes(xor_tb(plaintext, "217sr94q01679u39"))
        self.assertEqual(detect_evidence_type(root / "evidence")[0], "harmonyos_backup")
        create_case(str(root / "case"), "harmony")
        evidence = import_evidence(str(root / "case"), str(root / "evidence"), "harmony")
        result = run_harmonyos_scan(str(root / "case"), evidence["id"])
        self.assertEqual(result["tb_decrypted_count"], 1)
        rows = (root / "case" / "artifacts" / f"job_{result['job_id']}" / "harmonyos_rows.jsonl").read_text(encoding="utf-8")
        self.assertIn('"version_name": "6.0.0.380"', rows)
        self.assertIn('"plaintext_kind": "json"', rows)
        self.assertIn("rot16-inverse-candidate", rows)
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

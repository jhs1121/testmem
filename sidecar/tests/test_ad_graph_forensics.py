import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.ad_graph_forensics import scan_ad_graph_root
from macdfir_sidecar.evidence import detect_evidence_type


class AdGraphForensicsTest(unittest.TestCase):
    def test_bloodhound_control_relation_extraction(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "bh"
            root.mkdir()
            data = {
                "meta": {"type": "bloodhound", "version": 5},
                "users": [
                    {"ObjectIdentifier": "S-1-5-21-1001", "Properties": {"name": "ATTACKER@CORP.LOCAL", "enabled": True}, "Aces": []},
                ],
                "groups": [
                    {"ObjectIdentifier": "S-1-5-21-512", "Properties": {"name": "DOMAIN ADMINS@CORP.LOCAL", "highvalue": True}, "Aces": [
                        {"PrincipalSID": "S-1-5-21-1001", "PrincipalType": "User", "RightName": "WriteDacl"},
                        {"PrincipalSID": "S-1-5-21-1002", "PrincipalType": "User", "RightName": "ReadGMSAPassword"},
                    ]},
                ],
            }
            (root / "bloodhound.json").write_text(json.dumps(data), encoding="utf-8")
            evidence_type, _ = detect_evidence_type(root)
            self.assertEqual(evidence_type, "ad_graph_dataset")
            out = Path(td) / "out"
            result = scan_ad_graph_root(root, out)
            rows = [json.loads(line) for line in Path(result["rows_path"]).open(encoding="utf-8")]
            relations = [row for row in rows if row["kind"] == "ad_graph_control_relation"]
            self.assertEqual(len(relations), 2)
            self.assertTrue(all(row["high_value_target"] for row in relations))
            self.assertTrue(any(row["right"] == "ReadGMSAPassword" for row in relations))
            self.assertTrue(any(row["right"] == "WriteDacl" and row["severity"] == "critical" for row in relations))
            self.assertIn("not proof of exploitability", Path(result["handoff_path"]).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

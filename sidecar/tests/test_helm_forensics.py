import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.helm_forensics import scan_helm_chart_root


class HelmForensicsTest(unittest.TestCase):
    def test_chart_cloud_leads_are_masked_and_exported(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "chart"
            (root / "templates").mkdir(parents=True)
            (root / "Chart.yaml").write_text("apiVersion: v2\nname: yggdrasill\nversion: 0.1.0\n", encoding="utf-8")
            (root / "values.yaml").write_text("snapshotHandle: snap-019f040d123456789\n", encoding="utf-8")
            (root / "templates" / "_helpers.tpl").write_text(
                'AWS_ACCESS_KEY_ID: {{ "AKIA1234567890ABCDEF" | quote }}\nAWS_SECRET_ACCESS_KEY: {{ "REDACTED" | quote }}\n',
                encoding="utf-8",
            )
            (root / "templates" / "aws-configure.service").write_text(
                "ExecStart=/tmp/connect_to_ec2.sh 52.6.102.237\nUser=Magni\n",
                encoding="utf-8",
            )
            out = Path(td) / "out"
            result = scan_helm_chart_root(root, out)
            self.assertEqual(result["status"], "completed")
            rows = [json.loads(line) for line in (out / "helm_chart_forensics.jsonl").open(encoding="utf-8")]
            access = next(row for row in rows if row["kind"] == "helm_aws_access_key_reference")
            self.assertEqual(access["masked_value"], "AKIA1234…CDEF")
            self.assertNotIn("AKIA1234567890ABCDEF", access["masked_value"])
            secret = next(row for row in rows if row["kind"] == "helm_aws_secret_reference")
            self.assertEqual(secret["status"], "redacted-placeholder")
            snapshot = next(row for row in rows if row["kind"] == "helm_snapshot_reference")
            self.assertEqual(snapshot["snapshot_id"], "snap-019f040d123456789")
            ip = next(row for row in rows if row["kind"] == "helm_external_ip_reference")
            self.assertEqual(ip["ip"], "52.6.102.237")
            handoff = (out / "helm_analyst_handoff.md").read_text(encoding="utf-8")
            self.assertIn("Secret values are masked", handoff)


if __name__ == "__main__":
    unittest.main()

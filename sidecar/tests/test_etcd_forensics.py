import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.etcd_forensics import analyze_etcd_snapshot, find_etcd_binary
from macdfir_sidecar.evidence import detect_evidence_type

SECRET = "AKIA1234567890ABCDEF"


class EtcdForensicsTest(unittest.TestCase):
    def make_snapshot(self, root: Path) -> Path:
        etcd = find_etcd_binary("etcd")
        etcdctl = find_etcd_binary("etcdctl")
        if not etcd or not etcdctl:
            self.skipTest("etcd-tools unavailable")
        data_dir = root / "source-data"
        port = 43771
        endpoint = f"http://127.0.0.1:{port}"
        log = (root / "source-etcd.log").open("w")
        process = subprocess.Popen([str(etcd), "--data-dir", str(data_dir), "--listen-client-urls", endpoint, "--advertise-client-urls", endpoint, "--listen-peer-urls", "http://127.0.0.1:43772"], stdout=log, stderr=subprocess.STDOUT)
        env = os.environ.copy()
        env["ETCDCTL_API"] = "3"
        try:
            deadline = time.time() + 8
            while time.time() < deadline:
                ready = subprocess.run([str(etcdctl), "--endpoints", endpoint, "endpoint", "health"], env=env, capture_output=True, text=True)
                if ready.returncode == 0:
                    break
                time.sleep(0.2)
            subprocess.run([str(etcdctl), "--endpoints", endpoint, "put", "/cloud10/config/aws", '{"bucket":"vanaheim55"}'], env=env, check=True, capture_output=True)
            subprocess.run([str(etcdctl), "--endpoints", endpoint, "put", "/cloud10/secrets/aws-creds", SECRET], env=env, check=True, capture_output=True)
            subprocess.run([str(etcdctl), "--endpoints", endpoint, "put", "/cloud10/secrets/aws-creds", ""], env=env, check=True, capture_output=True)
            snapshot = root / "db"
            subprocess.run([str(etcdctl), "--endpoints", endpoint, "snapshot", "save", str(snapshot)], env=env, check=True, capture_output=True)
            return snapshot
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
            log.close()

    def test_etcd_snapshot_recovers_overwritten_revision_without_redacted_secret(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            snapshot = self.make_snapshot(root)
            evidence_type, _ = detect_evidence_type(snapshot)
            self.assertEqual(evidence_type, "etcd_snapshot")
            out = root / "out"
            result = analyze_etcd_snapshot(snapshot, out)
            self.assertEqual(result["status"], "completed")
            rows = [json.loads(line) for line in Path(result["rows_path"]).open(encoding="utf-8")]
            secret_row = next(row for row in rows if row["key"] == "/cloud10/secrets/aws-creds" and not row["empty_value"])
            self.assertTrue(secret_row["overwritten_or_deleted_later"])
            self.assertTrue(secret_row["aws_access_key_like"])
            self.assertNotIn(SECRET, json.dumps(rows))
            controlled = Path(result["controlled_plaintext_path"]).read_text(encoding="utf-8")
            self.assertIn(SECRET, controlled)
            self.assertEqual(oct(Path(result["controlled_plaintext_path"]).stat().st_mode & 0o777), "0o600")


if __name__ == "__main__":
    unittest.main()

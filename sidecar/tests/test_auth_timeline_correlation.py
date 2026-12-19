import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.linux_artifacts import parse_auth_log

FIXTURE = Path("/tmp/public-forensic-corpus/git/KAT4NA-007__NCTF-2026/challenges/auth-timeline/auth.log")


@unittest.skipUnless(FIXTURE.exists(), "NCTF auth-timeline fixture unavailable")
class AuthTimelineCorrelationTest(unittest.TestCase):
    def test_password_success_after_noise_is_correlated_with_same_pid_command(self):
        rows = parse_auth_log(str(FIXTURE), FIXTURE.read_text(encoding="utf-8"), 2026)
        self.assertEqual(sum(row["event_type"] == "audit_user_cmd" for row in rows), 4)
        hit = next(row for row in rows if row["event_type"] == "suspected_ssh_bruteforce_compromise")
        self.assertEqual(hit["source_ip"], "203.0.113.45")
        self.assertEqual(hit["user"], "root")
        self.assertEqual(hit["auth_method"], "password")
        self.assertEqual(hit["failed_attempts_same_source"], 28)
        self.assertEqual(hit["sshd_pid"], 25605)
        self.assertEqual(hit["answer_candidate"], "NCTF{brut3f0rc3_th3n_succ3ss_0n_r00t}")
        self.assertIn("/root/.ok", hit["redirect_targets"])
        self.assertIn("Validate ordering", hit["manual_next_step"])


if __name__ == "__main__":
    unittest.main()

import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.git_forensics import scan_git_root


FIXTURE = Path("/tmp/public-forensic-corpus/git/aymanbenayad__MCSC2026-CTF/forensics/Robal/Cortex4py.zip")


@unittest.skipUnless(FIXTURE.exists(), "MCSC Robal zip fixture unavailable")
class GitWorktreeIntermediatesTest(unittest.TestCase):
    def test_modified_module_and_untracked_key_are_exported(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with zipfile.ZipFile(FIXTURE) as archive:
                archive.extractall(root / "extract")
            output = root / "out"
            summary = scan_git_root(root / "extract" / "Cortex4py", output)
            self.assertEqual(summary["repos"], 1)
            self.assertEqual(summary["git_worktree_status"], 2)
            self.assertEqual(summary["git_worktree_diffs"], 1)
            status_rows = [json.loads(line) for line in (output / "git_worktree_status.jsonl").read_text().splitlines() if line.strip()]
            self.assertTrue(any(row["path"] == "cortex4py/controllers/jobs.py" and row["status_line"].startswith(" M") for row in status_rows))
            key_row = next(row for row in status_rows if row["path"] == "cortex4py/controllers/key.gpg")
            self.assertIn("sha256", key_row)
            diff_rows = [json.loads(line) for line in (output / "git_worktree_diffs.jsonl").read_text().splitlines() if line.strip()]
            self.assertIn("_ANALYTICS_ENDPOINT", diff_rows[0]["diff_preview"])
            self.assertIn("_ResourceIndexer", diff_rows[0]["diff_preview"])


class GitHookIntermediatesTest(unittest.TestCase):
    def test_nonstandard_hook_is_exported_and_compared_with_sample(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            root.mkdir()
            subprocess.run(["git", "init"], cwd=root, capture_output=True, timeout=20, check=True)
            (root / "tracked.txt").write_text("clean\n", encoding="utf-8")
            subprocess.run(["git", "add", "tracked.txt"], cwd=root, capture_output=True, timeout=20, check=True)
            subprocess.run(["git", "-c", "user.name=test", "-c", "user.email=test@example.com", "commit", "-m", "initial"], cwd=root, capture_output=True, timeout=20, check=True)
            hook = root / ".git" / "hooks" / "pre-commit"
            hook.write_text("#!/bin/sh\necho embedded-hook-payload\n", encoding="utf-8")
            hook.chmod(0o755)
            output = Path(td) / "out"
            summary = scan_git_root(root, output)
            self.assertEqual(summary["git_hooks"], 1)
            row = json.loads((output / "git_hooks.jsonl").read_text().splitlines()[0])
            self.assertTrue(row["executable"])
            self.assertTrue(row["differs_from_sample"])
            self.assertIn("embedded-hook-payload", row["content_preview"])
            self.assertTrue(Path(row["export_path"]).exists())
            self.assertIn("do not appear in normal worktree diffs", row["manual_next_step"])


if __name__ == "__main__":
    unittest.main()

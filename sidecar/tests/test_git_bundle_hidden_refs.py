import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.git_forensics import scan_git_root

GIT = shutil.which("git")


@unittest.skipUnless(GIT, "git unavailable")
class GitBundleHiddenRefsTest(unittest.TestCase):
    def test_bundle_hidden_ref_is_fetched_without_checkout_or_execution(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "buildrepo"
            repo.mkdir()

            def git(*args):
                return subprocess.run([GIT, "-C", str(repo), *args], text=True, capture_output=True, check=True)

            git("init", "-q")
            git("config", "user.email", "a@example.com")
            git("config", "user.name", "A")
            (repo / "chain-3.txt").write_text("frag-3 = 6e417b054d09de89", encoding="utf-8")
            git("add", ".")
            git("commit", "-qm", "hidden")
            hidden = git("rev-parse", "HEAD").stdout.strip()
            git("update-ref", "refs/hidden/drops/final", hidden)
            bundle = root / "handoff.bundle"
            subprocess.run([GIT, "-C", str(repo), "bundle", "create", str(bundle), "refs/hidden/drops/final"], check=True, capture_output=True)
            evidence = root / "evidence"
            evidence.mkdir()
            bundle.rename(evidence / "handoff.bundle")
            output = root / "out"
            result = scan_git_root(evidence, output)
            self.assertEqual(result["git_bundles"], 1)
            bundle_rows = [json.loads(line) for line in (output / "git_bundles.jsonl").open(encoding="utf-8")]
            self.assertEqual(bundle_rows[0]["refs"][0]["ref"], "refs/hidden/drops/final")
            self.assertEqual(bundle_rows[0]["fetched_refs"][0]["object"], hidden)
            patches = (output / "git_patches.jsonl").read_text(encoding="utf-8")
            self.assertIn("6e417b054d09de89", patches)
            inspection = Path(bundle_rows[0]["inspected_git_dir"]).parent
            self.assertFalse((inspection / "chain-3.txt").exists(), "bundle inspection must not check out content")
            self.assertIn("without executing repository content", bundle_rows[0]["manual_next_step"])


if __name__ == "__main__":
    unittest.main()

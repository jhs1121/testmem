import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.cloud_forensics import looks_like_cloud_dataset, scan_cloud_dataset
from macdfir_sidecar.evidence import detect_evidence_type

FIXTURE = Path("/tmp/public-forensic-corpus/git/KAT4NA-007__NCTF-2026/challenges/leaky-prefix")


class CloudS3PolicyTest(unittest.TestCase):
    @unittest.skipUnless(FIXTURE.exists(), "NCTF leaky-prefix fixture unavailable")
    def test_public_star_prefix_collision_is_identified(self):
        self.assertTrue(looks_like_cloud_dataset(FIXTURE))
        evidence_type, _metadata = detect_evidence_type(FIXTURE)
        self.assertEqual(evidence_type, "cloud_object_dataset")
        with tempfile.TemporaryDirectory() as td:
            result = scan_cloud_dataset(FIXTURE, Path(td))
            self.assertEqual(result["objects_evaluated"], 6)
            self.assertEqual(result["prefix_collision_objects"], 1)
            rows = [json.loads(line) for line in (Path(td) / "cloud_forensics.jsonl").open(encoding="utf-8")]
            exposure = {row["key"]: row for row in rows if row.get("kind") == "cloud_s3_object_exposure"}
            self.assertTrue(exposure["assets/public-backup/db-snapshot-note.txt"]["anonymous_read"])
            self.assertTrue(exposure["assets/public-backup/db-snapshot-note.txt"]["prefix_collision"])
            self.assertFalse(exposure["internal/old-ctf-note.txt"]["anonymous_read"])
            self.assertFalse(exposure["internal/old-ctf-note.txt"]["answer_candidate"])
            handoff = (Path(td) / "cloud_analyst_handoff.md").read_text(encoding="utf-8")
            self.assertIn("prefix_collision", handoff)


if __name__ == "__main__":
    unittest.main()

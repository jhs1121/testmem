import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.cloud_forensics import looks_like_cloud_dataset, scan_cloud_dataset
from macdfir_sidecar.evidence import detect_evidence_type

FIXTURE = Path("/tmp/public-forensic-corpus/git/KAT4NA-007__NCTF-2026/challenges/leaky-prefix")


@unittest.skipUnless(FIXTURE.exists(), "NCTF leaky-prefix fixture unavailable")
class CloudS3PolicyTest(unittest.TestCase):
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

    def test_local_object_snapshot_is_exported_for_manual_handoff(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "snapshot"
            (root / "objects" / "assets" / "public-backup").mkdir(parents=True)
            (root / "objects" / "assets" / "public-backup" / "db-snapshot-note.txt").write_text("offline secret evidence", encoding="utf-8")
            (root / "object-index.json").write_text((FIXTURE / "object-index.json").read_text(encoding="utf-8"), encoding="utf-8")
            (root / "bucket-policy.json").write_text((FIXTURE / "bucket-policy.json").read_text(encoding="utf-8"), encoding="utf-8")
            output = Path(td) / "out"
            scan_cloud_dataset(root, output)
            rows = [json.loads(line) for line in (output / "cloud_forensics.jsonl").open(encoding="utf-8")]
            row = next(item for item in rows if item.get("key") == "assets/public-backup/db-snapshot-note.txt")
            self.assertEqual(len(row["local_object_sha256"]), 64)
            exported = Path(row["exported_object_path"])
            self.assertTrue(exported.is_file())
            self.assertEqual(exported.read_text(encoding="utf-8"), "offline secret evidence")


if __name__ == "__main__":
    unittest.main()

    def test_object_versions_and_delete_markers_are_exported(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "dataset"
            root.mkdir()
            (root / "list-object-versions.json").write_text(json.dumps({
                "Versions": [
                    {"Key": "templates/NOTES.txt", "VersionId": "new", "IsLatest": True, "LastModified": "2024", "Size": 10},
                    {"Key": "templates/NOTES.txt", "VersionId": "old", "IsLatest": False, "LastModified": "2023", "Size": 100},
                ],
                "DeleteMarkers": [{"Key": "removed.txt", "VersionId": "dm", "IsLatest": False}],
            }), encoding="utf-8")
            version_dir = root / "versions" / "templates" / "NOTES.txt"
            version_dir.mkdir(parents=True)
            (version_dir / "old").write_text("snapshotHandle: snap-019f040d123456789\n", encoding="utf-8")
            out = Path(td) / "out"
            result = scan_cloud_dataset(root, out)
            self.assertEqual(result["historical_object_versions"], 1)
            self.assertEqual(result["delete_markers"], 1)
            rows = [json.loads(line) for line in (out / "cloud_forensics.jsonl").open(encoding="utf-8")]
            historical = next(row for row in rows if row["kind"] == "cloud_s3_object_version" and row["version_id"] == "old")
            self.assertTrue(historical["exported_version_path"].endswith("templates/NOTES.txt/old"))
            self.assertEqual(Path(historical["exported_version_path"]).read_text(encoding="utf-8"), "snapshotHandle: snap-019f040d123456789\n")

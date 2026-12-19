import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.ethereum_forensics import looks_like_ethereum_dataset, scan_ethereum_dataset

FIXTURE = Path("/tmp/public-forensic-corpus/git/aymanbenayad__MCSC2026-CTF/Blockchain/lost_forest/lost_forest.zip")


@unittest.skipUnless(FIXTURE.exists(), "MCSC lost_forest fixture unavailable")
class EthereumDatasetTest(unittest.TestCase):
    def test_lost_forest_dataset_exports_manual_intermediate_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "dataset"
            root.mkdir()
            with zipfile.ZipFile(FIXTURE) as archive:
                archive.extractall(root)
            dataset = root / "lost_forest"
            self.assertTrue(looks_like_ethereum_dataset(dataset))
            output = Path(tmp) / "out"
            summary = scan_ethereum_dataset(dataset, output)
            self.assertEqual(summary["status"], "completed")
            self.assertGreaterEqual(summary["mempool_transactions"], 40)
            self.assertGreaterEqual(summary["trace_calls"], 400)
            rows = [json.loads(line) for line in (output / "ethereum_forensics.jsonl").read_text().splitlines() if line.strip()]
            mempool = next(row for row in rows if row["kind"] == "ethereum_mempool_transaction" and row["selector"])
            self.assertIn("32-byte input words", mempool["manual_next_step"])
            self.assertTrue((output / "ethereum_analyst_handoff.md").exists())
            self.assertTrue((output / "ethereum_address_summary.jsonl").exists())


if __name__ == "__main__":
    unittest.main()

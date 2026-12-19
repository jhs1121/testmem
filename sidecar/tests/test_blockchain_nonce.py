import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.blockchain_forensics import analyze_bitcoin_transactions, looks_like_bitcoin_transaction_export

FIXTURE = Path("/tmp/public-forensic-corpus/git/aymanbenayad__MCSC2026-CTF/Blockchain/Bitcoin_Is_Unbreakable/tx.hex")
EXPECTED = "0xe1e84c8cb95b1a768d6e556d4cde1f53f2b35e6749b02b98ccb5de1c86ef396e"


@unittest.skipUnless(FIXTURE.exists(), "MCSC Bitcoin transaction fixture unavailable")
class BitcoinNonceReuseTest(unittest.TestCase):
    def test_nonce_reuse_private_key_is_verified(self):
        self.assertTrue(looks_like_bitcoin_transaction_export(FIXTURE))
        rows, stats = analyze_bitcoin_transactions(FIXTURE.read_text().splitlines())
        self.assertEqual(stats["transactions_parsed"], 1)
        hits = [row for row in rows if row.get("kind") == "bitcoin_ecdsa_nonce_reuse" and row.get("private_key_recovered")]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["answer_candidate"], EXPECTED)
        self.assertIn("exactly matches", hits[0]["verification"])
        self.assertIn("line/input/txid", next(row for row in rows if row["kind"] == "bitcoin_transaction")["manual_next_step"])


if __name__ == "__main__":
    unittest.main()

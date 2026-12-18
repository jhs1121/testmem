import json
import shutil
import subprocess
import unittest
from pathlib import Path


class DnsTransactionIdTest(unittest.TestCase):
    def test_triss_dns_transaction_id_channel(self):
        python = Path("/home/ubuntu/.macdfir/toolchain/venvs/network-tools/bin/python")
        source = Path("/tmp/public-forensic-corpus/git/BarSides__TRISS_CTF_2026/Forensics/Intermediate 1/files/challenge.pcap")
        worker = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "network_worker.py"
        if not python.exists() or not source.exists():
            self.skipTest("TRISS DNS fixture or network toolchain unavailable")
        output = Path("/tmp/macdfir-dnsid-unit")
        shutil.rmtree(output, ignore_errors=True)
        output.mkdir()
        completed = subprocess.run([str(python), str(worker), str(source), str(output)], capture_output=True, text=True, timeout=30)
        self.assertEqual(completed.returncode, 0, completed.stderr[-500:])
        rows = [json.loads(line) for line in (output / "network_decoded_payloads.jsonl").read_text().splitlines() if line.strip()]
        row = next(item for item in rows if item.get("kind") == "dns_transaction_id_channel")
        self.assertIn("usr:JKos,pass:tunicLif3", row["decoded_preview"])
        self.assertIn("dns-transaction-id", row["transforms"])
        indicators = [json.loads(line) for line in (output / "network_attack_indicators.jsonl").read_text().splitlines() if line.strip()]
        self.assertTrue(any(item.get("type") == "dns_transaction_id_covert_channel" and item.get("answer_candidate") for item in indicators))
        shutil.rmtree(output, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

FIXTURE = Path("/tmp/public-forensic-corpus/git/ark-sys__ctf/rootme/forensic/ch21forensic/ch21.pcap")
WORKER = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "network_worker.py"
NETWORK_PYTHON = Path("/home/ubuntu/.macdfir/toolchain/venvs/network-tools/bin/python")
EXPECTED_SHA256 = "0f8a3c50e0ebcde4cbdb8b88c94c654f20e9a51794e7d5e86b4fe3f3c81e3f60"


@unittest.skipUnless(FIXTURE.exists() and NETWORK_PYTHON.exists(), "Root-me ch21 fixture or network toolchain unavailable")
class DnsHexSubdomainFileTransferTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        subprocess.run([str(NETWORK_PYTHON), str(WORKER), str(FIXTURE), cls.tmp.name], check=True, capture_output=True, timeout=120)
        cls.output = Path(cls.tmp.name)
        cls.rows = [json.loads(line) for line in (cls.output / "network_decoded_payloads.jsonl").read_text().splitlines() if line.strip()]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_png_is_reconstructed_exactly_once(self):
        rows = [row for row in self.rows if row.get("kind") == "dns_hex_subdomain_embedded_file"]
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["embedded_file_kind"], "png")
        self.assertEqual(row["payload_bytes"], 6929)
        self.assertEqual(row["decoded_sha256"], EXPECTED_SHA256)
        self.assertEqual(row["recovered_filename"], "flag.png")
        exported = Path(row["exported_path"])
        self.assertTrue(exported.is_file())
        self.assertEqual(exported.read_bytes()[:8], b"\x89PNG\r\n\x1a\n")

    def test_datagram_headers_and_manual_chain_are_preserved(self):
        row = next(row for row in self.rows if row.get("kind") == "dns_hex_subdomain_tunnel_stream" and row.get("payload_bytes", 0) > 1000)
        self.assertEqual(row["datagram_count"], 78)
        self.assertEqual(row["payload_datagram_count"], 71)
        self.assertTrue(all(len(header) == 18 for header in row["datagram_headers"]))
        self.assertIn("strip-9byte-datagram-header", row["transforms"])
        self.assertIn("implementation-specific", row["manual_next_step"])


if __name__ == "__main__":
    unittest.main()

import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.ad_forensics import analyze_timeroasting, extract_hostname_candidates, md4, nt_hash, parse_mssntp_event


class AdTimeroastingTest(unittest.TestCase):
    def test_pure_python_md4_vectors(self):
        self.assertEqual(md4(b"").hex(), "31d6cfe0d16ae931b73c59d7e0c089c0")
        self.assertEqual(md4(b"abc").hex(), "a448017aaf21d8525fc10ae87aa6729d")
        self.assertEqual(nt_hash("password").hex(), "8846f7eaee8fb117ad06bdd830b7586c")

    def test_timeroasting_response_cracks_hostname_password(self):
        body = bytes.fromhex("1c0111e9000000000000000000000000000000000000000000000000000000000000000000000000000000")[:48].ljust(48, b"\x00")
        mac = hashlib.md5(nt_hash("node18") + body).digest()
        events = []
        for index, rid in enumerate(range(1000, 1008)):
            request_body = bytes([0x1B]) + body[1:]
            response = body + rid.to_bytes(4, "big") + mac
            request = request_body + rid.to_bytes(4, "big") + b"\x00" * 16
            client_event = parse_mssntp_event(request, "198.51.100.16", "192.0.2.10", 49152, 123, "2025-12-02T00:00:00Z", index * 2)
            server_event = parse_mssntp_event(response, "192.0.2.10", "198.51.100.16", 123, 49152, "2025-12-02T00:00:01Z", index * 2 + 1)
            self.assertIsNotNone(client_event)
            self.assertIsNotNone(server_event)
            events.extend([client_event, server_event])
        blob = "noise NODE18$ noise".encode("utf-16-le")
        rows, cracked = analyze_timeroasting(events, blob)
        self.assertTrue(any(row.get("kind") == "mssntp_timeroasting_pattern" for row in rows))
        self.assertEqual(len(cracked), 8)
        self.assertEqual(cracked[0]["password_candidate"], "node18")
        self.assertEqual(cracked[0]["rid_candidate"], 1000)
        self.assertIn("MD5(NT_HASH||NTP_BODY)", cracked[0]["verification"])


if __name__ == "__main__":
    unittest.main()

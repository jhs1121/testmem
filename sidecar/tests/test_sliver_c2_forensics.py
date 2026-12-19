import base64
import gzip
import json
import subprocess
import os
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from macdfir_sidecar.network_worker import analyze_sliver_dns_events, analyze_sliver_http_streams, sliver_key_candidates_from_environment
from macdfir_sidecar.sliver_c2_forensics import SLIVER_B64, STD_B64, decode_body_candidates, decode_sliver_encoded, encode_sliver_b32, memory_key_candidates, nonce_encoder_candidates, parse_envelope, write_sliver_handoff


def varint(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | 0x80 if value else byte)
        if not value:
            return bytes(out)


def field(number, wire, payload):
    return varint((number << 3) | wire) + payload


def sliver_b64(data):
    return base64.b64encode(data).decode().rstrip("=").translate(str.maketrans(STD_B64, SLIVER_B64)).encode()


def encrypted_envelope(key):
    nested = field(1, 2, varint(9) + b"TEST-HOST") + field(2, 2, varint(8) + b"testuser")
    envelope = field(1, 0, varint(77)) + field(2, 0, varint(42)) + field(3, 2, varint(len(nested)) + nested)
    nonce = b"\x01" * 12
    return nonce + ChaCha20Poly1305(key).encrypt(nonce, gzip.compress(envelope), None)


class SliverC2ForensicsTest(unittest.TestCase):
    def test_custom_base64_and_envelope_parser(self):
        payload = b"\x08\x2a\x1a\x03abc"
        encoded = sliver_b64(payload)
        candidates = dict(decode_body_candidates(encoded))
        self.assertEqual(candidates.get(payload), "sliver-custom-base64")
        envelope = parse_envelope(payload)
        self.assertEqual(envelope["id"], 42)
        self.assertEqual(envelope["type"], 0)
        self.assertEqual(envelope["data"], b"abc")


    def test_nonce_encoder_ids_and_exact_decoders(self):
        nonces = nonce_encoder_candidates("/api.php?w=34195381")
        self.assertEqual(nonces[0]["encoder_id"], 13)
        payload = b"hello encrypted payload"
        self.assertEqual(decode_sliver_encoded(sliver_b64(payload), 13), (payload, "b64"))
        words = b" ".join(bytes([value]) for value in []) or b""
        word_payload = bytes([65, 66, 67])
        encoded_words = " ".join(chr(value) for value in word_payload).encode()
        self.assertEqual(decode_sliver_encoded(encoded_words, 31), (word_payload, "words"))
        compressed = gzip.compress(payload)
        self.assertEqual(decode_sliver_encoded(compressed, 49), (payload, "gzip"))
        self.assertEqual(decode_sliver_encoded(sliver_b64(compressed), 64), (payload, "gzip-b64"))
        self.assertEqual(decode_sliver_encoded(payload.hex().encode(), 92), (payload, "hex"))

    def test_http_sliver_session_decrypts_only_with_authenticated_key(self):
        key = bytes(range(32))
        blob = encrypted_envelope(key)
        body = sliver_b64(blob)
        request = b"POST /php/login.html?x=13 HTTP/1.1\r\nHost: c2.example\r\nCookie: PHPSESSID=abc\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
        streams = {
            ("10.0.0.2", 40000, "10.0.0.1", 80, "TCP"): {
                ("10.0.0.2", 40000, "10.0.0.1", 80): [{"seq": 1, "index": 1, "timestamp": "t", "payload": request}]
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            old = os.environ.get("MACDFIR_SLIVER_SESSION_KEY")
            os.environ["MACDFIR_SLIVER_SESSION_KEY"] = key.hex()
            try:
                rows, sources = analyze_sliver_http_streams(streams, Path(tmp))
            finally:
                if old is None:
                    os.environ.pop("MACDFIR_SLIVER_SESSION_KEY", None)
                else:
                    os.environ["MACDFIR_SLIVER_SESSION_KEY"] = old
            decrypted = [row for row in rows if row.get("kind") == "sliver_decrypted_session"]
            self.assertEqual(len(decrypted), 1)
            row = decrypted[0]
            self.assertEqual(row["envelope_id"], 77)
            self.assertEqual(row["envelope_type"], 42)
            self.assertEqual(row["cipher"], "chacha20-poly1305")
            self.assertTrue(row["compressed"])
            self.assertIn("TEST-HOST", row["protobuf_strings"])
            self.assertIn("testuser", row["protobuf_strings"])
            self.assertEqual(len(sources), 1)
            write_sliver_handoff(rows, Path(tmp))
            self.assertTrue((Path(tmp) / "sliver_c2_analyst_handoff.md").exists())

    def test_http_sliver_without_key_exports_candidate_not_plaintext(self):
        key = bytes(range(32))
        body = sliver_b64(encrypted_envelope(key))
        request = b"POST /api/signin.php?z=9 HTTP/1.1\r\nHost: c2.example\r\nCookie: SID=abc\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
        streams = {("10.0.0.2", 40000, "10.0.0.1", 80, "TCP"): {("10.0.0.2", 40000, "10.0.0.1", 80): [{"seq": 1, "index": 1, "timestamp": "t", "payload": request}]}}
        with tempfile.TemporaryDirectory() as tmp:
            old = os.environ.pop("MACDFIR_SLIVER_SESSION_KEY", None)
            try:
                rows, sources = analyze_sliver_http_streams(streams, Path(tmp))
            finally:
                if old is not None:
                    os.environ["MACDFIR_SLIVER_SESSION_KEY"] = old
            self.assertEqual(sources, [])
            candidates = [row for row in rows if row.get("kind") == "sliver_encrypted_candidate"]
            self.assertEqual(len(candidates), 1)
            self.assertEqual(candidates[0]["encoder"], "sliver-custom-base64")
            self.assertTrue(Path(candidates[0]["exported_path"]).exists())
            self.assertIn("not plaintext", candidates[0]["manual_next_step"])


    def test_dns_sliver_reassembly_and_authenticated_decrypt(self):
        key = bytes(range(32))
        blob = encrypted_envelope(key)
        dns_message = field(1, 0, varint(8)) + field(2, 0, varint(1234)) + field(3, 0, varint(0)) + field(4, 0, varint(1)) + field(5, 0, varint(len(blob))) + field(6, 2, varint(len(blob)) + blob)
        encoded = encode_sliver_b32(dns_message)
        labels = [encoded[index:index + 50] for index in range(0, len(encoded), 50)]
        qname = ".".join(labels + ["c2", "example"])
        events = [{"timestamp": "t", "src": "10.0.0.2", "dst": "10.0.0.1", "query": qname, "dns_id": 9, "packet_index": 7}]
        with tempfile.TemporaryDirectory() as tmp:
            old = os.environ.get("MACDFIR_SLIVER_SESSION_KEY")
            os.environ["MACDFIR_SLIVER_SESSION_KEY"] = key.hex()
            try:
                rows, sources = analyze_sliver_dns_events(events, Path(tmp))
            finally:
                if old is None:
                    os.environ.pop("MACDFIR_SLIVER_SESSION_KEY", None)
                else:
                    os.environ["MACDFIR_SLIVER_SESSION_KEY"] = old
            decrypted = [row for row in rows if row.get("kind") == "sliver_decrypted_session"]
            self.assertEqual(len(decrypted), 1)
            self.assertEqual(decrypted[0]["transport"], "dns")
            self.assertEqual(decrypted[0]["message_type"], "data-from-implant")
            self.assertEqual(decrypted[0]["envelope_id"], 77)
            self.assertEqual(decrypted[0]["envelope_type"], 42)
            self.assertIn("TEST-HOST", decrypted[0]["protobuf_strings"])
            self.assertEqual(len(sources), 1)


    def test_public_sliver_http_capture_exports_candidates_without_fake_plaintext(self):
        fixture = Path("/tmp/public-forensic-corpus/git/tdmathison__Sliver_Pcaps/sliver_pcaps.tar.gz")
        extracted = Path("/tmp/sliver-pcaps/sliver_pcaps/sliver_beacon_http.pcapng")
        if not extracted.exists() and fixture.exists():
            import tarfile
            target = Path("/tmp/sliver-pcaps")
            target.mkdir(exist_ok=True)
            with tarfile.open(fixture) as archive:
                archive.extractall(target)
        if not extracted.exists():
            self.skipTest("public Sliver pcap fixture unavailable")
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            result = subprocess.run([sys.executable, str(Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "network_worker.py"), str(extracted), str(out)], capture_output=True, text=True, timeout=90)
            self.assertEqual(result.returncode, 0, result.stderr[-1000:])
            rows = [json.loads(line) for line in (out / "network_sliver_c2.jsonl").open(encoding="utf-8")]
            encrypted = [row for row in rows if row["kind"] == "sliver_encrypted_candidate"]
            self.assertEqual(len(encrypted), 4)
            exchanges = [row for row in rows if row["kind"] == "sliver_key_exchange"]
            self.assertEqual(len(exchanges), 1)
            self.assertEqual(exchanges[0]["key_exchange"]["kind"], "curve25519-xsalsa20poly1305-nacl-box")
            self.assertEqual(exchanges[0]["key_exchange"]["embedded_plaintext_bytes"], 34)
            self.assertEqual(exchanges[0]["key_exchange"]["sender_public_key_sha256"], "f7bdfaa053adb05bbc26fa537ec5aa646bc083a67978add1e1024ad16aba4f7e")
            self.assertTrue(Path(exchanges[0]["exported_path"]).exists())
            urls = {row.get("url") for row in encrypted}
            self.assertIn("/samples.html?y=7s2274437&yt=70111168", urls)
            self.assertIn("/api.php?w=34195381", urls)
            self.assertIn("/samples.php?p=869x30663", urls)
            self.assertIn("/bundle/array.js?i=p99121344", urls)
            self.assertEqual(sum(1 for row in encrypted if row.get("encoder") == "gzip"), 1)
            self.assertEqual(sum(1 for row in encrypted if row.get("encoder") == "b64"), 1)
            self.assertEqual(sum(1 for row in encrypted if row.get("encoder") == "gzip-b64"), 1)
            self.assertEqual(sum(1 for row in encrypted if row.get("encoder") == "gzip-words"), 1)
            self.assertEqual({row.get("encoder_id") for row in encrypted}, {13, 45, 49, 64})
            self.assertFalse(any(row["kind"] == "sliver_decrypted_session" for row in rows))
            self.assertTrue((out / "sliver_c2_analyst_handoff.md").exists())
            self.assertEqual(len(list((out / "sliver_encrypted_candidates").glob("*.bin"))), 5)

    def test_public_sliver_dns_capture_decodes_totp_control_message(self):
        fixture = Path("/tmp/sliver-pcaps/sliver_pcaps/sliver_beacon_dns.pcapng")
        if not fixture.exists():
            self.skipTest("public Sliver DNS pcap fixture unavailable")
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            result = subprocess.run([sys.executable, str(Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "network_worker.py"), str(fixture), str(out)], capture_output=True, text=True, timeout=90)
            self.assertEqual(result.returncode, 0, result.stderr[-1000:])
            rows = [json.loads(line) for line in (out / "network_sliver_c2.jsonl").open(encoding="utf-8")]
            row = next(item for item in rows if item["kind"] == "sliver_dns_control_message")
            self.assertEqual(row["message_type"], "totp")
            self.assertEqual(row["encoding"], "sliver-base32")
            self.assertEqual(row["first_query"], "baakbjhn96d8.192.168.139.130")
            self.assertIn("structurally valid", row["manual_next_step"])


    def test_controlled_key_file_json_feeds_session_key_candidates(self):
        key = bytes(range(32))
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "keys.json"
            path.write_text(json.dumps([{"key_hex": key.hex(), "offset": 1}]), encoding="utf-8")
            old = os.environ.get("MACDFIR_SLIVER_KEY_FILE")
            os.environ["MACDFIR_SLIVER_KEY_FILE"] = str(path)
            try:
                self.assertEqual(sliver_key_candidates_from_environment(), [key])
            finally:
                if old is None:
                    os.environ.pop("MACDFIR_SLIVER_KEY_FILE", None)
                else:
                    os.environ["MACDFIR_SLIVER_KEY_FILE"] = old


    def test_memory_image_key_carving_can_decrypt_http_session_when_explicitly_supplied(self):
        key = bytes(range(32))
        blob = encrypted_envelope(key)
        body = sliver_b64(blob)
        request = b"POST /php/login.html?x=13 HTTP/1.1\r\nHost: c2.example\r\nCookie: PHPSESSID=abc\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
        streams = {("10.0.0.2", 40000, "10.0.0.1", 80, "TCP"): {("10.0.0.2", 40000, "10.0.0.1", 80): [{"seq": 1, "index": 1, "timestamp": "t", "payload": request}]}}
        with tempfile.TemporaryDirectory() as td:
            memory = Path(td) / "implant.dmp"
            memory.write_bytes(b"A" * 100 + b"\x00\x00" + key + b"abc\x00\xc0\x00" + b"Z" * 100)
            old = os.environ.get("MACDFIR_SLIVER_MEMORY_IMAGE")
            os.environ["MACDFIR_SLIVER_MEMORY_IMAGE"] = str(memory)
            try:
                rows, _sources = analyze_sliver_http_streams(streams, Path(td) / "out")
            finally:
                if old is None:
                    os.environ.pop("MACDFIR_SLIVER_MEMORY_IMAGE", None)
                else:
                    os.environ["MACDFIR_SLIVER_MEMORY_IMAGE"] = old
            decrypted = [row for row in rows if row.get("kind") == "sliver_decrypted_session"]
            self.assertEqual(len(decrypted), 1)
            self.assertEqual(decrypted[0]["envelope_id"], 77)

    def test_memory_key_regex_candidates(self):
        key = b"K" * 32
        memory = b"xx\x00\x00" + key + b"abc\x00\xc0\x00yy"
        self.assertEqual(memory_key_candidates(memory), [key])


if __name__ == "__main__":
    unittest.main()

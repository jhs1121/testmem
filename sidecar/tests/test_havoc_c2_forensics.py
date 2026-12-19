import json
import os
import struct
import tempfile
import unittest
from pathlib import Path

from macdfir_sidecar.havoc_c2_forensics import aes256_ctr_crypt, parse_havoc_registration, parse_havoc_request_header, parse_havoc_response_records
from macdfir_sidecar.network_worker import analyze_havoc_http_streams

MAGIC = 0xDEADBEEF
AGENT = 0x11223344
KEY = bytes(range(32))
IV = bytes(range(16))


def b32(value):
    return struct.pack(">I", value)


def field(data):
    return b32(len(data)) + data


def registration_plaintext():
    data = b32(AGENT)
    data += field(b"WORKSTATION")
    data += field(b"alice")
    data += field(b"CORP")
    data += field(b"10.0.0.5")
    data += field("notepad.exe".encode("utf-16-le"))
    data += b32(4321) + b32(4322) + b32(1000) + b32(2) + b32(1)
    data += struct.pack(">Q", 0x140000000)
    data += b"".join(b32(x) for x in [10, 0, 19045, 0, 0])
    data += b32(2) + b32(5) + b32(10) + struct.pack(">Q", 0) + b32(0)
    return data


def havoc_init_package():
    plain = registration_plaintext()
    payload = KEY + IV + aes256_ctr_crypt(KEY, IV, plain)
    total = b32(0) + b32(MAGIC) + b32(AGENT) + b32(99) + b32(1) + payload
    return b32(len(total) - 4) + total[4:], plain


def havoc_agent_package(entry_payload):
    entry = b32(4112) + b32(77) + field(entry_payload)
    encrypted = aes256_ctr_crypt(KEY, IV, entry)
    total = b32(0) + b32(MAGIC) + b32(AGENT) + b32(1) + b32(2) + encrypted
    return b32(len(total) - 4) + total[4:], entry


def http_request(body, path="/api.php"):
    return b"POST " + path.encode() + b" HTTP/1.1\r\nHost: c2.example\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body


def http_response(body):
    return b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body


class HavocC2Tests(unittest.TestCase):
    def test_init_package_parses_and_validates_registration(self):
        package, plain = havoc_init_package()
        header = parse_havoc_request_header(package)
        self.assertIsNotNone(header)
        self.assertEqual(header["command"], 99)
        payload = header["payload"]
        decrypted = aes256_ctr_crypt(payload[:32], payload[32:48], payload[48:])
        registration = parse_havoc_registration(decrypted, header["agent_id"])
        self.assertIsNotNone(registration)
        self.assertEqual(registration["hostname"], "WORKSTATION")
        self.assertEqual(registration["username"], "alice")
        self.assertEqual(decrypted, plain)

    def test_response_record_layout(self):
        encrypted = aes256_ctr_crypt(KEY, IV, b"task-output")
        body = struct.pack("<III", 4112, 77, len(encrypted)) + encrypted
        records = parse_havoc_response_records(body)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["command_name"], "COMMAND_PROC")
        self.assertEqual(records[0]["encrypted_payload"], encrypted)

    def test_http_registration_message_and_server_job_decrypt_with_handoff(self):
        init_package, _ = havoc_init_package()
        agent_package, entry_plain = havoc_agent_package(b"whoami\nalice output marker")
        init_ack_plain = struct.pack("<I", AGENT)
        init_ack = aes256_ctr_crypt(KEY, IV, init_ack_plain)
        server_plain = b"run notepad.exe /user:alice"
        server_encrypted = aes256_ctr_crypt(KEY, IV, server_plain)
        server_body = struct.pack("<III", 4112, 77, len(server_encrypted)) + server_encrypted
        client_data = http_request(init_package) + http_request(agent_package)
        server_data = http_response(init_ack) + http_response(server_body)
        key = ("10.0.0.5", 5000, "10.0.0.10", 80, "TCP")
        streams = {key: {
            ("10.0.0.5", 5000, "10.0.0.10", 80): [{"seq": 1, "index": 1, "timestamp": "2026-01-01T00:00:00Z", "payload": client_data}],
            ("10.0.0.10", 80, "10.0.0.5", 5000): [{"seq": 1, "index": 2, "timestamp": "2026-01-01T00:00:01Z", "payload": server_data}],
        }}
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            rows, sources = analyze_havoc_http_streams(streams, out)
            kinds = [row["kind"] for row in rows]
            self.assertIn("havoc_agent_registration", kinds)
            self.assertIn("havoc_agent_message", kinds)
            self.assertIn("havoc_server_jobs", kinds)
            registration = next(row for row in rows if row["kind"] == "havoc_agent_registration")
            self.assertEqual(registration["hostname"], "WORKSTATION")
            self.assertNotIn("aes_key_hex", json.dumps(registration))
            controlled = out / "havoc_controlled_session_keys.json"
            self.assertTrue(controlled.exists())
            self.assertEqual(oct(controlled.stat().st_mode & 0o777), "0o600")
            controlled_data = json.loads(controlled.read_text())
            self.assertEqual(controlled_data[0]["aes_key_hex"], KEY.hex())
            message = next(row for row in rows if row["kind"] == "havoc_agent_message")
            self.assertTrue(message["framing_validated"])
            self.assertEqual(message["entries"][0]["command_name"], "COMMAND_PROC")
            server = [row for row in rows if row["kind"] == "havoc_server_jobs"]
            self.assertTrue(any("run notepad.exe" in item for row in server for job in row.get("jobs", []) for item in job.get("strings", [])))
            self.assertTrue(any(source["kind"] == "havoc_agent_plaintext" and source["payload"] == entry_plain for source in sources))
            self.assertTrue((out / "havoc_decrypted_payloads").exists())

    def test_public_mayhem_capture_decrypts_havoc_commands_when_available(self):
        fixture = Path("/tmp/public-forensic-corpus/git/MynameisKoi__CTF/THM/mayhemroom/traffic.pcapng")
        if not fixture.exists():
            self.skipTest("public TryHackMe Mayhem pcap fixture unavailable")
        import subprocess
        import sys
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            worker = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "network_worker.py"
            result = subprocess.run([sys.executable, str(worker), str(fixture), str(out)], capture_output=True, text=True, timeout=90)
            self.assertEqual(result.returncode, 0, result.stderr[-1000:])
            rows = [json.loads(line) for line in (out / "network_havoc_c2.jsonl").open(encoding="utf-8")]
            registration = next(row for row in rows if row["kind"] == "havoc_agent_registration")
            self.assertEqual(registration["hostname"], "WIN-9H86M71MBE9")
            self.assertEqual(registration["username"], "paco")
            self.assertEqual(registration["internal_ip"], "10.0.2.38")
            jobs = [job for row in rows for job in row.get("jobs", [])]
            commands = [job.get("process_args", "") for job in jobs]
            self.assertIn("/c ipconfig", commands)
            self.assertIn("/c systeminfo", commands)
            self.assertTrue(any("net localgroup administrators administrato /add" in command for command in commands))
            self.assertTrue(any("type C:\\Users\\paco\\Desktop\\Files\\clients.csv" in command for command in commands))
            self.assertEqual(sum(1 for row in rows if row["kind"] == "havoc_agent_poll"), 70)
            self.assertTrue((out / "havoc_c2_analyst_handoff.md").exists())
            ordinary = (out / "network_havoc_c2.jsonl").read_text(encoding="utf-8")
            self.assertNotIn(bytes(KEY).hex(), ordinary)



if __name__ == "__main__":
    unittest.main()

import json
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from macdfir_sidecar.network_worker import analyze_tds_streams

NETWORK_PYTHON = Path("/home/ubuntu/.macdfir/toolchain/venvs/network-tools/bin/python")
WORKER = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "network_worker.py"


def encode_tds_password(value: str) -> bytes:
    raw = value.encode("utf-16le")
    return bytes((((byte & 0x0F) << 4) | ((byte & 0xF0) >> 4)) ^ 0xA5 for byte in raw)


def login7_payload() -> bytes:
    buf = bytearray(300)
    fields = {"hostname": "HOST", "username": "sa", "password": "Passw0rd!", "appname": "sqlcmd", "servername": "SQL01", "client_interface": "lib", "database": "SECRET_GOLD"}
    indexes = {"hostname": 36, "username": 40, "password": 44, "appname": 48, "servername": 52, "client_interface": 60, "database": 68}
    pos = 100
    for name, table in indexes.items():
        data = encode_tds_password(fields[name]) if name == "password" else fields[name].encode("utf-16le")
        buf[table:table + 4] = struct.pack("<HH", pos, len(data) // 2)
        buf[pos:pos + len(data)] = data
        pos += len(data)
    return bytes(buf[:pos])


def tds_packet(packet_type: int, payload: bytes) -> bytes:
    return bytes([packet_type, 1]) + struct.pack(">H", len(payload) + 8) + b"\x00\x00\x01\x00" + payload


class NetworkTdsMssqlTest(unittest.TestCase):
    def test_login7_password_and_sql_batch_are_recovered_safely(self):
        if not NETWORK_PYTHON.exists():
            self.skipTest("network-tools venv unavailable")
        query = "EXEC AS LOGIN sa; SELECT * FROM island; xp_cmdshell whoami;".encode("utf-16le")
        payload = tds_packet(16, login7_payload()) + tds_packet(1, query)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pcap = root / "mssql.pcap"
            maker = root / "make.py"
            maker.write_text(
                "from scapy.all import IP,TCP,Raw,wrpcap\nimport sys\n"
                f"payload={payload!r}\n"
                "wrpcap(sys.argv[1],[IP(src='10.0.0.5',dst='10.0.0.10')/TCP(sport=40000,dport=1433,seq=1,flags='PA')/Raw(payload)])\n",
                encoding="utf-8",
            )
            subprocess.run([str(NETWORK_PYTHON), str(maker), str(pcap)], check=True, capture_output=True)
            out = root / "out"
            result = subprocess.run([str(NETWORK_PYTHON), str(WORKER), str(pcap), str(out)], capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr[-1000:])
            rows = [json.loads(line) for line in (out / "network_tds_mssql.jsonl").open(encoding="utf-8")]
            login = next(row for row in rows if row.get("kind") == "tds_login7")
            batch = next(row for row in rows if row.get("kind") == "tds_sql_batch")
            self.assertEqual(login["username"], "sa")
            self.assertEqual(login["database"], "SECRET_GOLD")
            self.assertTrue(login["password_present"])
            self.assertNotIn("Passw0rd", json.dumps(login, ensure_ascii=False))
            controlled = json.loads((out / "tds_controlled_secrets.json").read_text(encoding="utf-8"))
            self.assertEqual(controlled[0]["password"], "Passw0rd!")
            self.assertEqual((out / "tds_controlled_secrets.json").stat().st_mode & 0o777, 0o600)
            self.assertIn("xp_cmdshell", batch["sql_text_preview"])
            indicators = [json.loads(line) for line in (out / "network_attack_indicators.jsonl").open(encoding="utf-8")]
            self.assertTrue(any(row.get("type") == "mssql_tds_login_password_obfuscation_recovered" for row in indicators))

    def test_tls_noise_on_non_tds_port_is_not_carved_as_tds(self):
        tls_noise = b"" + bytes(range(256)) * 4 + tds_packet(16, login7_payload())
        streams = {
            ("140.82.118.4", 443, "192.168.170.159", 42174, "TCP"): {
                ("140.82.118.4", 443, "192.168.170.159", 42174): [{"seq": 1, "payload": tls_noise, "timestamp": "t", "index": 1}]
            }
        }
        rows, secrets = analyze_tds_streams(streams)
        self.assertEqual(rows, [])
        self.assertEqual(secrets, [])

    def test_valid_login_on_nonstandard_port_still_scans(self):
        payload = tds_packet(16, login7_payload())
        streams = {
            ("10.0.0.5", 40000, "10.0.0.10", 11433, "TCP"): {
                ("10.0.0.5", 40000, "10.0.0.10", 11433): [{"seq": 1, "payload": payload, "timestamp": "t", "index": 1}]
            }
        }
        rows, secrets = analyze_tds_streams(streams)
        self.assertTrue(any(row.get("kind") == "tds_login7" for row in rows))
        self.assertEqual(secrets[0]["password"], "Passw0rd!")



if __name__ == "__main__":
    unittest.main()

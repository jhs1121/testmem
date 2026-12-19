import json
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

NETWORK_PYTHON = Path("/home/ubuntu/.macdfir/toolchain/venvs/network-tools/bin/python")
WORKER = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "network_worker.py"


def secbuf(buf: bytes, pos: int) -> bytes:
    return struct.pack("<HHI", len(buf), len(buf), pos)


def ntlm_fixture() -> bytes:
    target = "CORP".encode("utf-16le")
    type2 = bytearray(b"NTLMSSP\x00" + struct.pack("<I", 2) + secbuf(target, 64) + b"\x06\x01\xb1\x1d" + bytes.fromhex("1122334455667788") + b"\x00" * 32 + target)
    lm = b"L" * 24
    nt = b"N" * 16 + b"\x01\x01\x00\x00" + b"\x00" * 8 + b"C" * 8 + b"\x00" * 10
    domain = "CORP".encode("utf-16le")
    user = "alice".encode("utf-16le")
    workstation = "WS".encode("utf-16le")
    parts = []
    pos = 64
    for buf in (lm, nt, domain, user, workstation, b""):
        parts.append((buf, pos))
        pos += len(buf)
    type3 = bytearray(b"NTLMSSP\x00" + struct.pack("<I", 3))
    for buf, position in parts:
        type3 += secbuf(buf, position)
    type3 += struct.pack("<I", 1)
    for buf, _position in parts:
        type3 += buf
    return bytes(type2) + b"SMBPADDING" + bytes(type3)


class NetworkRawNtlmsspTest(unittest.TestCase):
    def test_raw_smb_ntlmssp_carves_netntlm_hashcat_row(self):
        if not NETWORK_PYTHON.exists():
            self.skipTest("network-tools venv unavailable")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pcap = root / "ntlm.pcap"
            maker = root / "make.py"
            maker.write_text(
                "from scapy.all import IP,TCP,Raw,wrpcap\nimport sys\n"
                f"payload={ntlm_fixture()!r}\n"
                "wrpcap(sys.argv[1],[IP(src='10.0.0.5',dst='10.0.0.10')/TCP(sport=40000,dport=445,seq=1,flags='PA')/Raw(payload)])\n",
                encoding="utf-8",
            )
            subprocess.run([str(NETWORK_PYTHON), str(maker), str(pcap)], check=True, capture_output=True)
            out = root / "out"
            result = subprocess.run([str(NETWORK_PYTHON), str(WORKER), str(pcap), str(out)], capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr[-1000:])
            rows = [json.loads(line) for line in (out / "network_ntlm_credentials.jsonl").open(encoding="utf-8")]
            row = next(item for item in rows if item.get("transport") == "raw_tcp_ntlmssp")
            self.assertEqual(row["username"], "alice")
            self.assertEqual(row["domain"], "CORP")
            self.assertEqual(row["hashcat_mode"], "5600")
            self.assertIn("1122334455667788", row["hashcat_format"])
            self.assertIn("not proof of successful relay", row["manual_next_step"])


if __name__ == "__main__":
    unittest.main()

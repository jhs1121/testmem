import json
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

NETWORK_PYTHON = Path("/home/ubuntu/.macdfir/toolchain/venvs/network-tools/bin/python")
WORKER = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "network_worker.py"


class NetworkDcerpcForensicsTest(unittest.TestCase):
    def test_drsuapi_bind_and_getncchanges_are_extracted(self):
        if not NETWORK_PYTHON.exists():
            self.skipTest("network-tools venv unavailable")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            maker = root / "make.py"
            pcap = root / "rpc.pcap"
            iface = uuid.UUID("e3514235-4b06-11d1-ab04-00c04fc2dcd2").bytes_le.hex()
            maker.write_text(
                "from scapy.all import IP,TCP,Raw,wrpcap\n"
                "import sys,uuid\n"
                f"iface=bytes.fromhex({iface!r})\n"
                "bind_body=b'\\x10\\x00\\x04\\x00'+b'\\x00'*4+iface+b'\\x02\\x00\\x00\\x00'+b'X'*40\n"
                "frag=16+len(bind_body)\n"
                "bind=bytes([5,0,11,3,0x10,0,0,0])+frag.to_bytes(2,'little')+(0).to_bytes(2,'little')+(1).to_bytes(4,'little')+bind_body\n"
                "stub=b'A'*20\n"
                "frag2=24+len(stub)\n"
                "req=bytes([5,0,0,3,0x10,0,0,0])+frag2.to_bytes(2,'little')+(0).to_bytes(2,'little')+(2).to_bytes(4,'little')+len(stub).to_bytes(4,'little')+(0).to_bytes(2,'little')+(3).to_bytes(2,'little')+stub\n"
                "payload=bind+req\n"
                "wrpcap(sys.argv[1],[IP(src='10.0.0.5',dst='10.0.0.10')/TCP(sport=40000,dport=445,seq=1,flags='PA')/Raw(payload)])\n",
                encoding="utf-8",
            )
            subprocess.run([str(NETWORK_PYTHON), str(maker), str(pcap)], check=True, capture_output=True)
            out = root / "out"
            result = subprocess.run([str(NETWORK_PYTHON), str(WORKER), str(pcap), str(out)], capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr[-1000:])
            rows = [json.loads(line) for line in (out / "network_dcerpc.jsonl").open(encoding="utf-8")]
            self.assertTrue(any(row.get("interface") == "drsuapi" and row.get("pdu_type") == "bind" for row in rows))
            self.assertTrue(any(row.get("operation") == "DRSGetNCChanges" and row.get("opnum") == 3 for row in rows))
            self.assertTrue(any(row.get("kind") == "drsuapi_getncchanges_pattern" for row in rows))
            indicators = (out / "network_attack_indicators.jsonl").read_text(encoding="utf-8")
            self.assertIn("drsuapi_getncchanges_pattern", indicators)
            self.assertIn("not alone proof", json.dumps(rows))


if __name__ == "__main__":
    unittest.main()

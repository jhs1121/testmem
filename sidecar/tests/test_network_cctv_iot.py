import json
import subprocess
import tempfile
import unittest
from pathlib import Path

NETWORK_PYTHON = Path("/home/ubuntu/.macdfir/toolchain/venvs/network-tools/bin/python")
WORKER = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "network_worker.py"


class NetworkCctvIotTest(unittest.TestCase):
    def test_isapi_rtsp_and_rtp_intermediate_evidence(self):
        if not NETWORK_PYTHON.exists():
            self.skipTest("network-tools venv unavailable")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pcap = root / "cctv.pcap"
            maker = root / "make.py"
            maker.write_text(
                r'''from scapy.all import IP,TCP,UDP,Raw,wrpcap
import sys
pk=[]
def post(user,pw):
    body=f'<UserCheck><userName>{user}</userName><password>{pw}</password></UserCheck>'.encode()
    return (b'POST /ISAPI/Security/userCheck HTTP/1.1\r\nHost: cam\r\nContent-Length: '+str(len(body)).encode()+b'\r\n\r\n'+body)
req=post('admin','12345')+post('admin','admin')
resp=b'HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n'
pk.append(IP(src='192.168.50.200',dst='192.168.50.12')/TCP(sport=40000,dport=80,seq=1,flags='PA')/Raw(req))
pk.append(IP(src='192.168.50.12',dst='192.168.50.200')/TCP(sport=80,dport=40000,seq=1,flags='PA')/Raw(resp))
rtsp_req=b'DESCRIBE rtsp://192.168.50.12:554/Streaming/Channels/101 RTSP/1.0\r\nCSeq: 1\r\n\r\n'
rtsp_resp=b'RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\nWWW-Authenticate: Digest realm="IP Camera(CAM2)", nonce="98ab01a7f0", qop="auth"\r\n\r\n'
pk.append(IP(src='192.168.50.200',dst='192.168.50.12')/TCP(sport=41000,dport=554,seq=1,flags='PA')/Raw(rtsp_req))
pk.append(IP(src='192.168.50.12',dst='192.168.50.200')/TCP(sport=554,dport=41000,seq=1,flags='PA')/Raw(rtsp_resp))
for i in range(30):
    rtp=bytes([0x80,96])+i.to_bytes(2,'big')+(i*160).to_bytes(4,'big')+(0x12345678).to_bytes(4,'big')+b'V'*100
    pk.append(IP(src='192.168.50.12',dst='192.168.50.5')/UDP(sport=5000,dport=6000)/Raw(rtp))
wrpcap(sys.argv[1],pk)
''',
                encoding="utf-8",
            )
            subprocess.run([str(NETWORK_PYTHON), str(maker), str(pcap)], check=True, capture_output=True)
            out = root / "out"
            result = subprocess.run([str(NETWORK_PYTHON), str(WORKER), str(pcap), str(out)], capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr[-1000:])
            rows = [json.loads(line) for line in (out / "network_cctv_iot.jsonl").open(encoding="utf-8")]
            pattern = next(row for row in rows if row.get("kind") == "hikvision_isapi_credential_guessing_pattern")
            self.assertEqual(pattern["successful_username"], "admin")
            self.assertEqual(pattern["attempt_count"], 2)
            rtsp = next(row for row in rows if row.get("kind") == "rtsp_message" and row.get("digest_realm"))
            self.assertEqual(rtsp["digest_realm"], "IP Camera(CAM2)")
            rtp = next(row for row in rows if row.get("kind") == "rtp_media_stream_summary")
            self.assertEqual(rtp["packet_count"], 30)
            controlled = json.loads((out / "cctv_credentials_controlled.json").read_text(encoding="utf-8"))
            self.assertEqual(controlled[-1]["password"], "admin")
            self.assertNotIn("<password>admin</password>", (out / "network_cctv_iot.jsonl").read_text(encoding="utf-8"))
            indicators = [json.loads(line) for line in (out / "network_attack_indicators.jsonl").open(encoding="utf-8")]
            self.assertTrue(any(row.get("type") == "cctv_isapi_credential_guessing" for row in indicators))


if __name__ == "__main__":
    unittest.main()

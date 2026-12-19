import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

pytest.importorskip("scapy")
from scapy.layers.inet import IP, UDP
from scapy.utils import PcapWriter

from macdfir_sidecar.network_worker import parse_gtp_udp_payload


def gtp_tpdu(inner_src=b"\x0a\x00\x00\x01", inner_dst=b"\x0a\x00\x00\x02", teid=0x11223344):
    inner = bytearray(20)
    inner[0] = 0x45
    inner[9] = 6
    inner[12:16] = inner_src
    inner[16:20] = inner_dst
    inner_payload = bytes(inner) + b"GET /inside HTTP/1.0\r\n\r\n"
    return bytes([0x30, 255]) + len(inner_payload).to_bytes(2, "big") + teid.to_bytes(4, "big") + inner_payload


def test_gtp_user_plane_header_and_inner_ipv4_are_parsed():
    row = parse_gtp_udp_payload(gtp_tpdu())
    assert row is not None
    assert row["message_type"] == "t-pdu"
    assert row["teid"] == 0x11223344
    assert row["inner_src"] == "10.0.0.1"
    assert row["inner_dst"] == "10.0.0.2"
    assert row["inner_protocol"] == 6
    assert "same TEID" in row["manual_next_step"]


def test_gtp_rows_are_written_by_network_worker(tmp_path):
    capture = tmp_path / "mobile-core.pcap"
    with PcapWriter(str(capture), sync=True) as writer:
        writer.write(IP(src="192.0.2.10", dst="192.0.2.20") / UDP(sport=2152, dport=2152) / gtp_tpdu())
    out = tmp_path / "out"
    script = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "network_worker.py"
    completed = subprocess.run([sys.executable, str(script), str(capture), str(out)], capture_output=True, text=True, timeout=60)
    assert completed.returncode == 0, completed.stderr[-1000:]
    rows = [json.loads(line) for line in (out / "network_gtp.jsonl").read_text().splitlines()]
    assert rows[0]["outer_src"] == "192.0.2.10"
    assert rows[0]["inner_src"] == "10.0.0.1"
    assert rows[0]["plane"] == "user"
    summary = json.loads((out / "summary.json").read_text())
    assert summary["gtp_messages"] == 1

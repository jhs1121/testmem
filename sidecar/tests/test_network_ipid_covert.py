import json
import pytest

pytest.importorskip("scapy")
import subprocess
import sys
from pathlib import Path

from scapy.all import Ether, IP, UDP, Raw, wrpcap


def test_ipv4_id_low_byte_covert_channel_recovers_text(tmp_path):
    message = b"flag{ipid_covert_channel}"
    frames = []
    for index, byte in enumerate(message):
        packet = Ether() / IP(src="10.0.0.30", dst="10.0.0.40", id=0x4100 + byte) / UDP(sport=12345, dport=31337) / Raw(load=b"x")
        packet.time = 1700000000 + index
        frames.append(packet)
    pcap = tmp_path / "ipid.pcap"
    wrpcap(str(pcap), frames)
    out = tmp_path / "out"
    out.mkdir()
    worker = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "network_worker.py"
    completed = subprocess.run([sys.executable, str(worker), str(pcap), str(out)], capture_output=True, text=True, timeout=60)
    assert completed.returncode == 0, completed.stderr[-900:]
    rows = [json.loads(line) for line in (out / "network_ipid_covert_channels.jsonl").read_text().splitlines()]
    row = next(row for row in rows if row["src"] == "10.0.0.30")
    assert row["transform"] == "low-byte"
    assert row["decoded_preview"] == message.decode()
    assert row["answer_candidate"] == "flag{ipid_covert_channel}"
    assert row["packet_count"] == len(message)
    assert Path(row["timeseries_csv"]).exists()
    decoded = [json.loads(line) for line in (out / "network_decoded_payloads.jsonl").read_text().splitlines()]
    decoded_row = next(row for row in decoded if row.get("kind") == "ipv4_id_covert_channel")
    assert decoded_row["decoded_preview"] == message.decode()
    indicators = [json.loads(line) for line in (out / "network_attack_indicators.jsonl").read_text().splitlines()]
    assert any(row.get("type") == "ipv4_id_covert_channel_candidate" and row.get("answer_candidate") == "flag{ipid_covert_channel}" for row in indicators)

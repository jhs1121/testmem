import json
import pytest

pytest.importorskip("scapy")
import subprocess
import sys
from pathlib import Path

from scapy.all import Ether, IP, TCP, Raw, wrpcap


def test_periodic_beacon_behavior_exports_timeseries(tmp_path):
    frames = []
    seq = 1000
    for index in range(8):
        packet = Ether() / IP(src="10.0.0.10", dst="10.0.0.20") / TCP(sport=49152, dport=443, flags="PA", seq=seq) / Raw(load=b"BEACON")
        packet.time = 1700000000 + index * 30.0 + (0.1 if index % 2 else 0.0)
        frames.append(packet)
        seq += 6
    seq2 = 5000
    for index, delta in enumerate([0, 1, 9, 10, 37, 38, 39, 81]):
        packet = Ether() / IP(src="10.0.0.11", dst="10.0.0.21") / TCP(sport=49153, dport=443, flags="PA", seq=seq2) / Raw(load=b"noise")
        packet.time = 1700000000 + delta
        frames.append(packet)
        seq2 += 5
    pcap = tmp_path / "beacon.pcap"
    wrpcap(str(pcap), frames)
    out = tmp_path / "out"
    out.mkdir()
    worker = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "network_worker.py"
    completed = subprocess.run([sys.executable, str(worker), str(pcap), str(out)], capture_output=True, text=True, timeout=60)
    assert completed.returncode == 0, completed.stderr[-900:]
    rows = [json.loads(line) for line in (out / "network_beacon_periodicity.jsonl").read_text().splitlines()]
    beacon = next(row for row in rows if row["src"] == "10.0.0.10")
    assert beacon["event_count"] == 8
    assert beacon["median_interval_seconds"] == 30.1
    assert beacon["dominant_payload_bytes"] == 6
    assert beacon["confidence"] == "high"
    assert Path(beacon["timeseries_csv"]).exists()
    assert not [row for row in rows if row["src"] == "10.0.0.11"]
    indicators = [json.loads(line) for line in (out / "network_attack_indicators.jsonl").read_text().splitlines()]
    indicator = next(row for row in indicators if row.get("type") == "periodic_beaconing_behavior" and row.get("src") == "10.0.0.10")
    assert "periodic tcp traffic" in indicator["answer_candidate"]
    assert "not proof of a C2" in indicator["manual_next_step"]

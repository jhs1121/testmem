import json
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("scapy")
from scapy.all import Ether, IP, UDP, Raw, wrpcap


def test_udp_numbered_frames_are_reassembled_as_cumulative_prefixes(tmp_path):
    fragments = [
        b"FRAME:01:Q0lQSEVSTkVY",
        b"FRAME:02:e2ZyYWdtZW50",
        b"FRAME:03:ZWRfdWRwX2J1",
        b"FRAME:04:cnN0X3JlY292",
        b"FRAME:05:ZXJlZH0=",
        b"FRAME:06:W1NZU19JRDpjbngtdGVsZW1ldHJ5LWRhZW1vbiBQSURJRDoxOTQyXQ==",
    ]
    frames = []
    for index, payload in enumerate(fragments, 1):
        packet = Ether() / IP(src="192.168.100.30", dst="192.168.100.10") / UDP(sport=54000, dport=4000) / Raw(payload)
        packet.time = 1700000000 + index
        frames.append(packet)
    capture = tmp_path / "frames.pcap"
    wrpcap(str(capture), frames)
    out = tmp_path / "out"
    worker = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "network_worker.py"
    completed = subprocess.run([sys.executable, str(worker), str(capture), str(out)], capture_output=True, text=True, timeout=60)
    assert completed.returncode == 0, completed.stderr[-1000:]
    rows = [json.loads(line) for line in (out / "network_numbered_frame_reassembly.jsonl").read_text().splitlines()]
    assert len(rows) == 1
    row = rows[0]
    assert row["answer_candidate"] == "CIPHERNEX{fragmented_udp_burst_recovered}"
    assert row["fragment_count"] == 6
    assert row["packet_indexes"] == [0, 1, 2, 3, 4, 5]
    exact = next(candidate for candidate in row["decoded_candidates"] if candidate["sequence_end"] == 5 and candidate["kind"] == "ordered-prefix-base64")
    assert exact["preview"] == "CIPHERNEX{fragmented_udp_burst_recovered}"
    assert any(candidate["sequence_start"] == 6 and "cnx-telemetry-daemon" in candidate["preview"] for candidate in row["decoded_candidates"])
    assert any(Path(export["path"]).read_bytes() == b"CIPHERNEX{fragmented_udp_burst_recovered}" for export in row["exports"] if export["kind"] == "ordered-prefix-base64")
    indicators = [json.loads(line) for line in (out / "network_attack_indicators.jsonl").read_text().splitlines()]
    indicator = next(row for row in indicators if row.get("kind") == "numbered_frame_reassembly")
    assert "wrapper sequence number is transport ordering evidence" in indicator["manual_next_step"]

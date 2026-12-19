import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

pytest.importorskip("scapy")
pytest.importorskip("cryptography")
from scapy.all import UDP, Raw, rdpcap

from macdfir_sidecar.network_worker import parse_tls_client_hello
from macdfir_sidecar.quic_initial_forensics import analyze_quic_initial_events, decrypt_initial_packet

FIXTURE = Path("/tmp/public-forensic-corpus/git/fnet/tests/data/quic.pcap")


def load_events():
    events = []
    for index, packet in enumerate(rdpcap(str(FIXTURE)), 1):
        if UDP in packet and Raw in packet:
            events.append({"payload": bytes(packet[Raw].load), "packet_index": index, "src": "10.2.2.10", "dst": "10.2.2.20", "sport": 51000, "dport": 443})
    return events


@pytest.mark.skipif(not FIXTURE.exists(), reason="public fnet QUIC fixture not present")
def test_public_quic_initial_v1_and_v2_clienthellos_are_decrypted(tmp_path):
    events = load_events()
    decrypted = [decrypt_initial_packet(event["payload"]) for event in events]
    assert all(item and item["role"] == "client" for item in decrypted)
    rows = analyze_quic_initial_events(events, tmp_path, parse_tls_client_hello)
    names = {row.get("server_name") for row in rows}
    assert names == {"quic.example.org", "cdn.example.org"}
    assert all(row.get("alpn") == ["h3"] for row in rows)
    assert all(row.get("crypto_stream_complete") is True for row in rows)
    assert all(row.get("packet_numbers") == [0] for row in rows)
    assert len(list(tmp_path.glob("*.crypto-stream.bin"))) == 2
    assert len(list(tmp_path.glob("*.client-hello.bin"))) == 2
    assert "1-RTT" in rows[0]["manual_next_step"]


@pytest.mark.skipif(not FIXTURE.exists(), reason="public fnet QUIC fixture not present")
def test_network_worker_exports_quic_initial_handoff_artifacts(tmp_path):
    worker = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "network_worker.py"
    output = tmp_path / "out"
    subprocess.run([sys.executable, str(worker), str(FIXTURE), str(output)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
    rows = [json.loads(line) for line in (output / "network_quic_initial_decryption.jsonl").read_text().splitlines()]
    assert {row.get("server_name") for row in rows} == {"quic.example.org", "cdn.example.org"}
    summary = json.loads((output / "summary.json").read_text())
    assert summary["quic_initial_decrypted_connections"] == 2
    assert summary["quic_initial_clienthellos"] == 2
    handoff = (output / "quic_initial_analyst_handoff.md").read_text()
    assert "quic.example.org" in handoff
    assert "does not decrypt handshake or 1-RTT" in handoff

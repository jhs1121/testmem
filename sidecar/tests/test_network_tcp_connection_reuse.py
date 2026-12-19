import json
import subprocess
import sys
from pathlib import Path

import pytest

scapy = pytest.importorskip("scapy.all")
from scapy.all import Ether, IP, TCP, Raw, wrpcap


def tcp_packet(src, sport, dst, dport, flags, seq, ack=0, payload=b"", ts=1.0):
    pkt = Ether() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack)
    if payload:
        pkt = pkt / Raw(payload)
    pkt.time = ts
    return pkt


def test_reused_tcp_four_tuple_is_split_into_separate_http_connections(tmp_path):
    client = "10.0.0.10"
    server = "93.184.216.34"
    sport = 40000
    packets = []
    # First use of the tuple. Its initial sequence is numerically higher than
    # the later reuse, which corrupts a naive whole-tuple sequence sort.
    packets.extend([
        tcp_packet(client, sport, server, 80, "S", 30000, ts=1.0),
        tcp_packet(server, 80, client, sport, "SA", 90000, 30001, ts=1.1),
        tcp_packet(client, sport, server, 80, "PA", 30001, 90001, b"GET /first HTTP/1.1\r\nHost: example.com\r\n\r\n", 1.2),
        tcp_packet(server, 80, client, sport, "PA", 90001, 30060, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 1.3),
    ])
    # Later reuse of exactly the same 4-tuple with a lower client ISN.
    post = b"POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 25\r\n\r\nto=a%40b.co&message=hello"
    packets.extend([
        tcp_packet(client, sport, server, 80, "S", 1000, ts=2.0),
        tcp_packet(server, 80, client, sport, "SA", 80000, 1001, ts=2.1),
        tcp_packet(client, sport, server, 80, "PA", 1001, 80001, post, 2.2),
        tcp_packet(server, 80, client, sport, "PA", 80001, 1001 + len(post), b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 2.3),
    ])
    pcap = tmp_path / "reuse.pcap"
    wrpcap(str(pcap), packets)
    out = tmp_path / "out"
    worker = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "network_worker.py"
    result = subprocess.run([sys.executable, str(worker), str(pcap), str(out)], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr + result.stdout
    rows = [json.loads(line) for line in (out / "network_http_transactions.jsonl").read_text().splitlines() if line.strip()]
    paths = sorted(row["path"] for row in rows)
    assert paths == ["/first", "/submit"]
    post_row = next(row for row in rows if row["path"] == "/submit")
    assert post_row["form_fields"]["message"] == "hello"
    assert post_row["form_fields"]["to"] == "a@b.co"

import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

pytest.importorskip("scapy")
from scapy.all import Ether, IP, TCP, Raw, wrpcap

from macdfir_sidecar.socks_forensics import analyze_socks_streams, parse_socks5_client, parse_socks5_server


def socks5_fixture():
    user = b"operator"
    password = b"sup3rsecret"
    auth = bytes([1, len(user)]) + user + bytes([len(password)]) + password
    request = b"\x05\x01\x00\x03\x0bexample.com\x00P"
    client = b"\x05\x01\x02" + auth + request + b"GET /flag HTTP/1.1\r\nHost: example.com\r\n\r\n"
    server = b"\x05\x02" + b"\x01\x00" + b"\x05\x00\x00\x01\x5d\xb8\xd8\x22\x00P" + b"HTTP/1.1 200 OK\r\n\r\nflag{in-socks}"
    return client, server


def test_socks5_auth_request_and_reply_are_decoded_without_password_disclosure(tmp_path):
    client, server = socks5_fixture()
    parsed_client = parse_socks5_client(client)
    assert parsed_client["auth_username"] == "operator"
    assert parsed_client["auth_password_length"] == len(b"sup3rsecret")
    assert parsed_client["target_host"] == "example.com"
    assert parsed_client["target_port"] == 80
    assert parsed_client["payload_length"] > 0
    parsed_server = parse_socks5_server(server)
    assert parsed_server["selected_method"] == "username-password"
    assert parsed_server["auth_success"] is True
    assert parsed_server["reply"] == "succeeded"
    rows = analyze_socks_streams({("10.0.0.2", 40000, "10.0.0.9", 1080): (client, False, "t"), ("10.0.0.9", 1080, "10.0.0.2", 40000): (server, False, "t")}, tmp_path)
    summary = next(row for row in rows if row["kind"] == "socks_tunnel_summary")
    assert summary["connect_success"] is True
    assert summary["answer_candidate"] == "example.com:80"
    assert summary["auth_password_sha256"]
    assert "sup3rsecret" not in json.dumps(rows)
    exports = list((tmp_path / "socks_payloads").glob("*.bin"))
    assert len(exports) == 2
    assert any(b"GET /flag" in path.read_bytes() for path in exports)
    assert any(b"flag{in-socks}" in path.read_bytes() for path in exports)


def test_network_worker_extracts_socks_tunnel_from_synthetic_pcap(tmp_path):
    client, server = socks5_fixture()
    capture = tmp_path / "socks.pcap"
    frames = [
        Ether() / IP(src="10.0.0.2", dst="10.0.0.9") / TCP(sport=40000, dport=1080, seq=1, flags="PA") / Raw(client),
        Ether() / IP(src="10.0.0.9", dst="10.0.0.2") / TCP(sport=1080, dport=40000, seq=1, flags="PA") / Raw(server),
    ]
    wrpcap(str(capture), frames)
    worker = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "network_worker.py"
    subprocess.run([sys.executable, str(worker), str(capture), str(tmp_path / "out")], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
    rows = [json.loads(line) for line in (tmp_path / "out" / "network_socks_tunnels.jsonl").read_text().splitlines()]
    summary = next(row for row in rows if row["kind"] == "socks_tunnel_summary")
    assert summary["target_host"] == "example.com"
    assert summary["target_port"] == 80
    assert summary["connect_success"] is True
    assert summary["src"] == "10.0.0.2"
    assert summary["dst"] == "10.0.0.9"
    request = next(row for row in rows if row["kind"] == "socks5_client_request")
    assert request["payload_export_path"].endswith(".bin")
    assert "GET /flag" in "".join(request["payload_printable_strings"])

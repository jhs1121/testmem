import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

from macdfir_sidecar.ssh_forensics import parse_ssh_stream


def name_list(values):
    data = ",".join(values).encode()
    return len(data).to_bytes(4, "big") + data


def ssh_packet(payload: bytes) -> bytes:
    padding = 4
    while (4 + 1 + len(payload) + padding) % 8:
        padding += 1
    packet_length = 1 + len(payload) + padding
    return packet_length.to_bytes(4, "big") + bytes([padding]) + payload + b"\x00" * padding


def kexinit_payload():
    lists = [
        ["curve25519-sha256", "diffie-hellman-group1-sha1"],
        ["ssh-ed25519", "ssh-dss"],
        ["aes256-ctr", "aes128-cbc"],
        ["aes256-ctr"],
        ["hmac-sha2-256"],
        ["hmac-sha2-256"],
        ["none"],
        ["none"],
        [],
        [],
    ]
    return b"\x14" + b"\x00" * 16 + b"".join(name_list(values) for values in lists) + b"\x00" + b"\x00" * 4


def test_ssh_banner_and_kexinit_are_decoded_without_claiming_session_plaintext():
    stream = b"SSH-2.0-OpenSSH_8.9 test-comment\r\n" + ssh_packet(kexinit_payload()) + b"encrypted"
    parsed = parse_ssh_stream(stream)
    assert parsed["banner"] == "SSH-2.0-OpenSSH_8.9 test-comment"
    assert parsed["software"] == "OpenSSH_8.9"
    assert parsed["comments"] == "test-comment"
    assert parsed["packet_count"] == 1
    kex = parsed["kexinit"]
    assert kex["kex_algorithms"] == ["curve25519-sha256", "diffie-hellman-group1-sha1"]
    assert "diffie-hellman-group1-sha1" in kex["weak_algorithm_candidates"]
    assert "aes128-cbc" in kex["weak_algorithm_candidates"]
    assert "ssh-dss" in kex["weak_algorithm_candidates"]


@pytest.mark.skipif(pytest.importorskip("scapy") is None, reason="scapy unavailable")
def test_public_ssh_bruteforce_pcap_reconstructs_banners_and_connection_behavior(tmp_path):
    source = Path("/tmp/public-forensic-corpus/git/wolinskis__css-lab-kit/pcap/cases/case3_ssh_bruteforce.pcap")
    if not source.exists():
        return
    worker = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "network_worker.py"
    subprocess.run([sys.executable, str(worker), str(source), str(tmp_path)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=90)
    rows = [json.loads(line) for line in (tmp_path / "network_ssh_sessions.jsonl").read_text().splitlines()]
    sessions = [row for row in rows if row.get("kind") == "ssh_session_metadata"]
    assert len(sessions) == 15
    assert all(row.get("client_banner") == "SSH-2.0-libssh2_1.10.0" for row in sessions)
    assert all(row.get("server_banner") == "SSH-2.0-OpenSSH_8.9" for row in sessions)
    behavior = next(row for row in rows if row.get("kind") == "ssh_repeated_connection_behavior")
    assert behavior["client"] == "10.0.0.66"
    assert behavior["server"] == "10.0.0.10"
    assert behavior["connection_count"] == 15
    assert any(row.get("kind") == "ssh_raw_stream_export" for row in rows)


@pytest.mark.skipif(pytest.importorskip("scapy") is None, reason="scapy unavailable")
def test_public_ssh_capture_decodes_bidirectional_kex_algorithms(tmp_path):
    source = Path("/tmp/public-forensic-corpus/git/networkforensics-book/Ch8/SSH/ssh_cap.pcap")
    if not source.exists():
        return
    worker = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "network_worker.py"
    subprocess.run([sys.executable, str(worker), str(source), str(tmp_path)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=90)
    rows = [json.loads(line) for line in (tmp_path / "network_ssh_sessions.jsonl").read_text().splitlines()]
    first = next(row for row in rows if row.get("kind") == "ssh_session_metadata" and row.get("client_banner") and row.get("server_banner"))
    assert first["client_software"] == "libssh_0.8.1"
    assert first["server_software"] == "OpenSSH_7.6p1"
    kex_rows = [row for row in rows if row.get("kind") == "ssh_kexinit"]
    assert any("curve25519-sha256" in row.get("kex_algorithms", []) for row in kex_rows)
    assert any("diffie-hellman-group14-sha1" in row.get("weak_algorithm_candidates", []) for row in kex_rows)

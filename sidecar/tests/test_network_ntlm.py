import base64
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

pytest.importorskip("scapy")
from macdfir_sidecar.network_worker import analyze_ntlm_http_auth


def ntlm2(challenge: bytes, target: str) -> bytes:
    target_raw = target.encode("utf-16-le")
    token = bytearray(b"NTLMSSP\x00" + struct.pack("<I", 2))
    token += struct.pack("<HHI", len(target_raw), len(target_raw), 56)
    token += b"\x35\x82\x89\xe2" + challenge + b"\x00" * 8
    token += struct.pack("<HHI", 0, 0, 64) + b"\x0a\x00\x00\x00\x00\x00\x00\x0f"
    token += target_raw
    return bytes(token)


def ntlm3(domain: str, user: str, workstation: str, nt_response: bytes) -> bytes:
    domain_raw = domain.encode("utf-16-le")
    user_raw = user.encode("utf-16-le")
    ws_raw = workstation.encode("utf-16-le")
    base = b"NTLMSSP\x00" + struct.pack("<I", 3)
    pos = 88
    fields = []
    blob = bytearray()
    for raw in (b"", nt_response, domain_raw, user_raw, ws_raw, b""):
        fields.append(struct.pack("<HHI", len(raw), len(raw), pos))
        blob += raw
        pos += len(raw)
    token = base + b"".join(fields) + b"\x35\x82\x89\xe2" + b"\x00" * 24 + bytes(blob)
    return token


def test_ntlmv2_hashcat_row_reconstruction():
    challenge = bytes.fromhex("e48c2d24282cfdee")
    blob = bytes.fromhex("01010000000000000011223344556677889900aabbccddeeff")
    nt_response = bytes.fromhex("00112233445566778899aabbccddeeff") + blob
    t2 = base64.b64encode(ntlm2(challenge, "WIRE")).decode()
    t3 = base64.b64encode(ntlm3("", "jimmy.mcnulty", "KALI", nt_response)).decode()
    tx = [{
        "timestamp": "t", "src": "c", "sport": 1, "dst": "s", "dport": 5985, "host": "s", "path": "/wsman",
        "response_headers": {"www-authenticate": "Negotiate " + t2},
        "request_headers": {"authorization": "Negotiate " + t3},
    }]
    rows = analyze_ntlm_http_auth(tx)
    assert len(rows) == 1
    row = rows[0]
    assert row["username"] == "jimmy.mcnulty"
    assert row["domain"] == "WIRE"
    assert row["authentication_domain"] == ""
    assert row["server_challenge"] == challenge.hex()
    assert row["client_challenge"] == "889900aabbccddee"
    assert row["hashcat_format"].startswith("jimmy.mcnulty:::e48c2d24282cfdee:00112233445566778899aabbccddeeff:")
    assert row["writeup_format_variant"].startswith("jimmy.mcnulty::WIRE:889900aabbccddee:")

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, '/home/ubuntu/repos/macdfir/sidecar')

import pytest

pytest.importorskip("scapy")
from macdfir_sidecar.network_worker import analyze_rdp_streams, parse_rdp_stream


def test_rdp_cookie_negotiation_and_stream_export_are_preserved():
    # TPKT + X.224 CR-like bytes followed by an RDP negotiation request:
    # type=3, flags=0, length=8, requestedProtocols=TLS|CredSSP (3).
    neg = bytes([3, 0]) + b"\x08\x00" + (3).to_bytes(4, "little")
    body = bytes([7, 0xE0]) + b"\x00\x00\x00\x00" + neg
    frame_len = 4 + len(body)
    frame = bytes([3, 0]) + frame_len.to_bytes(2, "big") + body
    stream = b"Cookie: mstshash=alice-workstation\r\n" + frame
    rows = parse_rdp_stream(stream)
    cookie = next(row for row in rows if row["kind"] == "rdp_client_cookie")
    frame_row = next(row for row in rows if row["kind"] == "rdp_x224_frame")
    assert cookie["mstshash"] == "alice-workstation"
    assert frame_row["rdp_negotiation_type"] == "negotiation-request"
    assert frame_row["tls_requested"] is True
    assert frame_row["credssp_nla_requested"] is True
    with tempfile.TemporaryDirectory() as tmp:
        analyzed = analyze_rdp_streams({("10.0.0.2", 4000, "10.0.0.3", 3389): (stream, False, "t")}, Path(tmp))
        assert analyzed
        assert Path(analyzed[0]["stream_export"]).read_bytes() == stream

import struct
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

pytest.importorskip("scapy")
from macdfir_sidecar.network_worker import parse_pcapng_metadata


def option(code, value):
    raw = value.encode()
    return struct.pack("<HH", code, len(raw)) + raw + b"\x00" * (-len(raw) % 4)


def test_pcapng_comments_and_decryption_secrets_are_exported():
    comment = "largest_client_pn=123 largest_server_pn=456"
    body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1) + option(1, comment) + struct.pack("<HH", 0, 0)
    total = 12 + len(body)
    shb = struct.pack("<II", 0x0A0D0D0A, total) + body + struct.pack("<I", total)
    secret = b"CLIENT_TRAFFIC_SECRET_0 87566bdc267eee5e8a8a7d0251033ec0ce2aef613ef35623cf1e6dc5fc1310d3 abcdef\n"
    body = struct.pack("<II", 0x544C534B, len(secret)) + secret + b"\x00" * (-len(secret) % 4)
    total = 12 + len(body)
    dsb = struct.pack("<II", 10, total) + body + struct.pack("<I", total)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        capture = root / "capture.pcapng"
        capture.write_bytes(shb + dsb)
        rows = parse_pcapng_metadata(capture, root)
        comment_row = next(row for row in rows if row["kind"] == "pcapng_comment")
        secret_row = next(row for row in rows if row["kind"] == "pcapng_decryption_secrets")
        assert comment_row["comments"] == [comment]
        assert secret_row["client_randoms"] == ["87566bdc267eee5e8a8a7d0251033ec0ce2aef613ef35623cf1e6dc5fc1310d3"]
        assert Path(secret_row["keylog_export"]).read_bytes().startswith(b"CLIENT_TRAFFIC_SECRET_0")

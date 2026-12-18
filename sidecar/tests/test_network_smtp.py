import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

pytest.importorskip("scapy")
from macdfir_sidecar.network_worker import analyze_smtp_streams


def smtp_stream(body: bytes, port: int):
    payload = b"HELO x\r\nMAIL FROM:<sender@example.com>\r\nRCPT TO:<rcpt@example.com>\r\nDATA\r\nFrom: sender@example.com\r\nTo: rcpt@example.com\r\nSubject: creds\r\n\r\n" + body + b"\r\n.\r\nQUIT\r\n"
    return {("127.0.0.1", 25, "127.0.0.1", port, "TCP"): {("127.0.0.1", port, "127.0.0.1", 25): [{"seq": 1, "payload": payload, "timestamp": "t", "index": port}]}}


def test_smtp_credential_formats_are_extracted():
    samples = [
        (b"USER_LOGIN=susan3296\nUSER_PASS=B23Xm9OR9xRwxnOM", "susan3296", "B23Xm9OR9xRwxnOM"),
        (b"Username: mcneilmichelle57\nPassword: vUFR7W78SVncNM32", "mcneilmichelle57", "vUFR7W78SVncNM32"),
        (b"Login Details for haley4430:\nYour temporary password is: wqVMg6C1QmadOJp2", "haley4430", "wqVMg6C1QmadOJp2"),
        (b"ID: novakmichael38\nKEY: oEAFJh8uh3d8Nov7", "novakmichael38", "oEAFJh8uh3d8Nov7"),
    ]
    for index, (body, username, password) in enumerate(samples):
        rows, indicators = analyze_smtp_streams(smtp_stream(body, 51000 + index))
        assert rows[0]["credential_username"] == username
        assert rows[0]["credential_password"] == password
        assert indicators[0]["type"] == "smtp_credential_leakage"


def test_smtp_batch_hash_summary_uses_ordered_pairs():
    streams = {}
    for index in range(10):
        streams.update(smtp_stream(f"USER_LOGIN=user{index}\nUSER_PASS=pass{index}".encode(), 52000 + index))
    rows, indicators = analyze_smtp_streams(streams)
    summary = [row for row in indicators if row.get("type") == "smtp_credential_batch_summary"][-1]
    users = [f"user{index}" for index in range(10)]
    passwords = [f"pass{index}" for index in range(10)]
    assert summary["credential_count"] == 10
    assert summary["username_md5"] == hashlib.md5(",".join(users).encode()).hexdigest()
    assert summary["password_md5"] == hashlib.md5(",".join(passwords).encode()).hexdigest()
    assert summary["combined_md5"] == hashlib.md5((summary["username_md5"] + summary["password_md5"]).encode()).hexdigest()


def test_http_json_identity_extraction():
    from macdfir_sidecar.network_worker import extract_json_identity
    body = b'{"request_id":"x","user":{"username":"Andrew Hernandez","idcard":"31010919880521237X","age":37}}'
    assert extract_json_identity(body) == {"username": "Andrew Hernandez", "idcard": "31010919880521237X"}

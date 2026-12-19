import sys

sys.path.insert(0, '/home/ubuntu/repos/macdfir/sidecar')

import pytest

pytest.importorskip("scapy")
from macdfir_sidecar.network_worker import analyze_mysql_streams, analyze_postgres_streams, parse_mysql_packets, parse_postgres_messages


def pg_message(kind, payload):
    return kind + (len(payload) + 4).to_bytes(4, "big") + payload


def test_postgres_startup_query_and_password_are_extracted_without_plain_password():
    startup_payload = b"user\x00db\x00\x00"
    startup = (8 + len(startup_payload)).to_bytes(4, "big") + (0x00030000).to_bytes(4, "big") + startup_payload
    query = pg_message(b"Q", b"select secret from flags;\x00")
    password = pg_message(b"p", b"hidden-password\x00")
    parsed = parse_postgres_messages(startup + query + password)
    assert parsed[0]["message_type"] == "startup"
    assert parsed[1]["query"] == "select secret from flags;"
    rows = analyze_postgres_streams({("10.0.0.2", 4000, "10.0.0.3", 5432): (startup + query + password, False, "t")})
    query_row = next(row for row in rows if row["kind"] == "postgres_query")
    password_row = next(row for row in rows if row["kind"] == "postgres_password_message")
    assert query_row["answer_candidate"].startswith("select secret")
    assert "hidden-password" not in str(password_row)
    assert password_row["password_sha256"]


def mysql_packet(payload, sequence=0):
    return len(payload).to_bytes(3, "little") + bytes([sequence]) + payload


def test_mysql_query_and_prepare_statements_are_extracted():
    stream = mysql_packet(b"\x03select flag from db.secrets", 0) + mysql_packet(b"\x16select password where user=?", 1)
    parsed = parse_mysql_packets(stream)
    assert parsed[0]["statement"].startswith("select flag")
    assert parsed[1]["statement"].startswith("select password")
    rows = analyze_mysql_streams({("10.0.0.2", 4000, "10.0.0.3", 3306): (stream, False, "t")})
    assert len(rows) == 2
    assert rows[0]["command"] == "query"
    assert rows[1]["command"] == "stmt-prepare"

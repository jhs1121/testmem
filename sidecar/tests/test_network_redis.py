import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

pytest.importorskip("scapy")
from macdfir_sidecar.network_worker import analyze_redis_streams, parse_resp_values


def test_resp_commands_and_values_are_parsed():
    request = (
        b"*2\r\n$4\r\nAUTH\r\n$11\r\nsecret-pass\r\n"
        b"*2\r\n$6\r\nSELECT\r\n$1\r\n2\r\n"
        b"*3\r\n$3\r\nSET\r\n$3\r\nkey\r\n$12\r\nhidden-value\r\n"
    )
    response = b"+OK\r\n+OK\r\n+OK\r\n"
    assert parse_resp_values(request) == [[b"AUTH", b"secret-pass"], [b"SELECT", b"2"], [b"SET", b"key", b"hidden-value"]]
    rows = analyze_redis_streams({
        ("10.0.0.2", 4444, "10.0.0.3", 6379): (request, False, "t"),
        ("10.0.0.3", 6379, "10.0.0.2", 4444): (response, False, "t"),
    })
    commands = [row for row in rows if row["type"] == "redis_command"]
    responses = [row for row in rows if row["type"] == "redis_response_values"]
    assert [row["command"] for row in commands] == ["AUTH", "SELECT", "SET"]
    assert commands[0]["arguments"] == ["secret-pass"]
    assert commands[1]["database_index"] == "2"
    assert commands[2]["key"] == "key"
    assert responses and responses[0]["values"] == ["OK", "OK", "OK"]
    assert "manual_next_step" in commands[0]

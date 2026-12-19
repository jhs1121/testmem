import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

pytest.importorskip("scapy")
from macdfir_sidecar.network_worker import analyze_mqtt_streams, parse_mqtt_messages


def mqtt_string(value: bytes) -> bytes:
    return len(value).to_bytes(2, 'big') + value


def packet(first: int, body: bytes) -> bytes:
    assert len(body) < 128
    return bytes([first, len(body)]) + body


def test_mqtt_connect_publish_and_subscribe_metadata_are_extracted():
    connect_body = mqtt_string(b'MQTT') + bytes([4, 0xC2]) + (60).to_bytes(2, 'big') + mqtt_string(b'client-01') + mqtt_string(b'operator') + mqtt_string(b'secret')
    stream = packet(0x10, connect_body)
    stream += packet(0x30, mqtt_string(b'factory/line1/temp') + b'72.5')
    stream += packet(0x82, (9).to_bytes(2, 'big') + mqtt_string(b'factory/#') + b'\x01')
    rows = parse_mqtt_messages(stream)
    connect = next(row for row in rows if row['kind'] == 'mqtt_connect')
    publish = next(row for row in rows if row['kind'] == 'mqtt_publish')
    subscribe = next(row for row in rows if row['kind'] == 'mqtt_subscribe')
    assert connect['client_id'] == 'client-01'
    assert connect['username'] == 'operator'
    assert connect['password_sha256']
    assert 'secret' not in str(connect)
    assert publish['topic'] == 'factory/line1/temp'
    assert publish['application_payload_preview'] == '72.5'
    assert subscribe['topics'] == ['factory/#']


def test_mqtt_analyzer_only_uses_mqtt_ports():
    body = mqtt_string(b'MQTT') + bytes([4, 2]) + (60).to_bytes(2, 'big') + mqtt_string(b'x')
    stream = packet(0x10, body)
    assert analyze_mqtt_streams({('a', 4000, 'b', 1883): (stream, False, 't')})
    assert not analyze_mqtt_streams({('a', 4000, 'b', 9999): (stream, False, 't')})

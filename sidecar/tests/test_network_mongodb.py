import struct
import sys

sys.path.insert(0, '/home/ubuntu/repos/macdfir/sidecar')

import pytest

pytest.importorskip("scapy")
from macdfir_sidecar.network_worker import analyze_mongodb_streams, parse_bson_document, parse_mongo_wire_messages


def cstring(value):
    return value.encode() + b"\x00"


def bson_string(name, value):
    raw = value.encode() + b"\x00"
    return b"\x02" + cstring(name) + len(raw).to_bytes(4, "little") + raw


def bson_document(*parts):
    body = b"".join(parts) + b"\x00"
    return (len(body) + 4).to_bytes(4, "little") + body


def mongo_message(payload, opcode=2013, request_id=7):
    length = 16 + len(payload)
    return struct.pack("<iiii", length, request_id, 0, opcode) + payload


def test_bson_string_document_is_decoded():
    raw = bson_document(bson_string("find", "flags"), bson_string("$db", "ctf"))
    document, end = parse_bson_document(raw)
    assert document == {"find": "flags", "$db": "ctf"}
    assert end == len(raw)


def test_mongodb_op_msg_find_command_is_extracted():
    body = bson_document(bson_string("find", "flags"), bson_string("$db", "ctf"))
    payload = struct.pack("<i", 0) + b"\x00" + body
    stream = mongo_message(payload)
    parsed = parse_mongo_wire_messages(stream)
    assert parsed[0]["command"] == "find"
    assert parsed[0]["collection"] == "flags"
    assert parsed[0]["database"] == "ctf"
    rows = analyze_mongodb_streams({("10.0.0.2", 4000, "10.0.0.3", 27017): (stream, False, "t")})
    assert rows[0]["kind"] == "mongodb_command"
    assert '"find": "flags"' in rows[0]["answer_candidate"]

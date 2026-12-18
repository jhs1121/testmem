import sqlite3
import struct

from macdfir_sidecar.wechat_sqlite import parse_wechat_sqlite_database


def varint(value):
    out = bytearray()
    while value > 0x7f:
        out.append((value & 0x7f) | 0x80); value >>= 7
    out.append(value)
    return bytes(out)


def field_bytes(number, payload):
    return varint((number << 3) | 2) + varint(len(payload)) + payload


def field_fixed32(number, value):
    return varint((number << 3) | 5) + struct.pack("<I", value)


def field_varint(number, value):
    return varint(number << 3) + varint(value)


def test_wechat_moment_protobuf_text_and_location_projection(tmp_path):
    location = field_fixed32(1, struct.unpack("<I", struct.pack("<f", 114.057289))[0] if False else 0x42e40e49)
    location += field_fixed32(2, 0x41e62539)
    location += field_bytes(3, "Shenzhen".encode())
    blob = field_bytes(5, "moment text".encode()) + field_bytes(6, location)
    db = tmp_path / "SnsMicroMsg.db"
    conn = sqlite3.connect(db)
    conn.execute("create table SnsInfo(createTime int,userName text,content blob,type int,sourceType int,snsId int,attrBuf blob)")
    entry = field_bytes(1, b"wxid_actor") + field_bytes(2, "Actor Name".encode()) + field_bytes(5, "nice post".encode()) + field_varint(6, 1700000100) + field_bytes(9, b"wxid_reply")
    attr = field_bytes(12, entry)
    conn.execute("insert into SnsInfo values(1700000000,'wxid_author',?,1,2,123456,?)", (blob, attr))
    conn.commit(); conn.close()
    rows = parse_wechat_sqlite_database(db, "SnsMicroMsg.db")
    moment = next(row for row in rows if row.get("record_type") == "wechat_moment")
    assert moment["text"] == "moment text"
    assert moment["location_text"] == "Shenzhen"
    assert moment["longitude"] != 0 and moment["latitude"] != 0
    assert moment["attrbuf_sha256"]
    reaction = next(row for row in rows if row.get("record_type") == "wechat_moment_reaction")
    assert reaction["reaction_type"] == "comment"
    assert reaction["actor"] == "wxid_actor"
    assert reaction["text"] == "nice post"
    assert reaction["reply_to"] == "wxid_reply"

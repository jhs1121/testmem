import struct

import pytest


def write_log(path, entries):
    def varint(number):
        output = b""
        while number >= 128:
            output += bytes([(number & 127) | 128])
            number >>= 7
        return output + bytes([number])
    encoded = []
    for key, value in entries:
        key_bytes = key.encode()
        encoded.append(b"\x01" + varint(len(key_bytes)) + key_bytes + varint(len(value)) + value)
    batch = struct.pack("<QI", 1, len(encoded)) + b"".join(encoded)
    path.write_bytes(struct.pack("<IHB", 0, len(batch), 1) + batch)


def test_chromium_session_storage_leveldb_semantic_rows(tmp_path):
    pytest.importorskip("ccl_chromium_reader.ccl_chromium_sessionstorage")
    from macdfir_sidecar.leveldb_forensics import parse_leveldb_directory
    storage = tmp_path / "Session Storage"
    storage.mkdir()
    write_log(storage / "000003.log", [
        ("namespace-abcdef-https://example.com", b"1"),
        ("map-1-token", "secret".encode("utf-16-le")),
        ("map-1-flag", "ictf{session}".encode("utf-16-le")),
    ])
    (storage / "CURRENT").write_text("MANIFEST-000002\n")
    (storage / "LOCK").write_bytes(b"")
    rows, error = parse_leveldb_directory(storage, tmp_path / "out")
    assert error == ""
    values = {row["key"]: row["value"] for row in rows if row.get("record_type") == "chromium_session_storage"}
    assert values == {"token": "secret", "flag": "ictf{session}"}
    assert all(row["origin"] == "https://example.com" for row in rows)
    assert all(row["live"] for row in rows)


def test_chromium_indexeddb_semantic_rows(tmp_path):
    indexeddb_module = pytest.importorskip("ccl_chromium_reader.ccl_chromium_indexeddb")
    from macdfir_sidecar.leveldb_forensics import parse_leveldb_directory
    IndexedDb = indexeddb_module.IndexedDb

    def varint(number):
        output = b""
        while True:
            byte = number & 127
            number >>= 7
            output += bytes([byte | (128 if number else 0)])
            if not number:
                return output

    def utf16(text):
        return varint(len(text)) + text.encode("utf-16-be")

    def v8_string(text):
        return b"\xff\x0f" + b"\x22" + varint(len(text)) + text.encode()

    database_dir = tmp_path / "https_idb.example_0.indexeddb.leveldb"
    database_dir.mkdir()
    puts = [
        (b"\x00\x00\x00\x00\x00", b"\x05"),
        (b"\x00\x00\x00\x00\x01", b"\x01"),
        (b"\x00\x00\x00\x00\xc9" + utf16("https_idb.example_0") + utf16("mydb"), b"\x01"),
        (IndexedDb.make_prefix(1, 0, 0, []) + bytes([3]), b"\x01"),
        (IndexedDb.make_prefix(1, 0, 0, [50]) + varint(1) + bytes([0]), "store1".encode("utf-16-be")),
    ]
    for key, text in (("k1", "value one"), ("k2", "flag{indexeddb}")):
        encoded_key = b"\x01" + varint(len(key)) + key.encode("utf-16-be")
        puts.append((IndexedDb.make_prefix(1, 1, 1, []) + encoded_key, b"\x01" + b"\xff" + varint(17) + v8_string(text)))
    # write_log is UTF-8 oriented; write the binary batch directly here.
    batch = struct.pack("<QI", 1, len(puts))
    for key, value in puts:
        batch += b"\x01" + varint(len(key)) + key + varint(len(value)) + value
    (database_dir / "000003.log").write_bytes(struct.pack("<IHB", 0, len(batch), 1) + batch)
    (database_dir / "CURRENT").write_text("MANIFEST-000002\n")
    (database_dir / "LOCK").write_bytes(b"")
    rows, error = parse_leveldb_directory(database_dir, tmp_path / "out")
    assert error == ""
    entries = [row for row in rows if row.get("record_type") == "indexeddb_entry"]
    assert len(entries) == 2
    assert entries[0]["database_name"] == "mydb"
    assert entries[0]["object_store"] == "store1"
    assert entries[1]["value"] == "flag{indexeddb}"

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

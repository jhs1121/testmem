import ctypes
import ctypes.util
import json
import os
import plistlib
import sqlite3
from pathlib import Path

import pytest

from macdfir_sidecar.mobile_apps import aes256_ofb_xor_page, scan_mobile_root


def make_reserved_sqlite(path: Path) -> None:
    libname = ctypes.util.find_library("sqlite3")
    if not libname:
        pytest.skip("sqlite3 shared library unavailable")
    lib = ctypes.CDLL(libname)
    db = ctypes.c_void_p()
    if lib.sqlite3_open(str(path).encode(), ctypes.byref(db)) != 0:
        pytest.skip("sqlite3 open failed")
    try:
        for query in (b"PRAGMA page_size=512", b"PRAGMA journal_mode=OFF"):
            lib.sqlite3_exec(db, query, None, None, None)
        reserve = ctypes.c_int(12)
        if lib.sqlite3_file_control(db, b"main", 38, ctypes.byref(reserve)) != 0:
            pytest.skip("sqlite reserve-bytes file control unavailable")
        for query in (
            b"create table observations(id integer,lat real,lon real)",
            b"insert into observations values (1,31.2,121.5)",
        ):
            lib.sqlite3_exec(db, query, None, None, None)
    finally:
        lib.sqlite3_close(db)


def encrypt_findmy_db(plain: bytes, key: bytes) -> bytes:
    page_size = int.from_bytes(plain[16:18], "big")
    encrypted = bytearray()
    for index in range(len(plain) // page_size):
        page = plain[index * page_size:(index + 1) * page_size]
        nonce = os.urandom(12)
        encoded = bytearray(aes256_ofb_xor_page(key, index + 1, nonce, page[:-12])) + nonce
        if index == 0:
            encoded[16:24] = page[16:24]
        encrypted.extend(encoded)
    return bytes(encrypted)


def test_findmy_page_aes_ofb_scan_decrypts_with_keychain_key(tmp_path):
    plain_path = tmp_path / "plain.db"
    make_reserved_sqlite(plain_path)
    plain = plain_path.read_bytes()
    assert plain[20] == 12
    key = b"K" * 32
    evidence = tmp_path / "evidence"
    daemon = evidence / "Library" / "com.apple.icloud.searchpartyd"
    daemon.mkdir(parents=True)
    (daemon / "Observations.db").write_bytes(encrypt_findmy_db(plain, key))
    with (evidence / "keychain-backup.plist").open("wb") as handle:
        plistlib.dump({"genp": [{"acct": "Observations", "svce": "Observations", "agrp": "com.apple.icloud.searchpartyd", "v_Data": key}]}, handle)
    output = tmp_path / "output"
    scan_mobile_root(evidence, output)
    rows = [json.loads(line) for line in (output / "mobile_app_specialized.jsonl").read_text().splitlines()]
    row = next(item for item in rows if item.get("record_type") == "ios_findmy_page_aes_ofb_database")
    assert row["decrypted"] is True
    assert row["pages"] == len(plain) // 512
    assert row["keychain_access_group"] == "com.apple.icloud.searchpartyd"
    decrypted = Path(row["decrypted_database"]).read_bytes()
    for index in range(len(plain) // 512):
        start = index * 512
        assert decrypted[start:start + 500] == plain[start:start + 500]
    sqlite3.connect(row["decrypted_database"]).execute("select * from observations").fetchone() == (1, 31.2, 121.5)

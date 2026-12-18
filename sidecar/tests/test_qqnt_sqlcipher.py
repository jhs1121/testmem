import ctypes
import ctypes.util
import hashlib
import hmac
import json
import os
import sqlite3
import struct
from pathlib import Path

import pytest
from Crypto.Cipher import AES

from macdfir_sidecar.mobile_apps import scan_mobile_root


def make_reserved_sqlite(path: Path) -> bytes:
    libname = ctypes.util.find_library("sqlite3")
    if not libname:
        pytest.skip("sqlite3 shared library unavailable")
    lib = ctypes.CDLL(libname)
    db = ctypes.c_void_p()
    if lib.sqlite3_open(str(path).encode(), ctypes.byref(db)) != 0:
        pytest.skip("sqlite3 open failed")
    try:
        for query in (b"PRAGMA page_size=4096", b"PRAGMA journal_mode=OFF"):
            lib.sqlite3_exec(db, query, None, None, None)
        reserve = ctypes.c_int(48)
        if lib.sqlite3_file_control(db, b"main", 38, ctypes.byref(reserve)) != 0:
            pytest.skip("sqlite reserve-bytes file control unavailable")
        lib.sqlite3_exec(db, b'create table c2c_msg_table("40030" text,"40800" blob)', None, None, None)
        lib.sqlite3_exec(db, b"insert into c2c_msg_table values('10001','hello')", None, None, None)
    finally:
        lib.sqlite3_close(db)
    data = path.read_bytes()
    return data + b"\x00" * ((-len(data)) % 4096)


def encrypt_qqnt(plain: bytes, key: bytes, salt: bytes) -> bytes:
    mac_key = hashlib.pbkdf2_hmac("sha512", key, bytes(byte ^ 0x3A for byte in salt), 2, 32)
    pages = []
    for page_number in range(1, len(plain) // 4096 + 1):
        page = plain[(page_number - 1) * 4096:page_number * 4096]
        start = 16 if page_number == 1 else 0
        iv = os.urandom(16)
        ciphertext = AES.new(key, AES.MODE_CBC, iv).encrypt(page[start:4096 - 48])
        mac = hmac.new(mac_key, ciphertext + iv + struct.pack("<I", page_number), hashlib.sha1).digest()
        pages.append((salt if page_number == 1 else b"") + ciphertext + iv + mac + b"\x00" * 12)
    return os.urandom(1024) + b"".join(pages)


def build_case(root: Path, use_memory: bool = False) -> tuple[bytes, bytes]:
    nt_dir = root / "Tencent Files" / "10001" / "nt_qq" / "nt_db"
    nt_dir.mkdir(parents=True)
    plain = make_reserved_sqlite(root / "plain.db")
    key = os.urandom(32)
    salt = os.urandom(16)
    (nt_dir / "nt_msg.db").write_bytes(encrypt_qqnt(plain, key, salt))
    if use_memory:
        (root / "qq_process_memory.dmp").write_bytes(os.urandom(128) + b"x'" + key.hex().encode() + salt.hex().encode() + b"'" + os.urandom(128))
    else:
        (root / "config.json").write_text(json.dumps({"qqnt": {"databases": {"nt_msg.db": {"salt": salt.hex(), "key": key.hex()}}}}))
    return key, salt


def qq_row(root: Path) -> dict:
    scan_mobile_root(root, root / "out")
    rows = [json.loads(line) for line in (root / "out" / "mobile_app_specialized.jsonl").read_text().splitlines()]
    return next(item for item in rows if item.get("record_type") == "qqnt_sqlcipher_database")


def test_qqnt_config_key_decrypts_private_header_database(tmp_path):
    root = tmp_path / "case"
    root.mkdir()
    build_case(root)
    row = qq_row(root)
    assert row["decrypted"] is True
    assert row["hmac_verified_pages"] == row["pages"]
    assert sqlite3.connect(row["decrypted_database"]).execute("select * from c2c_msg_table").fetchone() == ("10001", "hello")
    assert row["table_exports"]["c2c_msg_table"]["rows_exported"] == 1


def test_qqnt_memory_pattern_recovers_and_hmac_verifies_key(tmp_path):
    root = tmp_path / "case"
    root.mkdir()
    build_case(root, use_memory=True)
    row = qq_row(root)
    assert row["decrypted"] is True
    assert row["key_source"].startswith("memory-pattern:")
    assert row["key_memory_offset"] is not None

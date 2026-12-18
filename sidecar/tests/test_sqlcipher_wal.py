import ctypes
import ctypes.util
import hashlib
import hmac
import os
import sqlite3
import struct
from pathlib import Path

import pytest
from Crypto.Cipher import AES

from macdfir_sidecar.sqlcipher import decrypt_sqlcipher_db, sqlite_output_valid


def make_db(path: Path, value: str) -> bytes:
    libname = ctypes.util.find_library("sqlite3")
    if not libname:
        pytest.skip("sqlite3 shared library unavailable")
    lib = ctypes.CDLL(libname)
    db = ctypes.c_void_p()
    lib.sqlite3_open(str(path).encode(), ctypes.byref(db))
    try:
        for query in (b"PRAGMA page_size=4096", b"PRAGMA journal_mode=OFF"):
            lib.sqlite3_exec(db, query, None, None, None)
        reserve = ctypes.c_int(80)
        if lib.sqlite3_file_control(db, b"main", 38, ctypes.byref(reserve)) != 0:
            pytest.skip("sqlite reserve-bytes file control unavailable")
        lib.sqlite3_exec(db, b"create table t(a)", None, None, None)
        lib.sqlite3_exec(db, f"insert into t values('{value}')".encode(), None, None, None)
    finally:
        lib.sqlite3_close(db)
    data = path.read_bytes()
    return data + b"\x00" * ((-len(data)) % 4096)


def test_sqlcipher_wal_frame_without_salt_prefix_is_authenticated_and_replayed(tmp_path):
    plain = make_db(tmp_path / "old.db", "old")
    updated = make_db(tmp_path / "new.db", "new")
    secret = os.urandom(32)
    salt = os.urandom(16)
    enc_key = hashlib.pbkdf2_hmac("sha512", secret, salt, 256000, 32)
    mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, bytes(byte ^ 0x3A for byte in salt), 2, 32)

    def encrypt_page(page: bytes, number: int, skip: int) -> bytes:
        iv = os.urandom(16)
        ciphertext = AES.new(enc_key, AES.MODE_CBC, iv).encrypt(page[skip:4096 - 80])
        mac = hmac.new(mac_key, ciphertext + iv + struct.pack("<I", number), hashlib.sha512).digest()
        return (salt if number == 1 and skip == 16 else b"") + ciphertext + iv + mac

    db_path = tmp_path / "message_0.db"
    db_path.write_bytes(b"".join(encrypt_page(plain[(n - 1) * 4096:n * 4096], n, 16 if n == 1 else 0) for n in range(1, len(plain) // 4096 + 1)))
    wal_salts = (111, 222)
    header = struct.pack(">8I", 0x377F0682, 3007000, 4096, 0, *wal_salts, 0, 0)
    frame = struct.pack(">6I", 2, len(updated) // 4096, *wal_salts, 0, 0) + encrypt_page(updated[4096:8192], 2, 0)
    (tmp_path / "message_0.db-wal").write_bytes(header + frame)
    pages, verified = decrypt_sqlcipher_db(str(db_path), secret, str(tmp_path / "dec.db"), page_size=4096, kdf_iterations=256000, hmac_algorithm="sha512", kdf_algorithm="sha512")
    assert pages == verified == 3
    assert sqlite_output_valid(tmp_path / "dec.db")[0] is True
    assert sqlite3.connect(tmp_path / "dec.db").execute("select a from t").fetchone() == ("new",)

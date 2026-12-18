import hashlib
import io
import os
import tarfile
import zlib
from pathlib import Path

import pytest
from Crypto.Cipher import AES

from macdfir_sidecar.android_backup import java_checksum_secret, parse_android_backup


def make_encrypted_backup(path: Path, password: str = "correct horse") -> bytes:
    rounds = 1000
    user_salt = os.urandom(32)
    checksum_salt = os.urandom(32)
    user_iv = os.urandom(16)
    master_key = os.urandom(32)
    master_iv = os.urandom(16)
    checksum = hashlib.pbkdf2_hmac("sha1", java_checksum_secret(master_key), checksum_salt, rounds, 32)
    blob = bytes([16]) + master_iv + bytes([32]) + master_key + bytes([32]) + checksum
    pad = 16 - len(blob) % 16
    blob += bytes([pad]) * pad
    user_key = hashlib.pbkdf2_hmac("sha1", password.encode(), user_salt, rounds, 32)
    keyblob = AES.new(user_key, AES.MODE_CBC, iv=user_iv).encrypt(blob)
    body = io.BytesIO()
    with tarfile.open(fileobj=body, mode="w") as archive:
        data = b"flag{android-backup-crypto}\n"
        info = tarfile.TarInfo("apps/com.test/sp/prefs.xml")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    compressed = zlib.compress(body.getvalue())
    pad = 16 - len(compressed) % 16
    padded = compressed + bytes([pad]) * pad
    payload = AES.new(master_key, AES.MODE_CBC, iv=master_iv).encrypt(padded)
    header = (
        b"ANDROID BACKUP\n5\n1\nAES-256\n" + user_salt.hex().encode() + b"\n" + checksum_salt.hex().encode() + b"\n" +
        str(rounds).encode() + b"\n" + user_iv.hex().encode() + b"\n" + keyblob.hex().encode() + b"\n"
    )
    path.write_bytes(header + payload)
    return compressed


def test_encrypted_android_backup_roundtrip(tmp_path):
    path = tmp_path / "encrypted.ab"
    make_encrypted_backup(path)
    metadata, payload = parse_android_backup(path, "correct horse")
    assert metadata["decrypted"] is True
    assert metadata["passwords_redacted"] is True
    assert b"flag{android-backup-crypto}" in payload


def test_encrypted_android_backup_rejects_wrong_password(tmp_path):
    path = tmp_path / "encrypted.ab"
    make_encrypted_backup(path)
    with pytest.raises(ValueError, match="AES-256"):
        parse_android_backup(path, "wrong-password")

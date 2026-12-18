import hashlib
import hmac
import json

from macdfir_sidecar.mobile_apps import scan_mobile_root
from macdfir_sidecar.popular_apps import douyin_sqlcipher_key_candidates


def encrypted_sqlcipher3_page(passphrase: str, page: bytes, page_number: int, salt: bytes) -> bytes:
    from Crypto.Cipher import AES
    secret = passphrase if isinstance(passphrase, bytes) else passphrase.encode()
    key = hashlib.pbkdf2_hmac("sha1", secret, salt, 64000, 32)
    reserve = 48; page_size = len(page); body_end = page_size - reserve
    start = 16 if page_number == 1 else 0
    plain_body = page[start:body_end]
    plain_body += b"\x00" * ((16 - len(plain_body) % 16) % 16)
    iv = bytes([page_number + 9]) * 16
    encrypted = AES.new(key, AES.MODE_CBC, iv).encrypt(plain_body)
    mac_key = hashlib.pbkdf2_hmac("sha1", key, bytes(x ^ 0x3A for x in salt), 2, 32)
    mac = hmac.new(mac_key, encrypted + iv + page_number.to_bytes(4, "little"), hashlib.sha1).digest()
    return (salt if page_number == 1 else b"") + encrypted + iv + mac + b"\x00" * 12


def test_douyin_early_sqlcipher_derivation_authenticated(tmp_path):
    device, iid, uid = "700000000000001", "800000000000002", "900000000000003"
    material = device + iid + uid
    passphrase = hashlib.md5(material.encode()).hexdigest()
    root = tmp_path / "phone"
    pref = root / "data/user/0/com.ss.android.ugc.aweme/shared_prefs"
    pref.mkdir(parents=True)
    (pref / "applog_stats.xml").write_text(f'<map><string name="device_id">{device}</string><string name="install_id">{iid}</string></map>')
    (pref / "aweme_user.xml").write_text(f'<map><string name="uid">{uid}</string></map>')
    dbdir = root / "data/user/0/com.ss.android.ugc.aweme/databases"
    dbdir.mkdir(parents=True)
    page_size = 1024
    plain = bytearray(page_size)
    plain[:16] = b"SQLite format 3\x00"; plain[16:18] = page_size.to_bytes(2, "big"); plain[18:24] = b"\x01\x01\x00\x40\x20\x20"; plain[100] = 13
    encrypted = encrypted_sqlcipher3_page(passphrase, bytes(plain), 1, b"1234567890123456")
    (dbdir / "im.db").write_bytes(encrypted)
    values = {"device_id": [device], "iid": [iid], "uid": [uid], "install_id": []}
    assert any(item[0] == passphrase for item in douyin_sqlcipher_key_candidates(values))
    out = tmp_path / "out"; scan_mobile_root(root, out)
    rows = [json.loads(line) for line in (out / "mobile_app_specialized.jsonl").read_text().splitlines()]
    row = next(item for item in rows if item.get("record_type") == "douyin_sqlcipher_key_recovery")
    assert row["status"] == "decrypted"
    assert row["profile"] == "sqlcipher3-p1024"
    assert row["derived_key_sha256"] == hashlib.sha256(passphrase.encode()).hexdigest()
    assert passphrase not in json.dumps(row)


def test_douyin_mmkv_binary_sqlcipher_key_recovery(tmp_path):
    passphrase = bytes(range(32))
    root = tmp_path / "phone"
    appdir = root / "data/user/0/com.ss.android.ugc.aweme"
    mmkvdir = appdir / "files/mmkv"; mmkvdir.mkdir(parents=True)
    key = b"sqlcipher_key"; entry = bytes([len(key)]) + key + bytes([len(passphrase)]) + passphrase
    mmkv = mmkvdir / "im_123"; mmkv.write_bytes(len(entry).to_bytes(4, "little") + entry)
    (mmkvdir / "im_123.crc").write_bytes(b"\x00" * 32)
    dbdir = appdir / "databases"; dbdir.mkdir(parents=True)
    page_size = 1024
    plain = bytearray(page_size)
    plain[:16] = b"SQLite format 3\x00"; plain[16:18] = page_size.to_bytes(2, "big"); plain[18:24] = b"\x01\x01\x00\x40\x20\x20"; plain[100] = 13
    (dbdir / "im.db").write_bytes(encrypted_sqlcipher3_page(passphrase, bytes(plain), 1, b"1234567890123456"))
    out = tmp_path / "out"; scan_mobile_root(root, out)
    rows = [json.loads(line) for line in (out / "mobile_app_specialized.jsonl").read_text().splitlines()]
    row = next(item for item in rows if item.get("record_type") == "douyin_sqlcipher_key_recovery")
    assert row["status"] == "decrypted"
    assert row["key_formula"].startswith("douyin-mmkv-binary-32")
    assert row["derived_key_sha256"] == hashlib.sha256(passphrase).hexdigest()
    assert passphrase.hex() not in json.dumps(rows)


def test_kuaishou_mmkv_binary_sqlcipher_key_recovery(tmp_path):
    passphrase = bytes(range(32, 64))
    root = tmp_path / "phone"
    appdir = root / "data/user/0/com.smile.gifmaker"
    mmkvdir = appdir / "files/mmkv"; mmkvdir.mkdir(parents=True)
    key = b"dbkey"; entry = bytes([len(key)]) + key + bytes([len(passphrase)]) + passphrase
    mmkv = mmkvdir / "im_store"; mmkv.write_bytes(len(entry).to_bytes(4, "little") + entry)
    (mmkvdir / "im_store.crc").write_bytes(b"\x00" * 32)
    dbdir = appdir / "databases"; dbdir.mkdir(parents=True)
    page_size = 1024
    plain = bytearray(page_size)
    plain[:16] = b"SQLite format 3\x00"; plain[16:18] = page_size.to_bytes(2, "big"); plain[18:24] = b"\x01\x01\x00\x40\x20\x20"; plain[100] = 13
    (dbdir / "messagesdk.db").write_bytes(encrypted_sqlcipher3_page(passphrase, bytes(plain), 1, b"1234567890123456"))
    out = tmp_path / "out"; scan_mobile_root(root, out)
    rows = [json.loads(line) for line in (out / "mobile_app_specialized.jsonl").read_text().splitlines()]
    row = next(item for item in rows if item.get("record_type") == "kuaishou_sqlcipher_key_recovery")
    assert row["status"] == "decrypted"
    assert row["key_formula"].startswith("kuaishou-mmkv-binary-32")


def encrypted_sqlcipher_raw_page(raw_key: bytes, page: bytes, page_number: int, salt: bytes) -> bytes:
    from Crypto.Cipher import AES
    reserve = 48; page_size = len(page); body_end = page_size - reserve
    start = 16 if page_number == 1 else 0
    plain_body = page[start:body_end]
    iv = bytes([page_number + 9]) * 16
    encrypted = AES.new(raw_key, AES.MODE_CBC, iv).encrypt(plain_body)
    mac_key = hashlib.pbkdf2_hmac("sha1", raw_key, bytes(x ^ 0x3A for x in salt), 2, 32)
    mac = hmac.new(mac_key, encrypted + iv + page_number.to_bytes(4, "little"), hashlib.sha1).digest()
    return (salt if page_number == 1 else b"") + encrypted + iv + mac + b"\x00" * 12


def test_mmkv_binary_key_can_authenticate_as_raw_sqlcipher_key(tmp_path):
    passphrase = bytes(range(32))
    root = tmp_path / "phone"
    appdir = root / "data/user/0/com.ss.android.ugc.aweme"
    mmkvdir = appdir / "files/mmkv"; mmkvdir.mkdir(parents=True)
    key = b"sqlcipher_key"; entry = bytes([len(key)]) + key + bytes([len(passphrase)]) + passphrase
    mmkv = mmkvdir / "im_123"; mmkv.write_bytes(len(entry).to_bytes(4, "little") + entry)
    (mmkvdir / "im_123.crc").write_bytes(b"\x00" * 32)
    dbdir = appdir / "databases"; dbdir.mkdir(parents=True)
    page_size = 1024
    plain = bytearray(page_size)
    plain[:16] = b"SQLite format 3\x00"; plain[16:18] = page_size.to_bytes(2, "big"); plain[18:24] = b"\x01\x01\x00\x40\x20\x20"; plain[100] = 13
    (dbdir / "im.db").write_bytes(encrypted_sqlcipher_raw_page(passphrase, bytes(plain), 1, b"1234567890123456"))
    out = tmp_path / "out"; scan_mobile_root(root, out)
    rows = [json.loads(line) for line in (out / "mobile_app_specialized.jsonl").read_text().splitlines()]
    row = next(item for item in rows if item.get("record_type") == "douyin_sqlcipher_key_recovery")
    assert row["status"] == "decrypted"
    assert row["key_formula"].endswith("as-raw256-key")

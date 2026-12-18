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
from macdfir_sidecar.wechat4_media import IMAGE_MAGIC, derive_image_key


def sqlite_with_reserve(path: Path, reserve: int, statements: list[bytes]) -> bytes:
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
        value = ctypes.c_int(reserve)
        if lib.sqlite3_file_control(db, b"main", 38, ctypes.byref(value)) != 0:
            pytest.skip("sqlite reserve-bytes file control unavailable")
        for query in statements:
            lib.sqlite3_exec(db, query, None, None, None)
    finally:
        lib.sqlite3_close(db)
    data = path.read_bytes()
    return data + b"\x00" * ((-len(data)) % 4096)


def encrypt_sqlcipher4(plain: bytes, secret: bytes, salt: bytes) -> bytes:
    enc_key = hashlib.pbkdf2_hmac("sha512", secret, salt, 256000, 32)
    mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, bytes(byte ^ 0x3A for byte in salt), 2, 32)
    pages = []
    for page_number in range(1, len(plain) // 4096 + 1):
        page = plain[(page_number - 1) * 4096:page_number * 4096]
        start = 16 if page_number == 1 else 0
        iv = os.urandom(16)
        ciphertext = AES.new(enc_key, AES.MODE_CBC, iv).encrypt(page[start:4096 - 80])
        mac = hmac.new(mac_key, ciphertext + iv + struct.pack("<I", page_number), hashlib.sha512).digest()
        pages.append((salt if page_number == 1 else b"") + ciphertext + iv + mac)
    return b"".join(pages)


def test_wechat4_database_decrypts_and_exports_semantic_messages(tmp_path):
    root = tmp_path / "case"
    db_dir = root / "xwechat_files" / "wxid_test" / "db_storage" / "message"
    db_dir.mkdir(parents=True)
    import subprocess
    compressed = subprocess.run(["zstd", "-q", "-c"], input=b"compressed hello", stdout=subprocess.PIPE, check=True).stdout
    compressed_sql = b"x'" + compressed.hex().upper().encode() + b"'"
    voice_fixture = (Path(__file__).parent / "fixtures" / "wechat_voice_440hz.silk").read_bytes()
    voice_sql = b"x'" + voice_fixture.hex().upper().encode() + b"'"
    plain = sqlite_with_reserve(tmp_path / "plain.db", 80, [
        b'create table contact(username text,remark text,nick_name text,alias text)',
        b"insert into contact values('wxid_friend','Friend','Nick','alias')",
        b'create table Name2Id(user_name text)',
        b"insert into Name2Id values('wxid_friend')",
        b'create table Msg_x(local_id integer,server_id integer,local_type integer,real_sender_id integer,create_time integer,message_content blob)',
        b"insert into Msg_x values(1,99,1,1,1700000000,'hello wechat')",
        b"insert into Msg_x values(2,100,1,1,1700000060," + compressed_sql + b")",
        b"insert into Msg_x values(3,101,1,1,1700000120,'wxid_sender:\ngroup hello')",
        b"insert into Msg_x values(4,102,3,1,1700000180,'<msg><img md5=\"0123456789abcdef0123456789abcdef\" length=\"100\"/></msg>')",
        b'create table chatroom_member(room_id text,member_id text,display_name text)',
        b"insert into chatroom_member values('123@chatroom','wxid_sender','Sender Nick')",
        b'create table VoiceInfo(local_id integer,create_time integer,chat_name_id integer,voice_data blob)',
        b"insert into VoiceInfo values(1,1700000000,1," + voice_sql + b")",
    ])
    secret = os.urandom(32)
    (db_dir / "message_0.db").write_bytes(encrypt_sqlcipher4(plain, secret, os.urandom(16)))
    (root / "config.json").write_text(json.dumps({"wechat": {"key": secret.hex()}}))
    scan_mobile_root(root, root / "out")
    rows = [json.loads(line) for line in (root / "out" / "mobile_app_specialized.jsonl").read_text().splitlines()]
    row = next(item for item in rows if item.get("record_type") == "wechat4_sqlcipher_database")
    assert row["decrypted"] is True
    assert row["hmac_verified_pages"] == row["pages"]
    semantic = row["semantic_analysis"]
    assert semantic["contact_rows"] == 1
    assert semantic["message_rows"] == 4
    message_file = next(iter(semantic["message_exports"].values()))["path"]
    exported_messages = [json.loads(line) for line in Path(message_file).read_text().splitlines()]
    message = exported_messages[0]
    assert message["content"] == "hello wechat"
    assert exported_messages[1]["content"] == "compressed hello"
    assert exported_messages[1]["content_encoding"].startswith("zstd")
    assert exported_messages[2]["content"] == "group hello"
    assert exported_messages[2]["group_sender_wxid"] == "wxid_sender"
    assert exported_messages[3]["media_md5s"] == ["0123456789abcdef0123456789abcdef"]
    assert exported_messages[3]["structured_detail"]["media"]["md5"] == "0123456789abcdef0123456789abcdef"
    assert semantic["chatroom_member_rows"] == 1
    handoff = (root / "out" / "mobile_analyst_handoff.md").read_text()
    assert "Secure messaging decryption workbench" in handoff
    assert "semantic messages" in handoff
    assert message["sender_wxid"] == "wxid_friend"
    voice = semantic["voice_analysis"]
    assert voice["voice_rows"] == 1
    standard = Path(voice["silk_files"][0]).read_bytes()
    assert standard.startswith(b"#!SILK_V3")
    assert standard.endswith(b"\xff\xff")
    if voice.get("wav_files"):
        wav = Path(voice["wav_files"][0]).read_bytes()
        assert wav.startswith(b"RIFF") and len(wav) > 1000


def test_wechat4_segmented_media_decrypts_with_kvcomm_code_and_wxid(tmp_path):
    root = tmp_path / "case"
    attach = root / "xwechat_files" / "wxid_test" / "msg" / "attach" / "abc" / "2026-12" / "Img"
    kv = root / "xwechat" / "net" / "kvcomm"
    attach.mkdir(parents=True)
    kv.mkdir(parents=True)
    wxid = "wxid_test"
    code = 1300
    aes_key, xor_key = derive_image_key(code, wxid)
    (kv / f"key_{code}_abc.statistic").write_bytes(b"x")
    plain = bytearray(os.urandom(1800))
    plain[:3] = b"\xff\xd8\xff"
    plain[-2:] = b"\xff\xd9"
    plain = bytes(plain)
    aes_len = 1024
    xor_len = 256
    head = plain[:aes_len]
    pad = 16 - len(head) % 16
    ciphertext = AES.new(aes_key, AES.MODE_ECB).encrypt(head + bytes([pad]) * pad)
    middle = plain[aes_len:len(plain) - xor_len]
    tail = bytes(byte ^ xor_key for byte in plain[len(plain) - xor_len:])
    encrypted = IMAGE_MAGIC + struct.pack("<II", aes_len, xor_len) + b"\x01" + ciphertext + middle + tail
    (attach / "img.dat").write_bytes(encrypted)
    scan_mobile_root(root, root / "out")
    rows = [json.loads(line) for line in (root / "out" / "mobile_app_specialized.jsonl").read_text().splitlines()]
    row = next(item for item in rows if item.get("record_type") == "wechat4_dat_media")
    assert row["decrypted"] is True
    assert row["decoded_type"] == "jpg"
    assert Path(row["decoded_path"]).read_bytes() == plain


def encrypt_sqlcipher4_raw(plain: bytes, enc_key: bytes, salt: bytes) -> bytes:
    mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, bytes(byte ^ 0x3A for byte in salt), 2, 32)
    pages = []
    for page_number in range(1, len(plain) // 4096 + 1):
        page = plain[(page_number - 1) * 4096:page_number * 4096]
        start = 16 if page_number == 1 else 0
        iv = os.urandom(16)
        ciphertext = AES.new(enc_key, AES.MODE_CBC, iv).encrypt(page[start:4096 - 80])
        mac = hmac.new(mac_key, ciphertext + iv + struct.pack("<I", page_number), hashlib.sha512).digest()
        pages.append((salt if page_number == 1 else b"") + ciphertext + iv + mac)
    return b"".join(pages)


def test_wechat4_raw_key_recovers_from_memory_pattern(tmp_path):
    root = tmp_path / "case"
    db_dir = root / "xwechat_files" / "wxid_test" / "db_storage" / "message"
    db_dir.mkdir(parents=True)
    plain = sqlite_with_reserve(tmp_path / "plain.db", 80, [
        b'create table message(content text)',
        b"insert into message values('raw mode')",
    ])
    raw_key = os.urandom(32)
    salt = os.urandom(16)
    (db_dir / "message_0.db").write_bytes(encrypt_sqlcipher4_raw(plain, raw_key, salt))
    (root / "wechat_process.mem").write_bytes(os.urandom(64) + b"x'" + raw_key.hex().encode() + salt.hex().encode() + b"'" + os.urandom(64))
    scan_mobile_root(root, root / "out")
    rows = [json.loads(line) for line in (root / "out" / "mobile_app_specialized.jsonl").read_text().splitlines()]
    row = next(item for item in rows if item.get("record_type") == "wechat4_sqlcipher_database")
    assert row["decrypted"] is True
    assert row["key_mode"] == "raw-per-database-key"
    assert row["key_source"].startswith("memory-pattern:")


def test_wechat4_obfuscated_config_cipher_blob_recovers_key(tmp_path):
    from macdfir_sidecar.mobile_apps import WECHAT_CONFIG_CIPHER_MASK
    root = tmp_path / "case"
    db_dir = root / "xwechat_files" / "wxid_test" / "db_storage" / "message"
    db_dir.mkdir(parents=True)
    plain = sqlite_with_reserve(tmp_path / "plain.db", 80, [
        b'create table message(content text)',
        b"insert into message values('obfuscated')",
    ])
    raw_key = os.urandom(32)
    salt = os.urandom(16)
    (db_dir / "message_0.db").write_bytes(encrypt_sqlcipher4_raw(plain, raw_key, salt))
    blob = b"x'" + raw_key.hex().encode() + salt.hex().encode() + b"'"
    encoded = bytes(value ^ WECHAT_CONFIG_CIPHER_MASK[index % len(WECHAT_CONFIG_CIPHER_MASK)] for index, value in enumerate(blob))
    (root / "wechat_process.mem").write_bytes(os.urandom(64) + encoded + os.urandom(64))
    scan_mobile_root(root, root / "out")
    rows = [json.loads(line) for line in (root / "out" / "mobile_app_specialized.jsonl").read_text().splitlines()]
    row = next(item for item in rows if item.get("record_type") == "wechat4_sqlcipher_database")
    assert row["decrypted"] is True
    assert row["key_mode"] == "raw-per-database-key"
    assert row["key_source"].startswith("wechat-config-cipher-memory:")


def test_legacy_wechat_voice_file_exports_standard_silk_and_wav(tmp_path):
    root = tmp_path / "case"
    voice_dir = root / "tencent" / "MicroMsg" / "abc" / "voice2"
    voice_dir.mkdir(parents=True)
    fixture = (Path(__file__).parent / "fixtures" / "wechat_voice_440hz.silk").read_bytes()
    (voice_dir / "msg_1.amr").write_bytes(fixture)
    scan_mobile_root(root, root / "out")
    rows = [json.loads(line) for line in (root / "out" / "mobile_app_specialized.jsonl").read_text().splitlines()]
    row = next(item for item in rows if item.get("record_type") == "wechat_voice_file")
    assert row["frames"] == 50
    assert Path(row["standard_silk"]).read_bytes().endswith(b"\xff\xff")
    if row.get("wav_file"):
        assert Path(row["wav_file"]).read_bytes().startswith(b"RIFF")


def test_wechat4_media_correlation_links_jsonl_line_to_decoded_dat(tmp_path):
    from macdfir_sidecar.mobile_apps import correlate_wechat4_media
    out = tmp_path / "out"
    export_dir = out / "wechat4_semantic"
    export_dir.mkdir(parents=True)
    export = export_dir / "msg.jsonl"
    export.write_text(json.dumps({"media_md5s": ["0123456789abcdef0123456789abcdef"], "local_id": 7, "timestamp_utc": "2026-01-01T00:00:00+00:00"}) + "\n")
    rows = [
        {"record_type": "wechat4_sqlcipher_database", "semantic_analysis": {"message_exports": {"Msg_x": {"path": str(export)}}}},
        {"record_type": "wechat4_dat_media", "source_file": "msg/attach/x/Img/0123456789abcdef0123456789abcdef.dat", "decoded_path": "/tmp/decoded.jpg", "decoded_sha256": "abc", "decoded_type": "jpg"},
    ]
    result = correlate_wechat4_media(rows, out)
    assert result["matches"] == 1
    assert rows[1]["correlated_messages"][0]["local_id"] == 7
    assert Path(result["markdown"]).exists()


def test_wechat4_file_and_video_cache_exports(tmp_path):
    root = tmp_path / "case"
    fdir = root / "xwechat_files" / "wxid_test" / "msg" / "file" / "2026-12"
    vdir = root / "xwechat_files" / "wxid_test" / "msg" / "video" / "2026-12"
    fdir.mkdir(parents=True);vdir.mkdir(parents=True)
    (fdir / "evidence.zip").write_bytes(b"PK\x03\x04demo")
    (vdir / "clip.mp4").write_bytes(b"\x00\x00\x00\x18ftypmp42demo")
    scan_mobile_root(root, root / "out")
    rows = [json.loads(line) for line in (root / "out" / "mobile_app_specialized.jsonl").read_text().splitlines()]
    file_row = next(item for item in rows if item.get("record_type") == "wechat4_file_attachment")
    video_row = next(item for item in rows if item.get("record_type") == "wechat4_video_attachment")
    assert file_row["original_filename"] == "evidence.zip"
    assert Path(file_row["exported_path"]).exists()
    assert video_row["md5"]
    handoff = (root / "out" / "mobile_analyst_handoff.md").read_text()
    assert "file/video attachment caches" in handoff


def test_wcdb_container_plain_text_fallback():
    from macdfir_sidecar.mobile_apps import wcdb_blob_text
    blob = b"\x28\xb5\x2f\xfd" + b"\x00" * 6 + b"container plain text" + b"\x01\x00\x00"
    text, encoding = wcdb_blob_text(blob, {})
    assert text == "container plain text"
    assert encoding.startswith("wcdb-container-text-offset")

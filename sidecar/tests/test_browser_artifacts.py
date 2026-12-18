import json
import sqlite3
import tempfile
from pathlib import Path

import pytest

pytest.importorskip("evtx")
from macdfir_sidecar.windows_worker import parse_browser_file


def test_chromium_cookie_login_and_autofill_exports_encrypted_material_without_plaintext():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        cookies = root / "Cookies"
        conn = sqlite3.connect(cookies)
        conn.execute("CREATE TABLE cookies(host_key TEXT,name TEXT,value TEXT,path TEXT,expires_utc INTEGER,last_access_utc INTEGER,is_secure INTEGER,is_httponly INTEGER,encrypted_value BLOB)")
        conn.execute("INSERT INTO cookies VALUES('.example.com','session','','/',13300000000000000,13300000000000000,1,1,?)",(b"dpapi-encrypted-cookie",))
        conn.commit();conn.close()
        _history,_downloads,extras,error=parse_browser_file(cookies,10)
        assert not error
        assert extras["cookies"][0]["host_key"] == ".example.com"
        assert extras["cookies"][0]["encrypted_bytes"] == len(b"dpapi-encrypted-cookie")
        assert "encrypted_base64" in extras["cookies"][0]

        logins = root / "Login Data"
        conn = sqlite3.connect(logins)
        conn.execute("CREATE TABLE logins(origin_url TEXT,action_url TEXT,username_value TEXT,password_value BLOB,date_created INTEGER,date_last_used INTEGER)")
        conn.execute("INSERT INTO logins VALUES('https://example.com','https://example.com/login','alice',?,13300000000000000,13300000000000000)",(b"encrypted-password",))
        conn.commit();conn.close()
        _history,_downloads,extras,error=parse_browser_file(logins,10)
        assert extras["credentials"][0]["username"] == "alice"
        assert extras["credentials"][0]["encrypted_bytes"] == len(b"encrypted-password")
        assert "encrypted-password" not in str(extras)


def test_chromium_bookmarks_and_firefox_logins_json():
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        bookmarks=root/"Bookmarks"
        bookmarks.write_text(json.dumps({"roots":{"bookmark_bar":{"name":"Bookmarks bar","type":"folder","children":[{"name":"CTF","type":"url","url":"https://ctf.example","date_added":"13300000000000000"}]}}}),encoding="utf-8")
        _h,_d,extras,error=parse_browser_file(bookmarks,10)
        assert not error
        assert extras["bookmarks"][0]["url"] == "https://ctf.example"

        logins=root/"logins.json"
        logins.write_text(json.dumps({"logins":[{"hostname":"https://example.com","encryptedUsername":"encuser","encryptedPassword":"encpass","timeCreated":1700000000000,"timeLastUsed":1700000001000,"timesUsed":3}]}),encoding="utf-8")
        _h,_d,extras,error=parse_browser_file(logins,10)
        assert extras["credentials"][0]["origin_url"] == "https://example.com"
        assert extras["credentials"][0]["encrypted_base64"] == "encpass"


def test_windows_lnk_shortcut_parse():
    from macdfir_sidecar.windows_worker import parse_lnk_file
    with tempfile.TemporaryDirectory() as tmp:
        path=Path(tmp)/"evil.lnk"
        flags=0x8|0x20|0x80
        header=bytearray(76)
        header[:4]=(76).to_bytes(4,'little')
        header[20:24]=flags.to_bytes(4,'little')
        header[28:36]=(133000000000000000).to_bytes(8,'little')
        header[52:56]=(1234).to_bytes(4,'little')
        def counted(text):
            return len(text).to_bytes(2,'little')+text.encode('utf-16le')
        path.write_bytes(bytes(header)+counted('..\\payload.exe')+counted('-silent'))
        row,error=parse_lnk_file(path)
        assert not error
        assert row['relative_path']=='..\\payload.exe'
        assert row['arguments']=='-silent'
        assert row['target_file_size']==1234


def test_chromium_local_state_preserves_os_crypt_master_key():
    import base64
    with tempfile.TemporaryDirectory() as tmp:
        path=Path(tmp)/"Local State"
        encoded=base64.b64encode(b"DPAPI encrypted key").decode()
        path.write_text(json.dumps({"os_crypt":{"encrypted_key":encoded,"audit_enabled":True},"browser":{"last_version":"120.0"}}),encoding="utf-8")
        _h,_d,extras,error=parse_browser_file(path,10)
        row=extras["credentials"][0]
        assert row["credential_type"]=="os_crypt_encrypted_master_key"
        assert row["encrypted_base64"]==encoded
        assert row["encrypted_bytes"]==len(b"DPAPI encrypted key")


def test_userassist_rot13_and_typed_urls_decode():
    from macdfir_sidecar.windows_worker import decode_registry_behavior_rows
    raw=(b'\x00'*8+(3).to_bytes(4,'little')+b'\x00'*60).hex()
    rows=[{"key_path":r"\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count","timestamp":"t","source_file":"ntuser","values":[{"name":"Zvpebfbsg.Jvaqbjf.PybhqRkcrevraprUbfg_pj5a1u2gklrjl!Ncc","value":raw}]},{"key_path":r"\Software\Microsoft\Internet Explorer\TypedURLs","timestamp":"t2","source_file":"ntuser","values":[{"name":"url1","value":"https://example.com"}]}]
    out=decode_registry_behavior_rows(rows)
    assert out['userassist'][0]['program_or_path']=='Microsoft.Windows.CloudExperienceHost_cw5n1h2txyewy!App'
    assert out['userassist'][0]['run_count']==3
    assert out['typed_urls'][0]['url']=='https://example.com'


def test_chromium_blob_evidence_splits_aes_gcm_parts():
    from macdfir_sidecar.windows_worker import blob_evidence
    blob=b'v10'+b'N'*12+b'cipher-text'+b'T'*16
    out=blob_evidence(blob)
    assert out['encryption_scheme']=='chromium_aes_256_gcm'
    assert out['aes_gcm_nonce_hex']==(b'N'*12).hex()
    assert out['aes_gcm_ciphertext_bytes']==len(b'cipher-text')
    assert out['aes_gcm_tag_hex']==(b'T'*16).hex()


def test_prefetch_uncompressed_synthetic(tmp_path):
    import datetime
    from macdfir_sidecar.windows_worker import parse_prefetch_file
    path=tmp_path/'TEST.EXE-12345678.pf'
    data=bytearray(0x140);data[:4]=(23).to_bytes(4,'little');data[4:8]=b'SCCA'
    name='TEST.EXE'.encode('utf-16le');data[16:16+len(name)]=name
    data[0x90:0x94]=(7).to_bytes(4,'little')
    dt=datetime.datetime(2024,1,2,3,4,5,tzinfo=datetime.timezone.utc)
    ft=int((dt-datetime.datetime(1601,1,1,tzinfo=datetime.timezone.utc)).total_seconds()*10_000_000)
    data[0x78:0x80]=ft.to_bytes(8,'little');path.write_bytes(data)
    row=parse_prefetch_file(path)
    assert row['executable_name']=='TEST.EXE'
    assert row['run_count']==7
    assert row['primary_last_execution']=='2024-01-02T03:04:05+00:00'


def test_recycle_bin_v2_synthetic(tmp_path):
    from macdfir_sidecar.windows_worker import parse_recycle_bin_info_file
    path=tmp_path/'$IABC.exe';original='C:\\Users\\bob\\secret.txt'
    data=(2).to_bytes(8,'little')+(1234).to_bytes(8,'little')+(133486382450000000).to_bytes(8,'little')+len(original).to_bytes(4,'little')+original.encode('utf-16le')
    path.write_bytes(data);row=parse_recycle_bin_info_file(path)
    assert row['original_name']=='secret.txt'
    assert row['file_size']==1234
    assert row['deletion_time']=='2024-01-02T03:04:05+00:00'


def test_amcache_inventory_decode():
    from macdfir_sidecar.windows_worker import decode_registry_behavior_rows
    rows=[{"key_path":r"\Root\InventoryApplicationFile\test.exe|abc","timestamp":"t","source_file":"amcache","values":[{"name":"LowerCaseLongPath","value":"c:\\temp\\test.exe"},{"name":"Name","value":"test.exe"},{"name":"Publisher","value":"unit"},{"name":"FileId","value":"abc"}]}]
    out=decode_registry_behavior_rows(rows)
    assert out['amcache'][0]['path']=='c:\\temp\\test.exe'
    assert out['amcache'][0]['name']=='test.exe'
    assert out['amcache'][0]['file_id']=='abc'


def test_shimcache_windows10_synthetic():
    import struct
    from macdfir_sidecar.windows_worker import parse_appcompatcache_entries
    path='C:\\Tools\\demo.exe'.encode('utf-16le')
    body=len(path).to_bytes(2,'little')+path+(133486382450000000).to_bytes(8,'little')
    data=bytearray(0x34);data[:4]=(0x34).to_bytes(4,'little')
    entry=b'10ts'+(0).to_bytes(4,'little')+len(body).to_bytes(4,'little')+body
    rows=parse_appcompatcache_entries(bytes(data)+entry)
    assert rows[0]['path']=='C:\\Tools\\demo.exe'
    assert rows[0]['modified_time']=='2024-01-02T03:04:05+00:00'
    assert rows[0]['layout']=='windows10-10ts'


def test_browser_session_binary_url_extraction(tmp_path):
    from macdfir_sidecar.windows_worker import extract_browser_session_rows
    path=tmp_path/'Session_123'
    path.write_bytes(b'SNSS\x01\x00junkhttps://example.com/secret?q=1\x00xxhttp://test.local/a\x00')
    rows,error=extract_browser_session_rows(path)
    assert not error
    assert [row['url'] for row in rows]==['https://example.com/secret?q=1','http://test.local/a']
    assert rows[0]['manual_next_step']

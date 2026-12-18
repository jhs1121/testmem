import hashlib
import hmac
import json
import shutil
from pathlib import Path

from Crypto.Cipher import AES

from macdfir_sidecar.mobile_apps import scan_mobile_root

FIXTURE = Path("/tmp/public-forensic-corpus/git/kalink0__crush-forensics/crush/tests/fixtures/minimal.realm")


def encrypt_realm(plain: bytes, key: bytes) -> bytes:
    pages = [plain[i:i + 4096] for i in range(0, len(plain), 4096)]
    out = bytearray()
    for block_start in range(0, len(pages), 64):
        block = pages[block_start:block_start + 64]
        iv_table = bytearray()
        ciphertexts = []
        for index, page in enumerate(block):
            data_pos = (block_start + index) * 4096
            iv1 = block_start + index + 1
            iv = iv1.to_bytes(4, "little") + data_pos.to_bytes(8, "little") + b"\x00" * 4
            ciphertext = AES.new(key[:32], AES.MODE_CBC, iv=iv).encrypt(page)
            mac = hmac.new(key[32:], ciphertext, hashlib.sha224).digest()
            ciphertexts.append(ciphertext)
            iv_table += iv1.to_bytes(4, "little") + mac + (0).to_bytes(4, "little") + b"\x00" * 28
        iv_table += b"\x00" * (4096 - len(iv_table))
        out += iv_table + b"".join(ciphertexts)
    return bytes(out)


def test_plaintext_realm_string_handoff(tmp_path):
    if not FIXTURE.exists():
        import pytest
        pytest.skip("public crush-forensics Realm fixture unavailable")
    root = tmp_path / "case"
    root.mkdir()
    logical_fixture = FIXTURE.with_name("all_types_v24.realm")
    shutil.copy(logical_fixture, root / "default.realm")
    scan_mobile_root(root, root / "out")
    rows = [json.loads(line) for line in (root / "out" / "mobile_app_specialized.jsonl").read_text().splitlines()]
    row = next(item for item in rows if item.get("record_type") == "realm_database")
    assert "class_AllTypesRecord" in row["table_name_candidates"]
    assert Path(row["strings_export"]).exists()
    assert row["logical_table_count"] >= 1


def test_encrypted_realm_hmac_decrypts_with_raw_key(tmp_path):
    if not FIXTURE.exists():
        import pytest
        pytest.skip("public crush-forensics Realm fixture unavailable")
    plain = FIXTURE.read_bytes()
    plain += b"\x00" * ((-len(plain)) % 4096)
    key = bytes(range(64))
    root = tmp_path / "case"
    root.mkdir()
    (root / "default.realm").write_bytes(encrypt_realm(plain, key))
    (root / "realm_key.bin").write_bytes(key)
    scan_mobile_root(root, root / "out")
    rows = [json.loads(line) for line in (root / "out" / "mobile_app_specialized.jsonl").read_text().splitlines()]
    row = next(item for item in rows if item.get("record_type") == "realm_encrypted_database")
    assert row["decrypted"] is True
    decrypted = Path(row["decrypted_realm"]).read_bytes()
    assert decrypted == plain[:len(decrypted)]
    assert row["semantic_rows"]

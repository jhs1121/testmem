from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
from pathlib import Path

try:
    from pyasn1.codec.der import decoder
except ModuleNotFoundError:  # caller environment controls optional dependency
    decoder = None  # type: ignore
from Crypto.Cipher import AES, DES3
from Crypto.Util.Padding import unpad
from hashlib import pbkdf2_hmac, sha1

CKA_ID = bytes.fromhex("f8000000000000000000000000000001")
OID_DES_EDE3_CBC = "1.2.840.113549.3.7"
OID_AES256_CBC = "2.16.840.1.101.3.4.1.42"
OID_AES128_CBC = "2.16.840.1.101.3.4.1.2"


def asn(data: bytes):
    obj, _ = decoder.decode(data)
    return obj


def decrypt_pbes2(data: bytes, master_password: bytes, global_salt: bytes) -> tuple[bytes, dict]:
    item = asn(data)
    algorithm = str(item[0][0])
    if algorithm != "1.2.840.113549.1.5.13":
        raise ValueError(f"unsupported NSS PBE algorithm {algorithm}; only PBES2/PBKDF2-HMAC-SHA256 key4.db is currently supported")
    kdf = item[0][1][0]
    if str(kdf[0]) != "1.2.840.113549.1.5.12":
        raise ValueError("NSS key derivation is not PBKDF2")
    salt = kdf[1][0].asOctets()
    iterations = int(kdf[1][1])
    key_length = int(kdf[1][2])
    prf_oid = str(kdf[1][3][0]) if len(kdf[1]) > 3 and len(kdf[1][3]) else ""
    if prf_oid not in {"", "1.2.840.113549.2.9"}:
        raise ValueError(f"unsupported PBKDF2 PRF {prf_oid}")
    cipher_oid = str(item[0][1][1][0])
    if cipher_oid != OID_AES256_CBC:
        raise ValueError(f"unsupported NSS key encryption cipher {cipher_oid}")
    # NSS stores only 14 bytes of the IV as an OCTET STRING; the DER tag/len
    # bytes are intentionally part of the AES CBC IV.
    iv = b"\x04\x0e" + item[0][1][1][1].asOctets()
    ciphertext = item[1].asOctets()
    password_key = sha1(global_salt + master_password).digest()
    key = pbkdf2_hmac("sha256", password_key, salt, iterations, dklen=key_length)
    plaintext = AES.new(key, AES.MODE_CBC, iv).decrypt(ciphertext)
    return plaintext, {
        "algorithm": "PBES2/PBKDF2-HMAC-SHA256/AES-256-CBC",
        "iterations": iterations,
        "key_length": key_length,
        "salt_sha256": hashlib.sha256(salt).hexdigest(),
    }


def unpad_possible(data: bytes, block_size: int) -> bytes:
    try:
        return unpad(data, block_size)
    except ValueError:
        return data


def firefox_master_key(profile: Path, master_password: bytes) -> tuple[bytes, dict]:
    key4 = profile / "key4.db"
    if not key4.is_file():
        raise SystemExit(f"key4.db not found in {profile}")
    conn = sqlite3.connect(f"file:{key4}?mode=ro", uri=True)
    try:
        row = conn.execute("SELECT item1,item2 FROM metadata WHERE id='password'").fetchone()
        if not row:
            raise SystemExit("key4.db does not contain metadata password-check row")
        global_salt, password_check = row
        check_plain, metadata = decrypt_pbes2(bytes(password_check), master_password, bytes(global_salt))
        if check_plain != b"password-check\x02\x02":
            raise SystemExit("master password verification failed (or profile uses unsupported legacy PBE)")
        private_rows = conn.execute("SELECT a11,a102 FROM nssPrivate WHERE a11 IS NOT NULL").fetchall()
    finally:
        conn.close()
    selected = None
    for a11, a102 in private_rows:
        if bytes(a102 or b"") == CKA_ID or selected is None:
            selected = bytes(a11)
            if bytes(a102 or b"") == CKA_ID:
                break
    if selected is None:
        raise SystemExit("key4.db nssPrivate does not contain a decryptable private key")
    padded_key, key_metadata = decrypt_pbes2(selected, master_password, bytes(global_salt))
    # NSS CBC plaintext is PKCS#7 padded. Legacy logins use a 24-byte 3DES key;
    # newer AES logins use a 32-byte key. Try both relevant block sizes.
    key_candidates = []
    for block in (8, 16):
        candidate = unpad_possible(padded_key, block)
        if candidate not in key_candidates:
            key_candidates.append(candidate)
    key = next((candidate for candidate in key_candidates if len(candidate) in {24, 32}), key_candidates[0])
    return key, {"password_check_verified": True, **metadata, "master_key_length": len(key), "master_key_sha256": hashlib.sha256(key).hexdigest()}


def decode_login_blob(encoded: str) -> tuple[str, bytes, bytes, str]:
    item = asn(base64.b64decode(encoded))
    key_id = item[0].asOctets().hex()
    cipher_oid = str(item[1][0])
    iv = item[1][1].asOctets()
    ciphertext = item[2].asOctets()
    return key_id, iv, ciphertext, cipher_oid


def decrypt_login_value(encoded: str, master_key: bytes) -> tuple[str, str]:
    key_id, iv, ciphertext, cipher_oid = decode_login_blob(encoded)
    if cipher_oid == OID_DES_EDE3_CBC:
        plaintext = DES3.new(master_key[:24], DES3.MODE_CBC, iv).decrypt(ciphertext)
        plaintext = unpad_possible(plaintext, 8)
    elif cipher_oid in {OID_AES256_CBC, OID_AES128_CBC}:
        plaintext = AES.new(master_key[:32], AES.MODE_CBC, iv).decrypt(ciphertext)
        plaintext = unpad_possible(plaintext, 16)
    else:
        raise ValueError(f"unsupported login cipher {cipher_oid}")
    return plaintext.decode("utf-8", "replace"), cipher_oid


def decrypt_profile(profile: Path, master_password: bytes) -> dict:
    logins_path = profile / "logins.json"
    if not logins_path.is_file():
        raise SystemExit(f"logins.json not found in {profile}")
    key, key_metadata = firefox_master_key(profile, master_password)
    data = json.loads(logins_path.read_text(encoding="utf-8", errors="replace"))
    rows = []
    errors = []
    for login in data.get("logins") or []:
        row = {
            "hostname": login.get("hostname", ""),
            "time_created_ms": login.get("timeCreated", ""),
            "time_last_used_ms": login.get("timeLastUsed", ""),
            "times_used": login.get("timesUsed", ""),
        }
        try:
            username, username_oid = decrypt_login_value(login.get("encryptedUsername", ""), key)
            password, password_oid = decrypt_login_value(login.get("encryptedPassword", ""), key)
            row.update({
                "username": username,
                "password": password,
                "username_cipher": username_oid,
                "password_cipher": password_oid,
                "password_sha256": hashlib.sha256(password.encode()).hexdigest(),
                "password_length": len(password),
            })
        except Exception as exc:
            row["error"] = str(exc)[:300]
            errors.append({"hostname": row["hostname"], "error": row["error"]})
        rows.append(row)
    return {
        "profile": str(profile),
        "key_metadata": key_metadata,
        "credential_count": len(rows),
        "decrypted_count": sum(1 for row in rows if "password" in row),
        "credentials": rows,
        "errors": errors,
    }



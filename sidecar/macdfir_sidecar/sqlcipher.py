from __future__ import annotations

import hashlib
import hmac
import math
import os
import sqlite3
import struct
from pathlib import Path
from typing import Any

try:
    from Crypto.Cipher import AES
except ImportError:  # optional in the dependency-free core sidecar
    AES = None

# Pure-Python SQLCipher page decryption adapted from the public iLEAPP
# sqlcipher_decrypt.py helper. Keeping it in the sidecar avoids a native
# SQLCipher dependency in the desktop application.
IV_LENGTH = 16
FAST_KDF_ITER = 2
HMAC_LENGTHS = {"sha1": 20, "sha256": 32, "sha512": 64}
WAL_HEADER_SIZE = 32
WAL_FRAME_HEADER_SIZE = 24
WAL_MAGIC = (0x377F0682, 0x377F0683)
SQLITE_MAGIC = b"SQLite format 3\x00"


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    return -sum((count / total) * math.log2(count / total) for count in counts if count)


def is_probable_sqlcipher(path: Path) -> tuple[bool, dict[str, Any]]:
    try:
        if not path.is_file() or path.stat().st_size < 512 or path.suffix.lower() not in {".db", ".sqlite", ".sqlite3", ".db3", ".sqlitedb", ".storedata"}:
            return False, {}
        with path.open("rb") as handle:
            sample = handle.read(min(path.stat().st_size, 4096))
    except OSError:
        return False, {}
    if sample.startswith(SQLITE_MAGIC):
        return False, {"plaintext_sqlite": True}
    value = entropy(sample)
    probable = value >= 7.45 and len(sample) >= 512
    return probable, {
        "first_page_entropy": round(value, 4),
        "size_bytes": path.stat().st_size,
        "plaintext_header_missing": True,
        "detection": "sqlite-extension file with high-entropy first page and no SQLite magic",
    }


def reserve_size(hmac_length: int) -> int:
    return ((IV_LENGTH + hmac_length + 15) // 16) * 16


def plausible_sqlite_header(page: bytes) -> bool:
    """Structural validation for legacy SQLCipher pages that have no HMAC."""
    if len(page) < 100:
        return False
    declared_size = int.from_bytes(page[16:18], "big")
    declared_size = 1 if declared_size == 1 else declared_size
    return (
        512 <= declared_size <= 65536
        and declared_size & (declared_size - 1) == 0
        and page[18] in {1, 2}
        and page[19] in {1, 2}
        and page[20] == 0
        and page[21:24] == b"\x40\x20\x20"
    )


def decrypt_page(page: bytes, page_number: int, encryption_key: bytes, hmac_key: bytes, digest, hmac_length: int, reserve: int, page_size: int, plaintext_header_size: int = 0, use_hmac: bool = True) -> tuple[bytes, bool]:
    body_start = (plaintext_header_size or 16) if page_number == 1 else 0
    body_end = page_size - reserve
    iv = page[body_end:body_end + IV_LENGTH]
    body = AES.new(encryption_key, AES.MODE_CBC, iv).decrypt(page[body_start:body_end])
    if page_number == 1:
        body = (page[:plaintext_header_size] if plaintext_header_size else SQLITE_MAGIC) + body
    if not use_hmac:
        return body + b"\x00" * reserve, page_number == 1 and plausible_sqlite_header(body)
    stored_hmac = page[body_end + IV_LENGTH:body_end + IV_LENGTH + hmac_length]
    calculated = hmac.new(hmac_key, page[body_start:body_end + IV_LENGTH] + page_number.to_bytes(4, "little"), digest).digest()
    return body + b"\x00" * reserve, hmac.compare_digest(calculated, stored_hmac)



def decrypt_wal_page(page: bytes, page_number: int, encryption_key: bytes, hmac_key: bytes, digest, hmac_length: int, reserve: int, page_size: int, plaintext_header_size: int = 0, use_hmac: bool = True) -> tuple[bytes, bool]:
    """Decrypt a SQLCipher WAL frame.

    Main-database page 1 always skips the 16-byte salt prefix, but WAL frames
    vary by SQLCipher version: some encrypt the full logical page including the
    SQLite header, others retain the main-database salt-prefix layout. Try both
    and use HMAC plus the SQLite magic as the authenticator.
    """
    body_end = page_size - reserve
    iv = page[body_end:body_end + IV_LENGTH]
    skips = (0, (plaintext_header_size or 16)) if page_number == 1 else (0,)
    for body_start in skips:
        body = AES.new(encryption_key, AES.MODE_CBC, iv).decrypt(page[body_start:body_end])
        if page_number == 1:
            if body_start == 0:
                if not body.startswith(SQLITE_MAGIC):
                    continue
                logical = body
            else:
                logical = (page[:plaintext_header_size] if plaintext_header_size else SQLITE_MAGIC) + body
        else:
            logical = body
        if not use_hmac:
            return logical + b"\x00" * reserve, page_number != 1 or plausible_sqlite_header(logical)
        stored_hmac = page[body_end + IV_LENGTH:body_end + IV_LENGTH + hmac_length]
        calculated = hmac.new(hmac_key, page[body_start:body_end + IV_LENGTH] + page_number.to_bytes(4, "little"), digest).digest()
        if hmac.compare_digest(calculated, stored_hmac):
            return logical + b"\x00" * reserve, True
    return b"\x00" * page_size, False


def wal_pages(wal_path: str, page_size: int) -> tuple[dict[int, bytes], int]:
    try:
        wal = Path(wal_path).read_bytes()
    except OSError:
        return {}, 0
    if len(wal) < WAL_HEADER_SIZE or struct.unpack(">I", wal[0:4])[0] not in WAL_MAGIC:
        return {}, 0
    header_salts = wal[16:24]
    frame_size = WAL_FRAME_HEADER_SIZE + page_size
    latest: dict[int, bytes] = {}
    committed: dict[int, bytes] = {}
    database_pages = 0
    for index in range((len(wal) - WAL_HEADER_SIZE) // frame_size):
        offset = WAL_HEADER_SIZE + index * frame_size
        frame_header = wal[offset:offset + WAL_FRAME_HEADER_SIZE]
        if frame_header[8:16] != header_salts:
            continue
        page_number = struct.unpack(">I", frame_header[0:4])[0]
        commit_size = struct.unpack(">I", frame_header[4:8])[0]
        latest[page_number] = wal[offset + WAL_FRAME_HEADER_SIZE:offset + frame_size]
        if commit_size:
            committed = dict(latest)
            database_pages = commit_size
    return committed, database_pages


def probe_sqlcipher_first_page(encrypted_path: Path, passphrase: str, page_size: int = 4096, input_offset: int = 0, kdf_iterations: int = 256000, hmac_algorithm: str = "sha512", kdf_algorithm: str = "sha512", raw_key: bool = False, plaintext_header_size: int = 0, external_salt: bytes | None = None, use_hmac: bool = True) -> tuple[bool, str]:
    """Cheaply reject wrong SQLCipher keys/profiles before decrypting every page."""
    if AES is None:
        return False, "pycryptodome unavailable"
    try:
        with encrypted_path.open("rb") as handle:
            handle.seek(input_offset)
            page = handle.read(page_size)
        if len(page) < page_size:
            return False, "short first page"
        hmac_length = HMAC_LENGTHS[hmac_algorithm] if use_hmac else 0
        reserve = reserve_size(hmac_length) if use_hmac else IV_LENGTH
        salt = external_salt if external_salt else page[:16]
        if raw_key:
            encryption_key = passphrase if isinstance(passphrase, (bytes, bytearray)) else bytes.fromhex(passphrase)
        else:
            secret_bytes = passphrase if isinstance(passphrase, (bytes, bytearray)) else passphrase.encode()
            encryption_key = hashlib.pbkdf2_hmac(kdf_algorithm, bytes(secret_bytes), salt, kdf_iterations, 32)
        hmac_key = hashlib.pbkdf2_hmac(kdf_algorithm, encryption_key, bytes(byte ^ 0x3A for byte in salt), FAST_KDF_ITER, 32)
        digest = getattr(hashlib, hmac_algorithm)
        _body, page_ok = decrypt_page(page, 1, encryption_key, hmac_key, digest, hmac_length, reserve, page_size, plaintext_header_size, use_hmac=use_hmac)
        if use_hmac:
            return bool(page_ok), "first-page HMAC verified" if page_ok else "first-page HMAC mismatch"
        return bool(page_ok), "first-page structural SQLite validation passed (legacy no-HMAC)" if page_ok else "first-page structural SQLite validation failed (legacy no-HMAC)"
    except Exception as exc:
        return False, str(exc)[:300]


def decrypt_sqlcipher_db(encrypted_path: str, passphrase: str, output_path: str, page_size: int = 4096, input_offset: int = 0, kdf_iterations: int = 256000, hmac_algorithm: str = "sha512", kdf_algorithm: str = "sha512", raw_key: bool = False, apply_wal: bool = True, plaintext_header_size: int = 0, external_salt: bytes | None = None, use_hmac: bool = True) -> tuple[int, int]:
    if AES is None:
        raise RuntimeError("SQLCipher 解密需要 pycryptodome；请安装 Windows Artifact Parsers 或使用完整核心环境")
    hmac_length = HMAC_LENGTHS[hmac_algorithm] if use_hmac else 0
    reserve = reserve_size(hmac_length) if use_hmac else IV_LENGTH
    raw = Path(encrypted_path).read_bytes()[input_offset:]
    if len(raw) < page_size:
        return 0, 0
    salt = external_salt if external_salt else raw[:16]
    if raw_key:
        encryption_key = passphrase if isinstance(passphrase, (bytes, bytearray)) else bytes.fromhex(passphrase)
    else:
        secret_bytes = passphrase if isinstance(passphrase, (bytes, bytearray)) else passphrase.encode()
        encryption_key = hashlib.pbkdf2_hmac(kdf_algorithm, bytes(secret_bytes), salt, kdf_iterations, 32)
    hmac_key = hashlib.pbkdf2_hmac(kdf_algorithm, encryption_key, bytes(byte ^ 0x3A for byte in salt), FAST_KDF_ITER, 32)
    digest = getattr(hashlib, hmac_algorithm)
    pages: list[bytes] = []
    decrypted_pages = verified = 0
    for page_index in range(len(raw) // page_size):
        body, page_ok = decrypt_page(raw[page_index * page_size:(page_index + 1) * page_size], page_index + 1, encryption_key, hmac_key, digest, hmac_length, reserve, page_size, plaintext_header_size, use_hmac=use_hmac)
        pages.append(body)
        decrypted_pages += 1
        verified += page_ok
    if apply_wal:
        frames, database_pages = wal_pages(str(encrypted_path) + "-wal", page_size)
        for page_number, encrypted_page in sorted(frames.items()):
            body, page_ok = decrypt_wal_page(encrypted_page, page_number, encryption_key, hmac_key, digest, hmac_length, reserve, page_size, plaintext_header_size, use_hmac=use_hmac)
            while len(pages) < page_number:
                pages.append(b"\x00" * page_size)
            pages[page_number - 1] = body
            decrypted_pages += 1
            verified += page_ok
        if database_pages:
            pages = pages[:database_pages]
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    Path(output_path).write_bytes(b"".join(pages))
    return decrypted_pages, verified


def sqlite_output_valid(path: Path) -> tuple[bool, int, str]:
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        count = int(conn.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table'").fetchone()[0])
        conn.close()
        return count > 0, count, ""
    except Exception as exc:
        return False, 0, str(exc)[:300]


def sqlcipher_passphrase_candidates(password: str) -> list[tuple[str, str]]:
    """Return (passphrase, derivation) candidates.

    Android WeChat EnMicroMsg.db classically uses the first seven lowercase hex
    characters of MD5(IMEI + UIN). Accept convenient "imei:uin" input while
    still trying the literal password first.
    """
    candidates = [(password, "literal")]
    compact = re_compact = "".join(char for char in password if char.isdigit())
    if ":" in password or "," in password or "+" in password:
        parts = [part.strip() for part in re_split_separators(password) if part.strip()]
        if len(parts) >= 2:
            compact = parts[0] + parts[1]
    if compact.isdigit() and 8 <= len(compact) <= 40:
        digest = hashlib.md5(compact.encode()).hexdigest()
        candidates.extend([
            (digest[:7], "wechat-md5-imei-uin-first7"),
            (digest[:7].upper(), "wechat-md5-imei-uin-first7-upper"),
            (digest, "md5-imei-uin-full"),
        ])
    output = []
    seen = set()
    for value, derivation in candidates:
        if value and value not in seen:
            seen.add(value)
            output.append((value, derivation))
    return output


def re_split_separators(value: str) -> list[str]:
    import re
    return re.split(r"[:,+\s]+", value)


def sqlcipher_profile_candidates(passphrase: str, raw_key_hex: str | None = None) -> list[dict[str, Any]]:
    profiles = [
        # Cheaper historical profiles first: wrong SQLCipher-4 passphrases cost
        # hundreds of thousands of PBKDF2 rounds each, which makes multi-candidate
        # mobile key recovery impractical if tried before authenticated legacy profiles.
        {"name": "sqlcipher2", "kdf_iterations": 4000, "hmac_algorithm": "sha1", "kdf_algorithm": "sha1"},
        {"name": "android-wechat-legacy-no-hmac", "kdf_iterations": 4000, "hmac_algorithm": "sha1", "kdf_algorithm": "sha1", "use_hmac": False},
        {"name": "sqlcipher3", "kdf_iterations": 64000, "hmac_algorithm": "sha1", "kdf_algorithm": "sha1"},
        {"name": "sqlcipher4-default", "kdf_iterations": 256000, "hmac_algorithm": "sha512", "kdf_algorithm": "sha512"},
        {"name": "sqlcipher4-sha256", "kdf_iterations": 256000, "hmac_algorithm": "sha256", "kdf_algorithm": "sha256"},
        {"name": "raw-key-no-kdf-sha1", "kdf_iterations": 1, "hmac_algorithm": "sha1", "kdf_algorithm": "sha1", "raw_key": bool(raw_key_hex)},
    ]
    if raw_key_hex:
        for profile in profiles:
            profile["raw_key"] = True
            profile["passphrase"] = raw_key_hex
            if len(raw_key_hex) == 96:
                profile["raw_key"] = True
                profile["passphrase"] = raw_key_hex[:64]
                profile["external_salt"] = bytes.fromhex(raw_key_hex[64:])
                profile["plaintext_header_size"] = 32
                profile["name"] += "-signal-ios"
    else:
        for profile in profiles:
            profile["passphrase"] = passphrase
            profile["raw_key"] = False
    expanded = []
    for profile in profiles:
        for page_size in ([4096, 1024] if profile.get("raw_key") else [4096, 1024]):
            item = dict(profile)
            item["page_size"] = page_size
            item["name"] = f"{profile['name']}-p{page_size}"
            expanded.append(item)
    return expanded


def decrypt_sqlcipher_auto(encrypted_path: Path, output_dir: Path, passphrase: str | bytes = "", raw_key_hex: str = "", profile_filter: set[str] | None = None) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    attempts = []
    passphrase_candidates = [("", "raw-key")] if raw_key_hex else ([(bytes(passphrase), "literal-binary")] if isinstance(passphrase, (bytes, bytearray)) else sqlcipher_passphrase_candidates(passphrase))
    for passphrase_value, derivation in passphrase_candidates:
        for profile in sqlcipher_profile_candidates(passphrase_value, raw_key_hex or None):
            if profile_filter and profile["name"] not in profile_filter:
                continue
            output = output_dir / f"{encrypted_path.name}.{profile['name']}.sqlite"
            kwargs = {key: profile[key] for key in ["page_size", "kdf_iterations", "hmac_algorithm", "kdf_algorithm", "raw_key", "plaintext_header_size", "external_salt", "use_hmac"] if key in profile}
            try:
                probe_ok, probe_error = probe_sqlcipher_first_page(encrypted_path, profile["passphrase"], **kwargs)
                if not probe_ok:
                    pages, verified, valid, table_count, error = 0, 0, False, 0, probe_error
                else:
                    pages, verified = decrypt_sqlcipher_db(str(encrypted_path), profile["passphrase"], str(output), **kwargs)
                    valid, table_count, error = sqlite_output_valid(output) if verified else (False, 0, "no page HMACs verified")
            except Exception as exc:
                pages, verified, valid, table_count, error = 0, 0, False, 0, str(exc)[:300]
            attempts.append({"profile": profile["name"], "passphrase_derivation": derivation, "pages": pages, "verified_hmac_pages": verified, "valid_sqlite": valid, "table_count": table_count, "error": error, "output_path": str(output) if verified else ""})
            # First-page HMAC verification is the cryptographic success signal.
            # A damaged/truncated database can still be malformed to sqlite3 even
            # when the key is correct; preserve that decrypted intermediate rather
            # than discarding it merely because the schema cannot be read cleanly.
            if verified:
                return {"status": "decrypted", "selected": attempts[-1], "attempts": attempts}
    return {"status": "failed", "attempts": attempts, "error": "no SQLCipher profile produced an authenticated readable SQLite database"}


def run_sqlcipher_decrypt(case_path: str, evidence_id: int, password: str = "", raw_key: str = "", target_path: str = "", max_files: int = 20) -> dict[str, Any]:
    from .db import connect, get_case_id, utc_now
    from .evidence import get_evidence
    from .jobs import create_job, update_job
    import json

    if not password and not raw_key:
        raise ValueError("需要 SQLCipher passphrase 或 raw key/key spec")
    evidence = get_evidence(case_path, evidence_id)
    target = Path(target_path).expanduser().resolve() if target_path else Path(str(evidence.get("path") or "")).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "sqlcipher:decrypt", evidence_id)
    output_dir = Path(case_path).expanduser().resolve() / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=10, message="定位 SQLCipher 加密数据库")
    candidates: list[Path] = []
    if target.is_file():
        candidates = [target]
    elif target.is_dir():
        for path in sorted(target.rglob("*")):
            if len(candidates) >= max_files:
                break
            if path.is_file():
                probable, _ = is_probable_sqlcipher(path)
                if probable:
                    candidates.append(path)
    rows: list[dict[str, Any]] = []
    decrypted = 0
    try:
        for index, path in enumerate(candidates, 1):
            if len(rows) >= max_files:
                break
            relative = path.name if target.is_file() else path.relative_to(target).as_posix()
            update_job(conn, job_id, status="running", progress=min(90, 10 + index * 70 // max(1, len(candidates))), message=f"解密 {relative}")
            result = decrypt_sqlcipher_auto(path, output_dir / "decrypted", passphrase=password, raw_key_hex=raw_key)
            row = {
                "record_type": "sqlcipher_decrypt_result",
                "database": relative,
                "status": result.get("status"),
                "attempt_count": len(result.get("attempts") or []),
                "selected_profile": ((result.get("selected") or {}).get("profile") or ""),
                "verified_hmac_pages": ((result.get("selected") or {}).get("verified_hmac_pages") or 0),
                "table_count": ((result.get("selected") or {}).get("table_count") or 0),
                "plaintext_output_path": ((result.get("selected") or {}).get("output_path") or ""),
                "error": result.get("error") or "",
                "attempts": [{key: value for key, value in attempt.items() if key != "output_path"} for attempt in result.get("attempts") or []],
            }
            rows.append(row)
            if result.get("status") == "decrypted":
                decrypted += 1
        rows_path = output_dir / "rows.jsonl"
        with rows_path.open("w", encoding="utf-8") as handle:
            for row in rows:
                handle.write(json.dumps(row, ensure_ascii=False) + "\n")
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (case_id, evidence_id, job_id, "sqlcipher_decrypt", "macdfir-sqlcipher", "SQLCipher Decryption", len(rows), str(rows_path), utc_now(), json.dumps({"candidates": len(candidates), "decrypted": decrypted}, ensure_ascii=False)),
        )
        conn.commit()
        result = {"artifact_id": int(cur.lastrowid), "row_count": len(rows), "candidates": len(candidates), "decrypted": decrypted}
        status = "completed" if rows else "failed"
        message = f"完成，{decrypted}/{len(candidates)} 个数据库解密成功" if rows else "未发现 SQLCipher 加密数据库"
        update_job(conn, job_id, status=status, progress=100, message=message, result=result, error="" if rows else message)
        return {"job_id": job_id, "status": status, **result}
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="SQLCipher 解密失败", error=str(exc)[-1000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-1000:]}

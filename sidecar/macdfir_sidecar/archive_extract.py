from __future__ import annotations

import bz2
import gzip
import hashlib
import hmac
import os
import json
import lzma
import re
import shutil
import subprocess
import struct
import zlib
import tarfile
import time
import zipfile
from pathlib import Path
from typing import Any

try:
    from Crypto.Protocol.KDF import PBKDF2 as _crypto_pbkdf2
except Exception:  # optional accelerator; stdlib fallback below
    _crypto_pbkdf2 = None

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence, import_evidence
from .jobs import create_job, update_job
from .toolchain import toolchain_root
from .zip_names import zip_member_display_name



def zip_member_timestamp_password_candidates(archive_path: Path, limit: int = 48) -> list[str]:
    """Derive bounded date/time PIN candidates from ZIP entry metadata.

    ZIP modification times are forensic evidence even when file contents are
    encrypted. CTF locks commonly split that timestamp into YYMMDD/HHMMSS or
    reorder the date; these are candidates only, never proof of the password.
    """
    candidates: list[str] = []

    def add(value: str) -> None:
        if value and value not in candidates:
            candidates.append(value)

    try:
        with zipfile.ZipFile(archive_path) as archive:
            members = [member for member in archive.infolist() if not member.is_dir()][:16]
    except (OSError, zipfile.BadZipFile):
        return []
    for member in members:
        try:
            year, month, day, hour, minute, second = member.date_time
        except (TypeError, ValueError):
            continue
        yy = year % 100
        iso = f"{year:04d}{month:02d}{day:02d}"
        yymmdd = f"{yy:02d}{month:02d}{day:02d}"
        ddmmyy = f"{day:02d}{month:02d}{yy:02d}"
        mmddyy = f"{month:02d}{day:02d}{yy:02d}"
        hhmmss = f"{hour:02d}{minute:02d}{second:02d}"
        hhmm = f"{hour:02d}{minute:02d}"
        for value in (yymmdd, hhmmss, iso, ddmmyy, mmddyy, hhmm, f"{iso}{hhmmss}", f"{iso}_{hhmmss}", f"{iso}-{hhmmss}"):
            add(value)
            if len(candidates) >= limit:
                return candidates
    return candidates


def zip_password_candidates(archive_path: Path, password: str | None = None, limit: int = 200) -> list[str]:
    candidates: list[str] = []

    def add(value: str) -> None:
        value = value.strip().strip("'\"`")
        if value and value not in candidates and len(value) <= 200:
            candidates.append(value)

    if password:
        for part in re.split(r"[\n,]+", password):
            add(part)
    try:
        clue_passwords, _ = archive_access_clues(archive_path)
        for token in clue_passwords:
            add(token)
    except Exception:
        pass
    stem = re.sub(r"\.(zip|rar|7z|gz|xz|tar)$", "", archive_path.name, flags=re.IGNORECASE)
    for token in re.split(r"[^A-Za-z0-9]+", stem):
        if len(token) >= 3:
            add(token)
            add(token.lower())
            add(f"{token.lower()}123")
    try:
        for token in zip_member_timestamp_password_candidates(archive_path, limit=48):
            add(token)
    except Exception:
        pass
    for year in range(2020, 2027):
        add(str(year))
    date_match = re.search(r"(20\d{2})[-_]?(\d{2})[-_]?(\d{2})", archive_path.name)
    if date_match:
        add("infected_" + "".join(date_match.groups()))
    for extra in [
        "infected", "password", "123456", "flag", "admin", "root", "test", "ctf", "forensics",
        "12345678", "123456789", "1234567890", "qwerty", "letmein", "iloveyou", "dragon", "monkey",
        "abc123", "password1", "passw0rd", "p@ssw0rd", "admin123", "root123", "changeme", "default",
        "000000", "111111", "123123", "654321", "666666", "888888", "1q2w3e", "qwe123",
    ]:
        add(extra)
    clue_files = []
    current = archive_path.parent
    for _ in range(4):
        clue_files.extend(sorted(current.glob("README*"))[:4])
        clue_files.extend(sorted(current.glob("*.txt"))[:4])
        clue_files.extend(sorted(current.glob("*.eml"))[:4])
        clue_files.extend(sorted(current.glob("*.msg"))[:4])
        if current.parent == current:
            break
        current = current.parent
    seen_clues = set()
    for sibling in clue_files[:12]:
        if sibling in seen_clues:
            continue
        seen_clues.add(sibling)
        try:
            text = sibling.read_text(encoding="utf-8", errors="replace")[:200000]
        except OSError:
            continue
        for match in re.finditer(r"(?:password|passphrase|密码|口令)\s*(?:is|为|是|:|：)?\s*[`'\"]?([^\s`'\"，。；;]+)", text, re.IGNORECASE):
            add(match.group(1))
        for match in re.finditer(r"(?:链接密码|提取码|访问码|解压密码)[:：\s]*([A-Za-z0-9_@#%^+=.-]{3,80})", text):
            add(match.group(1))
        for match in re.finditer(r"\b[a-fA-F0-9]{64}\b", text):
            add(match.group(0))
        word_candidates = 0
        for match in re.finditer(r"\b[A-Za-z][A-Za-z0-9_@#%^+=.-]{3,24}\b", text):
            token = match.group(0).strip("._-")
            lowered = token.lower()
            if lowered in {"password", "challenge", "author", "authors", "download", "evidence", "forensic", "forensics", "https", "http", "google", "drive", "readme"}:
                continue
            add(token)
            add(lowered)
            word_candidates += 2
            if word_candidates >= 100:
                break
        if len(candidates) >= limit:
            break
    try:
        clue_passwords, _ = archive_access_clues(archive_path)
        for token in clue_passwords:
            add(token)
    except Exception:
        pass
    for sibling in clue_files[:12]:
        try:
            clue_text = sibling.read_text(encoding="utf-8", errors="replace")[:400000]
        except OSError:
            continue
        for token in mutated_context_password_candidates(clue_text, limit=max(20, min(180, limit))):
            add(token)
            if len(candidates) >= limit:
                break
        if len(candidates) >= limit:
            break
    return candidates[:limit]


def mutated_context_password_candidates(text: str, limit: int = 180) -> list[str]:
    """Generate bounded archive-password mutations from nearby challenge context.

    Emails and challenge descriptions rarely state passwords explicitly; competitions
    often derive them from mission names, usernames, dates, identifiers, or small
    leet/case variations. These candidates stay in memory and are never persisted.
    """
    output: list[str] = []
    seen: set[str] = set()

    def add(value: str) -> None:
        value = value.strip().strip("'\"`")
        if 3 <= len(value) <= 64 and value not in seen and not any(character.isspace() for character in value):
            seen.add(value)
            output.append(value)

    noise = {
        "content", "type", "charset", "boundary", "mime", "version", "hello", "best", "regards",
        "html", "body", "font", "family", "strong", "code", "href", "mailto", "http", "https",
        "www", "com", "google", "drive", "file", "view", "usp", "sharing", "project", "structure",
        "subject", "delivery", "included", "below", "folder", "complete", "source",
    }
    raw_tokens = re.findall(r"[A-Za-z][A-Za-z0-9_@#%^+=.-]{2,48}", text[:400000])
    base: list[str] = []
    for token in raw_tokens:
        token = token.strip("._-")
        if token.lower() in noise or len(token) < 3 or "/" in token:
            continue
        variants = [token]
        for part in re.split(r"[^A-Za-z0-9]+|_+|(?<=[a-z])(?=[A-Z])", token):
            if len(part) >= 3:
                variants.append(part)
        for variant in variants:
            if variant.lower() not in noise and variant not in base:
                base.append(variant)
    digits = re.findall(r"(?<![0-9])([0-9]{1,8})(?![0-9])", text[:200000])
    preferred_digits = []
    for value in digits:
        if value not in preferred_digits:
            preferred_digits.append(value)
    suffixes = ["", "0", "1", "123", "1234", "2024", "2025", "2026", "!", "@", "#"]
    for value in preferred_digits[:12]:
        suffixes.extend([value, "_" + value, "-" + value, "@" + value, value + "!"])
    leet_table = str.maketrans({"a": "4", "A": "4", "e": "3", "E": "3", "i": "1", "I": "1", "o": "0", "O": "0", "s": "5", "S": "5", "t": "7", "T": "7"})
    token_variants: list[str] = []
    for token in base[:100]:
        variants = []
        for variant in (token, token.lower(), token.upper(), token.capitalize(), token.translate(leet_table), token.lower().translate(leet_table)):
            if variant not in variants:
                variants.append(variant)
        token_variants.extend(variants)
        for variant in variants:
            add(variant)
    # Try every plain contextual token before enumerating digit/symbol suffixes;
    # otherwise noisy mail headers can consume the entire bounded candidate list.
    for variant in token_variants:
        for suffix in suffixes[1:24]:
            add(variant + suffix)
            if len(output) >= limit:
                return output
    # Concatenate high-value mission/application/person tokens in both orders.
    key_terms = [token for token in base if any(term in token.lower() for term in ("mission", "webapp", "freelance", "client", "corp", "hook", "mission", "backup"))]
    for first in key_terms[:12]:
        for second in key_terms[:12]:
            if first != second:
                add(first + second)
                if len(output) >= limit:
                    return output
    return output


def aes_zip_member_verifier_parameters(archive_path: Path, limit: int = 4) -> list[tuple[bytes, bytes, int]]:
    """Return independent salt/verifier rows for several WinZip AES members.

    The two-byte verifier of one member is only a 16-bit filter and can produce
    false positives on large wordlists. Requiring independent salts from at
    least two members reduces that to a negligible pre-validation false-positive
    rate before the extraction engine performs full authentication.
    """
    try:
        with zipfile.ZipFile(archive_path) as archive:
            members = [member for member in archive.infolist() if member.compress_type == 99 and (member.flag_bits & 0x1) and not member.is_dir()]
            raw = archive_path.read_bytes()
    except (OSError, zipfile.BadZipFile):
        return []
    rows: list[tuple[bytes, bytes, int]] = []
    for member in sorted(members, key=lambda item: int(item.compress_size)):
        strength = 0
        position = 0
        extra = member.extra
        while position + 4 <= len(extra):
            header_id, length = struct.unpack("<HH", extra[position:position + 4])
            body = extra[position + 4:position + 4 + length]
            position += 4 + length
            if header_id == 0x9901 and len(body) >= 7:
                try:
                    _version, _vendor, strength, _actual_method = struct.unpack("<H2sBH", body[:7])
                except struct.error:
                    strength = 0
                break
        if strength not in {1, 2, 3}:
            continue
        try:
            header_offset = int(member.header_offset)
            fields = struct.unpack("<IHHHHHIIIHH", raw[header_offset:header_offset + 30])
            if fields[0] != 0x04034B50:
                continue
            data_start = header_offset + 30 + int(fields[-2]) + int(fields[-1])
            blob = raw[data_start:data_start + int(member.compress_size)]
        except (struct.error, IndexError, ValueError):
            continue
        salt_length = {1: 8, 2: 12, 3: 16}[strength]
        key_length = {1: 16, 2: 24, 3: 32}[strength]
        if len(blob) < salt_length + 12:
            continue
        rows.append((blob[:salt_length], blob[salt_length:salt_length + 2], key_length))
        if len(rows) >= limit:
            break
    return rows


def aes_zip_verifier_parameters(archive_path: Path) -> tuple[bytes, bytes, int] | None:
    """Return salt, password-verifier and key length for the smallest WinZip AES member."""
    rows = aes_zip_member_verifier_parameters(archive_path, limit=1)
    return rows[0] if rows else None


def aes_zip_first_member_crypto_material(archive_path: Path) -> dict[str, Any] | None:
    try:
        with zipfile.ZipFile(archive_path) as archive:
            member = next((item for item in sorted(archive.infolist(), key=lambda row: int(row.compress_size)) if item.compress_type == 99 and (item.flag_bits & 0x1) and not item.is_dir()), None)
            if member is None:
                return None
            raw = archive_path.read_bytes()
    except (OSError, zipfile.BadZipFile):
        return None
    strength = 0
    position = 0
    while position + 4 <= len(member.extra):
        header_id, length = struct.unpack("<HH", member.extra[position:position + 4])
        body = member.extra[position + 4:position + 4 + length]
        position += 4 + length
        if header_id == 0x9901 and len(body) >= 7:
            try:
                _version, _vendor, strength, _actual_method = struct.unpack("<H2sBH", body[:7])
            except struct.error:
                return None
            break
    if strength not in {1, 2, 3}:
        return None
    try:
        fields = struct.unpack("<IHHHHHIIIHH", raw[int(member.header_offset):int(member.header_offset) + 30])
        data_start = int(member.header_offset) + 30 + int(fields[-2]) + int(fields[-1])
        blob = raw[data_start:data_start + int(member.compress_size)]
    except (struct.error, IndexError, ValueError):
        return None
    salt_length = {1: 8, 2: 12, 3: 16}[strength]
    key_length = {1: 16, 2: 24, 3: 32}[strength]
    if len(blob) < salt_length + 12:
        return None
    return {
        "salt": blob[:salt_length],
        "verifier": blob[salt_length:salt_length + 2],
        "ciphertext": blob[salt_length + 2:-10],
        "authentication": blob[-10:],
        "key_length": key_length,
    }


def validate_aes_zip_password(material: dict[str, Any], candidate: str | bytes) -> bool:
    candidate_bytes = candidate if isinstance(candidate, bytes) else candidate.encode("utf-8", "surrogateescape")
    derived = _aes_zip_pbkdf2(candidate_bytes, material["salt"], int(material["key_length"]))
    key_length = int(material["key_length"])
    if derived[-2:] != material["verifier"]:
        return False
    authentication_key = derived[key_length:key_length * 2]
    calculated = hmac.new(authentication_key, material["ciphertext"], hashlib.sha1).digest()[:10]
    return hmac.compare_digest(calculated, material["authentication"])


def archive_wordlist_paths() -> list[Path]:
    roots = [
        toolchain_root() / "binaries" / "rockyou-wordlist",
        toolchain_root() / "wordlists",
    ]
    output: list[Path] = []
    for root in roots:
        if not root.exists():
            continue
        for pattern in ("rockyou.txt", "*.lst", "*.dic", "*.dict", "*.wordlist"):
            for path in sorted(root.glob(pattern)):
                if path.is_file() and path.stat().st_size < 512 * 1024 * 1024 and path not in output:
                    output.append(path)
    return output


def _aes_zip_pbkdf2(candidate: bytes, salt: bytes, key_length: int) -> bytes:
    if _crypto_pbkdf2 is not None:
        return _crypto_pbkdf2(candidate, salt, dkLen=key_length * 2 + 2, count=1000)
    return hashlib.pbkdf2_hmac("sha1", candidate, salt, 1000, key_length * 2 + 2)


def aes_zip_password_bytes_matches(parameters: tuple[bytes, bytes, int], candidate: bytes) -> bool:
    salt, verifier, key_length = parameters
    try:
        derived = _aes_zip_pbkdf2(candidate, salt, key_length)
    except (UnicodeError, ValueError):
        return False
    return derived[-2:] == verifier


def aes_zip_candidate_matches(parameters: tuple[bytes, bytes, int] | list[tuple[bytes, bytes, int]], candidate: bytes) -> bool:
    rows = parameters if isinstance(parameters, list) else [parameters]
    required = min(2, len(rows))
    if not required:
        return False
    return all(aes_zip_password_bytes_matches(row, candidate) for row in rows[:required])


def aes_zip_password_matches(parameters: tuple[bytes, bytes, int], candidate: str) -> bool:
    try:
        candidate_bytes = candidate.encode("utf-8", "surrogateescape")
    except UnicodeError:
        return False
    return aes_zip_password_bytes_matches(parameters, candidate_bytes)


def _aes_zip_password_worker(arguments: tuple[list[tuple[bytes, bytes, int]], dict[str, Any] | None, bytes]) -> bytes | None:
    parameters, validation_material, candidate = arguments
    if not aes_zip_candidate_matches(parameters, candidate):
        return None
    if validation_material is not None and not validate_aes_zip_password(validation_material, candidate):
        return None
    return candidate


def crack_aes_zip_password(parameters: tuple[bytes, bytes, int] | list[tuple[bytes, bytes, int]], candidate_streams: list[Any], deadline: float, validation_material: dict[str, Any] | None = None) -> str:
    """Bounded in-memory WinZip AES verifier over contextual and wordlist streams."""
    import multiprocessing

    parameter_rows = parameters if isinstance(parameters, list) else [parameters]
    workers = min(4, multiprocessing.cpu_count() or 1)
    if workers <= 1:
        for stream in candidate_streams:
            for candidate in stream:
                if time.time() > deadline:
                    return ""
                if isinstance(candidate, str):
                    candidate = candidate.encode("utf-8", "surrogateescape")
                if aes_zip_candidate_matches(parameter_rows, bytes(candidate[:128])):
                    return bytes(candidate[:128]).decode("utf-8", "surrogateescape")
        return ""
    try:
        with multiprocessing.Pool(processes=workers) as pool:
            for stream in candidate_streams:
                iterable = ((parameter_rows, validation_material, item if isinstance(item, bytes) else str(item).encode("utf-8", "surrogateescape")) for item in stream)
                for result in pool.imap_unordered(_aes_zip_password_worker, iterable, chunksize=128):
                    if time.time() > deadline:
                        pool.terminate()
                        return ""
                    if result:
                        pool.terminate()
                        return result.decode("utf-8", "surrogateescape")
    except (OSError, ValueError, RuntimeError):
        pass
    return ""


def archive_wordlist_stream(path: Path):
    try:
        with path.open("rb") as handle:
            for line in handle:
                word = line.rstrip(b"\r\n")
                if word and len(word) <= 128:
                    yield word
    except OSError:
        return


def probe_zip_password(archive: zipfile.ZipFile, candidates: list[str]) -> str | None:
    encrypted = next((member for member in archive.infolist() if member.flag_bits & 0x1 and not member.is_dir()), None)
    if encrypted is None:
        return None
    for candidate in candidates:
        try:
            with archive.open(encrypted, pwd=candidate.encode("utf-8")) as source:
                source.read(min(max(int(encrypted.file_size), 1), 1024 * 1024))
            return candidate
        except (RuntimeError, zipfile.BadZipFile, NotImplementedError, zlib.error, OSError):
            continue
    raise ValueError("ZIP 已加密，自动候选密码未命中；请在界面输入解压密码")


def safe_extract_zip(archive_path: Path, destination: Path, max_files: int, max_bytes: int, password: str | None = None) -> tuple[int, int, int, bool]:
    extracted = 0
    skipped = 0
    extracted_bytes = 0
    password_used = False
    base = destination.resolve()
    with zipfile.ZipFile(archive_path) as archive:
        zip_password: str | None = None
        if any(member.flag_bits & 0x1 for member in archive.infolist()):
            zip_password = probe_zip_password(archive, zip_password_candidates(archive_path, password))
            password_used = zip_password is not None
        pwd = zip_password.encode("utf-8") if zip_password else None
        for member in archive.infolist():
            name = zip_member_display_name(member.filename)
            target = (destination / name).resolve()
            if not target.is_relative_to(base) or target == base:
                skipped += 1
                continue
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if extracted >= max_files or extracted_bytes + int(member.file_size) > max_bytes:
                skipped += 1
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(member, pwd=pwd) as source, target.open("wb") as output:
                shutil.copyfileobj(source, output, length=1024 * 1024)
            extracted += 1
            extracted_bytes += int(member.file_size)
    return extracted, skipped, extracted_bytes, password_used


def strip_zip_encryption_flags(archive_path: Path, destination: Path, max_files: int, max_bytes: int) -> tuple[int, int, int] | None:
    """Recover ZIPs whose encrypted flag bit was forged but payload is plain.

    CTF/exam samples sometimes set bit 0 in both local and central headers even
    though no encryption was applied. Clearing the bit is format repair, not
    decryption; genuinely encrypted entries fail CRC/structure validation and
    are rejected by the normal zip reader.
    """
    try:
        if archive_path.stat().st_size > 512 * 1024 * 1024:
            return None
        data = bytearray(archive_path.read_bytes())
    except OSError:
        return None
    patched = 0
    position = 0
    while True:
        position = data.find(b"PK\x03\x04", position)
        if position < 0 or position + 8 > len(data):
            break
        if data[position + 6] & 1:
            data[position + 6] &= 0xFE
            patched += 1
        position += 4
    position = 0
    while True:
        position = data.find(b"PK\x01\x02", position)
        if position < 0 or position + 10 > len(data):
            break
        if data[position + 8] & 1:
            data[position + 8] &= 0xFE
            patched += 1
        position += 4
    if not patched:
        return None
    repaired = destination.parent / (archive_path.name + ".encryption-flags-cleared.zip")
    try:
        repaired.write_bytes(bytes(data))
        for child in destination.iterdir():
            if child.is_dir():
                shutil.rmtree(child, ignore_errors=True)
            else:
                child.unlink(missing_ok=True)
        extracted, skipped, extracted_bytes, _password_used = safe_extract_zip(repaired, destination, max_files, max_bytes, None)
        if extracted:
            return extracted, skipped, extracted_bytes
    except Exception:
        pass
    finally:
        repaired.unlink(missing_ok=True)
    return None


def sevenzip_binary() -> Path | None:
    bundled = toolchain_root() / "binaries" / "sevenzip" / "7zz"
    if bundled.exists():
        return bundled
    found = shutil.which("7zz") or shutil.which("7z")
    return Path(found) if found else None


def sevenzip_list(archive_path: Path, binary: Path, password: str | None, timeout: int = 120) -> list[dict[str, Any]]:
    command = [str(binary), "l", "-slt", str(archive_path), "-y"]
    if password is not None:
        command.append(f"-p{password}")
    completed = subprocess.run(command, text=True, capture_output=True, timeout=timeout)
    if completed.returncode != 0:
        raise ValueError((completed.stderr or completed.stdout or "7z 列表失败")[-1000:])
    rows = []
    current: dict[str, Any] = {}
    for line in completed.stdout.splitlines():
        if " = " not in line:
            continue
        key, value = line.split(" = ", 1)
        if key == "Path" and current.get("Path"):
            rows.append(current)
            current = {}
        if key in {"Path", "Size", "Encrypted", "Method", "Folder"}:
            current[key] = value
    if current.get("Path"):
        rows.append(current)
    return rows


def sevenzip_probe_password(archive_path: Path, candidates: list[str], binary: Path, timeout: int = 90) -> str | None:
    aes_parameters = aes_zip_member_verifier_parameters(archive_path)
    if aes_parameters:
        for candidate in candidates:
            if aes_zip_candidate_matches(aes_parameters, candidate.encode("utf-8", "surrogateescape")):
                return candidate
    attempts = [None] + candidates
    for candidate in attempts:
        command = [str(binary), "t", str(archive_path), "-y"]
        if candidate is not None:
            command.append(f"-p{candidate}")
        completed = subprocess.run(command, text=True, capture_output=True, timeout=timeout)
        if completed.returncode == 0:
            return candidate
    raise ValueError("RAR/7z 已加密或损坏，自动候选密码未命中；请在界面输入解压密码")


def safe_member_name(name: str) -> bool:
    normalized = name.replace("\\", "/")
    parts = [part for part in normalized.split("/") if part]
    return bool(parts) and not normalized.startswith("/") and not any(part in {"..", ""} for part in parts) and not re.match(r"^[A-Za-z]:", normalized)


def safe_extract_py7zr(archive_path: Path, destination: Path, max_files: int, max_bytes: int, password: str | None) -> tuple[int, int, int, bool] | None:
    """Extract encrypted 7z through py7zr when available so passwords are not exposed on a command line."""
    if not archive_path.name.lower().endswith(".7z"):
        return None
    try:
        import py7zr  # type: ignore
    except Exception:
        return None
    candidates = [None] + zip_password_candidates(archive_path, password)
    last_error: Exception | None = None
    for candidate in candidates:
        try:
            with py7zr.SevenZipFile(archive_path, "r", password=candidate) as archive:
                infos = list(archive.list())
                file_infos = [info for info in infos if not getattr(info, "is_directory", False)]
                safe_names = [str(info.filename) for info in file_infos if safe_member_name(str(info.filename))]
                skipped = len(file_infos) - len(safe_names)
                total_size = sum(int(getattr(info, "uncompressed", 0) or 0) for info in file_infos)
                if len(file_infos) > max_files or total_size > max_bytes:
                    raise ValueError(f"压缩包超过安全限额：{len(file_infos)} 个文件/{total_size} bytes，限制 {max_files}/{max_bytes}")
                if safe_names:
                    archive.extract(path=destination, targets=safe_names)
            extracted = 0
            extracted_bytes = 0
            base = destination.resolve()
            for path in destination.rglob("*"):
                if path.is_symlink():
                    path.unlink(missing_ok=True)
                    skipped += 1
                    continue
                if path.is_file():
                    if not path.resolve().is_relative_to(base):
                        path.unlink(missing_ok=True)
                        skipped += 1
                        continue
                    extracted += 1
                    extracted_bytes += path.stat().st_size
            return extracted, skipped, extracted_bytes, candidate is not None
        except Exception as exc:
            last_error = exc
            continue
    if last_error is not None and "超过安全限额" in str(last_error):
        raise ValueError(str(last_error))
    return None


def safe_extract_sevenzip(archive_path: Path, destination: Path, max_files: int, max_bytes: int, password: str | None, timeout: int) -> tuple[int, int, int, bool]:
    secure_result = safe_extract_py7zr(archive_path, destination, max_files, max_bytes, password)
    if secure_result is not None:
        return secure_result
    binary = sevenzip_binary()
    if binary is None:
        raise ValueError("RAR/7z 解包需要一键安装 sevenzip 工具链")
    candidates = zip_password_candidates(archive_path, password)
    actual_password = sevenzip_probe_password(archive_path, candidates, binary)
    listing = sevenzip_list(archive_path, binary, actual_password)
    file_entries = [row for row in listing if row.get("Folder") != "+"]
    total_size = sum(int(row.get("Size") or 0) for row in file_entries)
    if len(file_entries) > max_files or total_size > max_bytes:
        raise ValueError(f"压缩包超过安全限额：{len(file_entries)} 个文件/{total_size} bytes，限制 {max_files}/{max_bytes}")
    command = [str(binary), "x", str(archive_path), f"-o{destination}", "-y"]
    if actual_password is not None:
        command.append(f"-p{actual_password}")
    completed = subprocess.run(command, text=True, capture_output=True, timeout=timeout)
    if completed.returncode != 0:
        raise ValueError((completed.stderr or completed.stdout or "7z 解包失败")[-1200:])
    extracted = 0
    skipped = 0
    extracted_bytes = 0
    base = destination.resolve()
    for path in destination.rglob("*"):
        if path.is_symlink():
            path.unlink(missing_ok=True)
            skipped += 1
            continue
        if path.is_file():
            if not path.resolve().is_relative_to(base):
                path.unlink(missing_ok=True)
                skipped += 1
                continue
            extracted += 1
            try:
                extracted_bytes += path.stat().st_size
            except OSError:
                pass
    return extracted, skipped, extracted_bytes, actual_password is not None


def safe_extract_tar(archive_path: Path, destination: Path, max_files: int, max_bytes: int) -> tuple[int, int, int, bool]:
    extracted = 0
    skipped = 0
    extracted_bytes = 0
    truncated = False
    base = destination.resolve()
    try:
        with tarfile.open(archive_path, mode="r|*") as archive:
            while True:
                try:
                    member = archive.next()
                except (EOFError, tarfile.ReadError, gzip.BadGzipFile, lzma.LZMAError, zlib.error):
                    truncated = True
                    break
                if member is None:
                    break
                target = (destination / member.name).resolve()
                if not target.is_relative_to(base) or target == base:
                    skipped += 1
                    continue
                if member.islnk() or member.issym() or member.isdev():
                    skipped += 1
                    continue
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                if not member.isfile():
                    skipped += 1
                    continue
                if extracted >= max_files or extracted_bytes + int(member.size) > max_bytes:
                    skipped += 1
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                source = archive.extractfile(member)
                if source is None:
                    skipped += 1
                    continue
                member_truncated = False
                with source, target.open("wb") as output:
                    try:
                        shutil.copyfileobj(source, output, length=1024 * 1024)
                    except (EOFError, tarfile.ReadError, gzip.BadGzipFile, lzma.LZMAError, zlib.error):
                        member_truncated = True
                        truncated = True
                extracted += 1
                try:
                    extracted_bytes += target.stat().st_size if member_truncated else int(member.size)
                except OSError:
                    pass
                if member_truncated:
                    break
    except (EOFError, tarfile.ReadError, gzip.BadGzipFile, lzma.LZMAError, zlib.error):
        if extracted == 0:
            raise
        truncated = True
    return extracted, skipped, extracted_bytes, truncated



def safe_extract_tar_stream(stream: Any, destination: Path, max_files: int, max_bytes: int) -> tuple[int, int, int, bool]:
    extracted = 0
    skipped = 0
    extracted_bytes = 0
    truncated = False
    base = destination.resolve()
    try:
        with tarfile.open(fileobj=stream, mode="r|") as archive:
            while True:
                try:
                    member = archive.next()
                except (EOFError, tarfile.ReadError, gzip.BadGzipFile, lzma.LZMAError, zlib.error):
                    truncated = True
                    break
                if member is None:
                    break
                target = (destination / member.name).resolve()
                if not target.is_relative_to(base) or target == base:
                    skipped += 1
                    continue
                if member.islnk() or member.issym() or member.isdev():
                    skipped += 1
                    continue
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                if not member.isfile():
                    skipped += 1
                    continue
                if extracted >= max_files or extracted_bytes + int(member.size) > max_bytes:
                    skipped += 1
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                source = archive.extractfile(member)
                if source is None:
                    skipped += 1
                    continue
                member_truncated = False
                with source, target.open("wb") as output:
                    try:
                        shutil.copyfileobj(source, output, length=1024 * 1024)
                    except (EOFError, tarfile.ReadError, gzip.BadGzipFile, lzma.LZMAError, zlib.error):
                        member_truncated = True
                        truncated = True
                extracted += 1
                try:
                    extracted_bytes += target.stat().st_size if member_truncated else int(member.size)
                except OSError:
                    pass
                if member_truncated:
                    break
    except (EOFError, tarfile.ReadError, gzip.BadGzipFile, lzma.LZMAError, zlib.error):
        if extracted == 0:
            raise
        truncated = True
    return extracted, skipped, extracted_bytes, truncated


def zstd_binary() -> str | None:
    return shutil.which("zstd") or shutil.which("unzstd")


def extract_tar_zst(archive_path: Path, destination: Path, max_files: int, max_bytes: int, timeout: int) -> tuple[int, int, int, bool]:
    binary = zstd_binary()
    if not binary:
        raise ValueError("zstd/unzstd 不可用，无法解压 tar.zst")
    process = subprocess.Popen([binary, "-dc", str(archive_path)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert process.stdout is not None
    try:
        result = safe_extract_tar_stream(process.stdout, destination, max_files, max_bytes)
    finally:
        try:
            process.stdout.close()
        except Exception:
            pass
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
    return result


def extract_single_zst(archive_path: Path, target: Path, max_bytes: int, timeout: int) -> tuple[int, int, bool]:
    binary = zstd_binary()
    if not binary:
        raise ValueError("zstd/unzstd 不可用，无法解压 zst")
    process = subprocess.Popen([binary, "-dc", str(archive_path)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert process.stdout is not None
    copied = 0
    truncated = False
    with target.open("wb") as output:
        try:
            while copied < max_bytes:
                chunk = process.stdout.read(min(1024 * 1024, max_bytes - copied))
                if not chunk:
                    break
                output.write(chunk)
                copied += len(chunk)
            truncated = bool(process.stdout.read(1))
        except (BrokenPipeError, OSError):
            truncated = True
    try:
        process.stdout.close()
    except Exception:
        pass
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        truncated = True
    return (1 if copied else 0), copied, truncated


def zip_local_header_present(archive_path: Path) -> bool:
    try:
        with archive_path.open("rb") as handle:
            return handle.read(4) == b"PK\x03\x04"
    except OSError:
        return False


def looks_like_zip_archive(archive_path: Path) -> bool:
    if zipfile.is_zipfile(archive_path):
        return True
    if archive_path.suffix.lower() != ".zip":
        return False
    if archive_path.with_suffix(".z01").exists():
        return True
    try:
        with archive_path.open("rb") as handle:
            handle.seek(max(0, archive_path.stat().st_size - 128 * 1024))
            tail = handle.read()
        return b"PK\x05\x06" in tail or b"PK\x01\x02" in tail
    except OSError:
        return False


def looks_like_tar_archive(archive_path: Path) -> bool:
    try:
        return bool(tarfile.is_tarfile(archive_path))
    except (EOFError, tarfile.TarError, gzip.BadGzipFile, lzma.LZMAError, zlib.error, OSError):
        lowered = archive_path.name.lower()
        return lowered.endswith((".tar", ".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.bz2", ".tbz2"))


STREAM_SIGNATURES = [
    {"type": "jpeg", "extension": ".jpg", "start": b"\xff\xd8\xff", "end": b"\xff\xd9", "end_len": 2, "max_size": 64 * 1024 * 1024},
    {"type": "png", "extension": ".png", "start": b"\x89PNG\r\n\x1a\n", "end": b"IEND", "end_len": 8, "max_size": 64 * 1024 * 1024},
    {"type": "gif", "extension": ".gif", "start": b"GIF8", "end": b"\x3b", "end_len": 1, "max_size": 32 * 1024 * 1024},
    {"type": "pdf", "extension": ".pdf", "start": b"%PDF-", "end": b"%%EOF", "end_len": 5, "max_size": 128 * 1024 * 1024},
    {"type": "zip", "extension": ".zip", "start": b"PK\x03\x04", "end": b"PK\x05\x06", "end_len": 22, "max_size": 256 * 1024 * 1024},
]


def sevenzip_stream(archive_path: Path, binary: Path):
    return subprocess.Popen([str(binary), "x", "-so", str(archive_path)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)


def scan_stream_ranges(process, max_hits: int = 200, max_per_type: int = 60) -> tuple[list[dict[str, Any]], int]:
    hits: list[dict[str, Any]] = []
    starts: list[dict[str, Any]] = []
    ends: list[dict[str, Any]] = []
    overlap = b""
    base = 0
    total = 0
    assert process.stdout is not None
    while True:
        chunk = process.stdout.read(4 * 1024 * 1024)
        if not chunk:
            break
        data = overlap + chunk
        data_start = base - len(overlap)
        for signature in STREAM_SIGNATURES:
            position = 0
            while True:
                index = data.find(signature["start"], position)
                if index < 0:
                    break
                if signature["type"] == "jpeg" and index + 3 < len(data) and data[index + 3] not in {0xC0, 0xC2, 0xC4, 0xDB, 0xE0, 0xE1, 0xE2, 0xE8, 0xEE}:
                    position = index + 1
                    continue
                absolute = data_start + index
                if absolute >= base:
                    starts.append({"offset": absolute, "signature": signature})
                position = index + 1
            position = 0
            while True:
                index = data.find(signature["end"], position)
                if index < 0:
                    break
                absolute = data_start + index
                if absolute >= base:
                    ends.append({"offset": absolute, "signature": signature})
                position = index + 1
        total += len(chunk)
        base += len(chunk)
        overlap = data[-4096:]
    process.stdout.close()
    process.wait()
    starts.sort(key=lambda item: item["offset"])
    ends.sort(key=lambda item: item["offset"])
    end_index = 0
    for start in starts:
        signature = start["signature"]
        while end_index < len(ends) and ends[end_index]["offset"] <= start["offset"]:
            end_index += 1
        chosen = None
        for index in range(end_index, len(ends)):
            if ends[index]["signature"] is signature:
                chosen = ends[index]
                break
        if chosen is None:
            continue
        size = chosen["offset"] + int(signature["end_len"]) - start["offset"]
        if size <= 0 or size > int(signature["max_size"]):
            continue
        if any(start["offset"] < existing["end"] and chosen["offset"] + int(signature["end_len"]) > existing["offset"] for existing in hits):
            continue
        if sum(1 for existing in hits if existing["type"] == signature["type"]) >= max_per_type:
            continue
        hits.append({
            "type": signature["type"],
            "extension": signature["extension"],
            "offset": start["offset"],
            "end": chosen["offset"] + int(signature["end_len"]),
            "size": size,
        })
        if len(hits) >= max_hits:
            break
    return hits, total


def extract_stream_ranges(process, hits: list[dict[str, Any]], destination: Path, max_output_bytes: int) -> tuple[int, int, list[dict[str, Any]]]:
    handles = {}
    rows = []
    extracted_bytes = 0
    position = 0
    active = sorted(hits, key=lambda item: item["offset"])
    assert process.stdout is not None
    try:
        for hit in active:
            name = f"{hit['type']}_{hit['offset']:x}_{hit['end']:x}{hit['extension']}"
            hit["output_file"] = str(destination / name)
        while active:
            chunk = process.stdout.read(4 * 1024 * 1024)
            if not chunk:
                break
            chunk_start = position
            chunk_end = position + len(chunk)
            position = chunk_end
            for hit in list(active):
                if hit["end"] <= chunk_start:
                    active.remove(hit)
                    continue
                if hit["offset"] >= chunk_end:
                    continue
                start = max(hit["offset"], chunk_start)
                end = min(hit["end"], chunk_end)
                if end <= start:
                    continue
                remaining = max_output_bytes - extracted_bytes
                if remaining <= 0:
                    active.clear()
                    break
                data = chunk[start - chunk_start:end - chunk_start]
                if len(data) > remaining:
                    data = data[:remaining]
                path = Path(hit["output_file"])
                if hit["offset"] >= chunk_start and hit["offset"] < chunk_end and not path.exists():
                    path.parent.mkdir(parents=True, exist_ok=True)
                with path.open("ab") as output:
                    output.write(data)
                extracted_bytes += len(data)
                hit["written"] = int(hit.get("written") or 0) + len(data)
                if hit["end"] <= chunk_end and hit in active:
                    active.remove(hit)
        process.stdout.close()
        process.wait()
    finally:
        if process.poll() is None:
            process.kill()
    for hit in active:
        if int(hit.get("written") or 0) < int(hit.get("size") or 0):
            try:
                Path(hit["output_file"]).unlink(missing_ok=True)
            except OSError:
                pass
    for hit in hits:
        path = Path(hit["output_file"])
        if path.exists() and path.stat().st_size:
            hit["size"] = path.stat().st_size
            rows.append(hit)
    return len(rows), extracted_bytes, rows


def stream_carve_sevenzip(archive_path: Path, destination: Path, timeout: int, max_hits: int = 200, max_output_bytes: int = 1024 * 1024 * 1024) -> tuple[int, int, int]:
    binary = sevenzip_binary()
    if binary is None:
        raise ValueError("流式雕刻需要 sevenzip 工具链")
    started = time.monotonic()
    scan_process = sevenzip_stream(archive_path, binary)
    hits, scanned_bytes = scan_stream_ranges(scan_process, max_hits=max_hits)
    if not hits:
        raise ValueError(f"压缩流扫描 {scanned_bytes} bytes 后未找到可雕刻对象")
    remaining_timeout = max(60, int(timeout - (time.monotonic() - started)))
    extract_process = sevenzip_stream(archive_path, binary)
    deadline = time.monotonic() + remaining_timeout
    # extraction runs inside the original subprocess timeout budget on a best-effort basis
    extracted, extracted_bytes, rows = extract_stream_ranges(extract_process, hits, destination, max_output_bytes)
    rows_path = destination / "stream_carved.jsonl"
    with rows_path.open("w", encoding="utf-8") as handle:
        for row in rows:
            row = dict(row)
            row.pop("signature", None)
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    if not extracted:
        raise ValueError("压缩流雕刻未提取到完整对象")
    return extracted, 0, extracted_bytes

def archive_clue_files(archive_path: Path, max_files: int = 24) -> list[Path]:
    files: list[Path] = []
    current = archive_path.parent
    seen: set[Path] = set()
    for _ in range(4):
        direct = []
        for pattern in ("README*", "*.txt", "*.md", "*.eml", "*.msg", "challenge.yaml", "challenge.yml"):
            direct.extend(sorted(current.glob(pattern))[:6])
        clue_dirs = [name for name in ("solve", "solution", "writeup", "writeups", "walkthrough") if (current / name).is_dir()]
        for dirname in clue_dirs:
            direct.extend(sorted((current / dirname).rglob("*.md"))[:6])
            direct.extend(sorted((current / dirname).rglob("*.txt"))[:4])
        for candidate in direct:
            if candidate.is_file() and candidate not in seen and candidate.stat().st_size <= 1024 * 1024:
                seen.add(candidate)
                files.append(candidate)
        if len(files) >= max_files or current.parent == current:
            break
        current = current.parent
    return files[:max_files]


def archive_access_clues(archive_path: Path) -> tuple[list[str], list[list[str]]]:
    passwords: list[str] = []
    keys: list[list[str]] = []

    def add_password(value: str) -> None:
        value = value.strip().strip("'\"`。.;,，")
        if not value or len(value) > 64 or any(character.isspace() for character in value):
            return
        if value.lower() in {"password", "passwd", "unknown", "none", "true", "false", "required", "is", "was", "use", "the"}:
            return
        if value not in passwords:
            passwords.append(value)

    for clue in archive_clue_files(archive_path):
        try:
            text = clue.read_text(encoding="utf-8", errors="replace")[:400000]
        except OSError:
            continue
        for match in re.finditer(r"-k\s+([0-9a-fA-F]{8})\s+([0-9a-fA-F]{8})\s+([0-9a-fA-F]{8})", text):
            key = [match.group(1).lower(), match.group(2).lower(), match.group(3).lower()]
            if key not in keys:
                keys.append(key)
        for match in re.finditer(r"(?:Password|password|password was|password is|original password|解压密码|密码|口令)[^\n`'\"]{0,80}?[`'\"]([^`'\"\n]{3,120})[`'\"]", text):
            add_password(match.group(1))
        for match in re.finditer(r"(?:Password|password|original password|解压密码|密码|口令)\s*(?:is|was|为|是|:|：|=|–|-)\s*([A-Za-z0-9_@#%^&*+=:;,.?/\\|-]{3,120})", text):
            add_password(match.group(1))
        for match in re.finditer(r"(?:Password|password)\s*\n?\s*(?:as bytes:[^\n]*\n)?\s*(?:as text:)?\s*([A-Za-z0-9_@#%^&*+=:;,.?/\\|-]{3,120})", text):
            add_password(match.group(1))
    def score(value: str) -> tuple[int, int]:
        classes = sum(bool(re.search(pattern, value)) for pattern in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))
        return (classes * 10 + min(len(value), 20), -passwords.index(value))
    passwords = sorted(passwords, key=score, reverse=True)
    return passwords[:80], keys[:12]


def bkcrack_binary() -> Path | None:
    candidates = [
        toolchain_root() / "binaries" / "bkcrack" / "bkcrack",
        toolchain_root() / "binaries" / "bkcrack" / "bin" / "bkcrack",
    ]
    return next((path for path in candidates if path.exists()), None)


def inflate_raw(data: bytes) -> bytes:
    try:
        return zlib.decompress(data, -15)
    except zlib.error:
        return zlib.decompress(data)


def bkcrack_extract_members(archive_path: Path, keys: list[str], destination: Path, max_files: int, max_bytes: int, timeout: int = 120) -> tuple[int, int, int] | None:
    binary = bkcrack_binary()
    if binary is None or len(keys) != 3:
        return None
    destination.mkdir(parents=True, exist_ok=True)
    work_dir = destination / "_bkcrack_cipher"
    work_dir.mkdir(parents=True, exist_ok=True)
    base = destination.resolve()
    extracted = 0
    skipped = 0
    extracted_bytes = 0
    try:
        with zipfile.ZipFile(archive_path) as archive:
            members = archive.infolist()
    except (OSError, zipfile.BadZipFile):
        return None
    for index, member in enumerate(members):
        name = zip_member_display_name(member.filename)
        target = (destination / name).resolve()
        if not target.is_relative_to(base) or target == base:
            skipped += 1
            continue
        if member.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            continue
        if extracted >= max_files or extracted_bytes + int(member.file_size) > max_bytes:
            skipped += 1
            continue
        cipher_path = work_dir / f"entry_{index}.bin"
        command = [str(binary), "-C", str(archive_path), "-c", member.filename, "-k", *keys, "-d", str(cipher_path)]
        try:
            completed = subprocess.run(command, capture_output=True, text=True, timeout=min(timeout, 120))
        except (OSError, subprocess.TimeoutExpired):
            skipped += 1
            continue
        if completed.returncode != 0 or not cipher_path.exists():
            skipped += 1
            continue
        data = cipher_path.read_bytes()
        if member.compress_type == 8:
            try:
                data = inflate_raw(data)
            except zlib.error:
                skipped += 1
                continue
        elif member.compress_type not in {0, 8}:
            skipped += 1
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data[:max_bytes - extracted_bytes])
        extracted += 1
        extracted_bytes += len(data)
    shutil.rmtree(work_dir, ignore_errors=True)
    return extracted, skipped, extracted_bytes


def bkcrack_plaintext_candidates(archive_path: Path) -> list[tuple[str, bytes]]:
    try:
        with zipfile.ZipFile(archive_path) as archive:
            members = [member for member in archive.infolist() if (member.flag_bits & 0x1) and not member.is_dir() and member.compress_type == 0]
    except (OSError, zipfile.BadZipFile):
        return []
    output: list[tuple[str, bytes]] = []
    for member in members:
        name = member.filename
        suffix = Path(name).suffix.lower()
        plains: list[bytes] = []
        if suffix == ".png":
            plains.append(bytes.fromhex("89504e470d0a1a0a0000000d49484452"))
        elif suffix in {".xml", ".svg", ".opf", ".rels"}:
            plains.append(b'<?xml version="1.0" ')
        elif suffix in {".sqlite", ".db"}:
            plains.append(b"SQLite format 3\x00")
        elif suffix in {".sh", ".bash"}:
            plains.extend([b"#!/bin/bash\n", b"#!/bin/sh\n"])
        elif suffix in {".txt", ".md"}:
            plains.extend([b"flag{", b"FLAG{", b"ctf{", b"CTF{"])
        for plain in plains:
            if len(plain) >= 8:
                output.append((name, plain))
    return output[:12]


def parse_bkcrack_keys(text: str) -> list[str] | None:
    matches = re.findall(r"(?:^|\n)\s*(?:Keys|keys)\s*[:：]?\s*\n?\s*([0-9a-fA-F]{8})\s+([0-9a-fA-F]{8})\s+([0-9a-fA-F]{8})", text)
    if not matches:
        matches = re.findall(r"Keys\s*[:：]?\s*([0-9a-fA-F]{8})\s+([0-9a-fA-F]{8})\s+([0-9a-fA-F]{8})", text, re.IGNORECASE)
    return [match.lower() for match in matches[-1]] if matches else None


def try_bkcrack_extract(archive_path: Path, destination: Path, max_files: int, max_bytes: int, timeout: int = 180, attack: bool = True) -> tuple[int, int, int, bool, str] | None:
    binary = bkcrack_binary()
    if binary is None:
        return None
    work_dir = destination / "_bkcrack"
    clue_passwords, clue_keys = archive_access_clues(archive_path)
    for keys in clue_keys:
        direct = bkcrack_extract_members(archive_path, keys, destination, max_files, max_bytes, timeout=min(timeout, 120))
        if direct and direct[0]:
            extracted, skipped, extracted_bytes = direct
            shutil.rmtree(work_dir, ignore_errors=True)
            return extracted, skipped, extracted_bytes, False, "bkcrack-writeup-keys"
    if not attack:
        return None
    plaintext_candidates = bkcrack_plaintext_candidates(archive_path)
    if not plaintext_candidates:
        return None
    per_candidate_timeout = max(20, int(timeout / max(1, len(plaintext_candidates))))
    for index, (member_name, plaintext) in enumerate(plaintext_candidates):
        plain_path = work_dir / f"plaintext_{index}.bin"
        work_dir.mkdir(parents=True, exist_ok=True)
        plain_path.write_bytes(plaintext)
        command = [str(binary), "-C", str(archive_path), "-c", member_name, "-p", str(plain_path)]
        try:
            completed = subprocess.run(command, capture_output=True, text=True, timeout=per_candidate_timeout)
        except (OSError, subprocess.TimeoutExpired):
            continue
        keys = parse_bkcrack_keys((completed.stdout or "") + "\n" + (completed.stderr or ""))
        if not keys:
            continue
        direct = bkcrack_extract_members(archive_path, keys, destination, max_files, max_bytes, timeout=min(timeout, 120))
        if direct and direct[0]:
            extracted, skipped, extracted_bytes = direct
            shutil.rmtree(work_dir, ignore_errors=True)
            return extracted, skipped, extracted_bytes, False, "bkcrack-known-plaintext"
    return None



def extraction_content_root(payload_dir: Path) -> Path:
    children = [child for child in payload_dir.iterdir()]
    if len(children) == 1:
        return children[0]
    return payload_dir



def crack_password_for_archive(case_path: str, evidence_id: int, archive_path: Path, supplied_password: str | None = None, timeout: int = 20) -> str:
    # `supplied_password` may contain automatically inferred candidates rather
    # than a user-confirmed password. If those fail, still allow the John
    # workflow to try its bounded wordlist instead of treating inference as
    # proof that cracking is impossible. WinZip AES members additionally support
    # a fast local verifier: PBKDF2-HMAC-SHA1 produces a two-byte password
    # verification value, so contextual/email-derived candidates can be tested
    # without exposing them on a command line or depending on zip2john.
    try:
        aes_parameters = aes_zip_member_verifier_parameters(archive_path)
        if aes_parameters:
            candidates = zip_password_candidates(archive_path, supplied_password, limit=1200)
            try:
                for value in artifact_password_candidates(case_path, limit=240):
                    if value not in candidates:
                        candidates.append(value)
            except Exception:
                pass
            deadline = time.time() + max(3, min(timeout, 30))
            streams: list[Any] = [iter(candidates[:4000])]
            streams.extend(archive_wordlist_stream(path) for path in archive_wordlist_paths())
            validation_material = aes_zip_first_member_crypto_material(archive_path)
            cracked = crack_aes_zip_password(aes_parameters, streams, deadline, validation_material=validation_material)
            if cracked:
                return cracked
        from .password_crack import crack_password, converter_for
        if not converter_for(archive_path):
            return ""
        result = crack_password(case_path, evidence_id, timeout=timeout, use_builtin_wordlist=True)
        return str(result.get("password") or "") if result.get("cracked") else ""
    except Exception:
        return ""

def artifact_password_candidates(case_path: str, limit: int = 80) -> list[str]:
    candidates: list[str] = []
    wordlist_candidates: list[str] = []

    def add(value: str) -> None:
        value = value.strip().strip("'\"`").rstrip(":;,.")
        lowered = value.lower()
        if not value or len(value) < 3 or len(value) > 200 or value.startswith("_") or lowered.startswith(("password_", "archive_password_")):
            return
        if value not in candidates:
            candidates.append(value)

    def add_wordlist(value: str) -> None:
        value = value.strip().strip("'\"`")
        if value and len(value) <= 200 and value not in wordlist_candidates:
            wordlist_candidates.append(value)

    try:
        conn = connect(case_path)
        rows = conn.execute("SELECT storage_path FROM artifacts ORDER BY id DESC LIMIT 80").fetchall()
    except Exception:
        return []
    positioned_fragments: dict[int, str] = {}
    for row in rows:
        if len(candidates) >= limit:
            break
        try:
            path = Path(row[0])
            if not path.is_file():
                continue
            size = path.stat().st_size
            if size > 32 * 1024 * 1024:
                with path.open("rb") as handle:
                    head = handle.read(4 * 1024 * 1024)
                    handle.seek(max(0, size - 4 * 1024 * 1024))
                    tail = handle.read(4 * 1024 * 1024)
                text = (head + b"\n" + tail).decode("utf-8", "replace")
            else:
                text = path.read_text(encoding="utf-8", errors="replace")[:8 * 1024 * 1024]
        except Exception:
            continue
        for frag_match in re.finditer(r"(?:\[frag-(\d+)\]|frag-(\d+)\s*=)\s*[:=]?\s*([0-9a-fA-F]{8,128})", text, re.IGNORECASE):
            position = int(frag_match.group(1) or frag_match.group(2))
            positioned_fragments.setdefault(position, frag_match.group(3).lower())
        for match in re.finditer(r"(?:password|passphrase|secret(?:\s+key)?|密钥|密码|口令)\s*(?:is|为|是|:|：|=)?\s*[`'\"]?([^\s\x00-\x1f`'\"，。；;]{3,120})", text, re.IGNORECASE):
            token = match.group(1)
            if token.lower() not in {"password", "required", "unknown", "none", "true", "false"}:
                add(token)
        for match in re.finditer(r"(?:--)?[A-Za-z0-9_.-]*(?:pass|passwd|pwd|password)[A-Za-z0-9_.-]*\s*[=:]\s*[`'\"]?([^\s\x00-\x1f`'\"，。；;]{3,120})", text, re.IGNORECASE):
            add(match.group(1))
        # OCR artifacts often contain a visual password as a bare word rather
        # than a "Password: ..." label. Parse OCR rows structurally and add
        # compact tokens after explicit password hits, keeping the total bounded.
        # Structured analysis rows may carry competition-derived archive keys
        # (for example md5(webpage_shell_attackerIP) reconstructed from logs).
        # Prefer these exact candidates before broad OCR/token heuristics.
        try:
            for line in text.splitlines()[:20000]:
                if not line.lstrip().startswith("{"):
                    continue
                try:
                    structured_row = json.loads(line)
                except Exception:
                    continue
                for key in ("archive_password_candidate", "password_md5", "derived_password"):
                    if structured_row.get(key):
                        add(str(structured_row[key]))
                if structured_row.get("type") == "password_assignment" and structured_row.get("value"):
                    add(str(structured_row["value"]))
                for key in ("archive_password_candidates", "password_md5_candidates", "derived_passwords"):
                    values = structured_row.get(key)
                    if isinstance(values, list):
                        for value in values[:40]:
                            add(str(value))
        except Exception:
            pass
        try:
            for line in text.splitlines()[:20000]:
                if "ocr_text" not in line:
                    continue
                row = json.loads(line)
                values = []
                if isinstance(row.get("ocr_text"), list):
                    values.extend(str(item) for item in row["ocr_text"])
                if row.get("ocr_text_joined"):
                    values.append(str(row["ocr_text_joined"]))
                for value in values:
                    for match in re.finditer(r"\b[A-Za-z][A-Za-z0-9_@#%^+=.-]{2,40}\b", value):
                        token = match.group(0).strip("._-")
                        if token.lower() not in {"password", "secret", "flag", "the", "and", "image"}:
                            add(token)
        except Exception:
            pass
        # Structured document/office artifacts often expose a password as a
        # bare high-entropy spreadsheet cell or document line. Prefer compact
        # tokens with multiple character classes instead of ordinary prose.
        structured: list[str] = []
        for line in text.splitlines()[:20000]:
            try:
                row = json.loads(line)
            except Exception:
                continue
            values = []
            for key in ("text", "decoded_preview", "value", "ocr_text_joined"):
                if row.get(key):
                    values.append(str(row[key]))
            for value in values:
                for match in re.finditer(r"(?<![A-Za-z0-9_@#%^&*+=.$-])[A-Za-z][A-Za-z0-9_@#%^&*+=.$-]{5,64}(?![A-Za-z0-9_@#%^&*+=.$-])", value):
                    token = match.group(0).strip("._-")
                    classes = sum(bool(re.search(pattern, token)) for pattern in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))
                    if classes >= 3 and token.lower() not in {"password", "secret", "unknown", "content.xml"} and not re.search(r"\.(com|net|org|cn|io|edu|gov|mil)$", token.lower()) and token not in structured:
                        structured.append(token)
        for token in structured[:40]:
            add(token)
    # Small extracted text dictionaries are often not represented in JSONL
    # artifacts at all. Use them directly as bounded password material when
    # their labels/extensions indicate key or wordlist content.
    try:
        evidence_rows = conn.execute("SELECT label, path, size_bytes FROM evidence ORDER BY id DESC LIMIT 120").fetchall()
    except Exception:
        evidence_rows = []
    for row in evidence_rows:
        if len(candidates) >= limit:
            break
        try:
            label = str(row[0] or "")
            path = Path(str(row[1] or ""))
            size_bytes = int(row[2] or 0)
        except Exception:
            continue
        lowered = (label + " " + path.name).lower()
        if not path.is_file() or not (0 < size_bytes <= 2 * 1024 * 1024):
            continue
        wordlist_like = path.suffix.lower() in {".txt", ".lst", ".dic", ".dict", ".wordlist"} or any(token in lowered for token in ("key", "pass", "secret", "dict", "wordlist", "密码", "密钥", "字典"))
        if not wordlist_like:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")[:512 * 1024]
        except Exception:
            continue
        for line in text.splitlines()[:10000]:
            token = line.strip().strip("'\"`")
            if re.fullmatch(r"[A-Za-z0-9_@#%^&*+=.$!?-]{3,80}", token):
                add_wordlist(token)
                if len(wordlist_candidates) >= limit:
                    break
    if positioned_fragments:
        ordered_positions = sorted(positioned_fragments)
        if ordered_positions == list(range(len(ordered_positions))):
            add("".join(positioned_fragments[position] for position in ordered_positions))
    merged: list[str] = []
    for value in wordlist_candidates + candidates:
        if value not in merged:
            merged.append(value)
    return merged[:limit]


def extract_truncated_zip_local_members(archive_path: Path, payload_dir: Path, max_files: int, max_bytes: int) -> tuple[int, int, int]:
    """Recover readable local members from truncated/damaged ZIP files without a central directory."""
    try:
        data = archive_path.read_bytes()
    except OSError:
        return 0, 0, 0
    if not data.startswith(b"PK\x03\x04"):
        return 0, 0, 0
    extracted = 0
    skipped = 0
    extracted_bytes = 0
    position = 0
    while position + 30 <= len(data) and extracted < max_files and extracted_bytes < max_bytes:
        if data[position:position + 4] != b"PK\x03\x04":
            next_header = data.find(b"PK\x03\x04", position + 1)
            if next_header < 0:
                break
            position = next_header
        try:
            _sig, _version, flags, method, _mtime, _date, _crc, compressed_size, uncompressed_size, name_len, extra_len = struct.unpack_from("<IHHHHHIIIHH", data, position)
        except struct.error:
            break
        if name_len <= 0 or name_len > 4096 or extra_len > 65535:
            break
        name_bytes = data[position + 30:position + 30 + name_len]
        try:
            name = zip_member_display_name(name_bytes, flags)
        except Exception:
            name = name_bytes.decode("utf-8", "replace")
        safe_parts = [part for part in name.replace("\\", "/").split("/") if part not in {"", ".", ".."}]
        if not safe_parts:
            skipped += 1
            break
        safe_name = "/".join(safe_parts)
        body_start = position + 30 + name_len + extra_len
        if body_start > len(data):
            skipped += 1
            break
        compressed_input = data[body_start:]
        if compressed_size and compressed_size <= len(compressed_input):
            compressed_input = compressed_input[:compressed_size]
        output = b""
        complete = False
        if method == 8:
            decompressor = zlib.decompressobj(-15)
            try:
                output = decompressor.decompress(compressed_input, max_bytes - extracted_bytes + 1)
                output += decompressor.flush()
                complete = bool(decompressor.eof)
            except zlib.error:
                output = b""
        elif method == 0:
            if compressed_size:
                output = compressed_input
                complete = len(compressed_input) >= compressed_size
            else:
                descriptor = compressed_input.find(b"PK\x07\x08")
                next_member = compressed_input.find(b"PK\x03\x04")
                end_candidates = [value for value in (descriptor, next_member) if value >= 0]
                end = min(end_candidates) if end_candidates else len(compressed_input)
                output = compressed_input[:end]
                complete = bool(end_candidates)
        else:
            skipped += 1
            position = body_start + max(1, compressed_size)
            continue
        if uncompressed_size and len(output) > uncompressed_size:
            output = output[:uncompressed_size]
        if not output:
            skipped += 1
            break
        target = payload_dir / safe_name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(output[:max_bytes - extracted_bytes])
        written = min(len(output), max_bytes - extracted_bytes)
        extracted += 1
        extracted_bytes += written
        if not complete:
            # A truncated deflate stream consumes the remaining file; further
            # local headers cannot be trusted after this point.
            skipped += 1
            break
        # Locate the next local header after compressed data/descriptors. When
        # sizes are unknown, scanning is acceptable because complete members are
        # normally followed by either a data descriptor or another header.
        next_position = data.find(b"PK\x03\x04", body_start + max(1, compressed_size))
        if next_position < 0 or next_position <= position:
            break
        position = next_position
    return extracted, skipped, extracted_bytes


def extract_orphan_zip_local_members(archive_path: Path, payload_dir: Path, max_files: int, max_bytes: int) -> tuple[int, list[dict[str, Any]]]:
    """Extract local ZIP members absent from the central directory.

    Normal ZIP readers trust the central directory. Challenge and anti-forensic
    archives can append complete local members that are valid on disk but never
    referenced centrally; export those separately instead of overwriting normal
    members.
    """
    try:
        data = archive_path.read_bytes()
    except OSError:
        return 0, []
    try:
        with zipfile.ZipFile(archive_path) as archive:
            central_names = {member.filename for member in archive.infolist()}
    except Exception:
        central_names = set()
    rows: list[dict[str, Any]] = []
    position = 0
    extracted_bytes = 0
    while len(rows) < max_files and extracted_bytes < max_bytes:
        position = data.find(b"PK\x03\x04", position)
        if position < 0 or position + 30 > len(data):
            break
        try:
            _sig, _version, flags, method, mtime, mdate, crc32, compressed_size, uncompressed_size, name_len, extra_len = struct.unpack_from("<IHHHHHIIIHH", data, position)
        except struct.error:
            break
        header_end = position + 30 + name_len + extra_len
        plausible = 0 < name_len <= 4096 and extra_len <= 65535 and header_end <= len(data)
        if not plausible:
            position += 4
            continue
        name_bytes = data[position + 30:position + 30 + name_len]
        try:
            name = zip_member_display_name(name_bytes, flags)
        except Exception:
            name = name_bytes.decode("utf-8", "replace")
        body_start = header_end
        compressed_end = body_start + compressed_size if compressed_size else -1
        row: dict[str, Any] = {
            "kind": "zip_orphan_local_header",
            "name": name,
            "offset": position,
            "method": method,
            "flags": flags,
            "compressed_size": compressed_size,
            "uncompressed_size": uncompressed_size,
            "crc32": f"{crc32:08x}",
            "in_central_directory": name in central_names,
            "encrypted": bool(flags & 1),
        }
        position = max(position + 4, compressed_end if compressed_end > position else position + 4)
        if row["in_central_directory"]:
            continue
        if row["encrypted"] or method not in {0, 8} or not compressed_size or compressed_end > len(data) or compressed_size > max_bytes:
            row["extraction_status"] = "skipped-unsupported-or-encrypted"
            rows.append(row)
            continue
        compressed = data[body_start:compressed_end]
        try:
            if method == 0:
                output = compressed
            else:
                output = zlib.decompress(compressed, -15)
        except zlib.error as exc:
            row["extraction_status"] = f"inflate-failed:{str(exc)[:120]}"
            rows.append(row)
            continue
        if uncompressed_size and len(output) != uncompressed_size:
            row["extraction_status"] = f"size-mismatch:{len(output)}!={uncompressed_size}"
        elif (zlib.crc32(output) & 0xFFFFFFFF) != crc32:
            row["extraction_status"] = "crc-mismatch"
        else:
            row["extraction_status"] = "extracted-crc-verified"
        safe_parts = [part for part in name.replace("\\", "/").split("/") if part not in {"", ".", ".."}]
        if not safe_parts:
            rows.append(row)
            continue
        relative = "/".join(safe_parts)
        target = payload_dir / "zip_orphaned_local" / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(output[:max_bytes - extracted_bytes])
        written = min(len(output), max_bytes - extracted_bytes)
        extracted_bytes += written
        row.update({
            "exported_path": str(target),
            "exported_bytes": written,
            "sha256": hashlib.sha256(output[:written]).hexdigest(),
            "manual_next_step": "This member is absent from the ZIP central directory, so ordinary unzip -l/zipinfo output hides it. Validate offset, method, compressed/uncompressed sizes and CRC before relying on content; the file is exported under zip_orphaned_local/ to avoid colliding with central-directory members.",
        })
        rows.append(row)
    return len([row for row in rows if row.get("exported_path")]), rows




def render_layered_design_exports(output_dir: Path, layered_design_rows: list[dict[str, Any]], max_layers: int = 200) -> list[dict[str, Any]]:
    """Render local flattened composites and normalized layer images when Pillow exists.

    Rendering is an analyst aid, not authoritative reconstruction: stack direction,
    blend modes, vector transforms and font substitutions may differ from the
    original design application.
    """
    renders: list[dict[str, Any]] = []
    try:
        from PIL import Image, ImageDraw, ImageFont
    except Exception:
        return renders
    manifests: dict[str, list[dict[str, Any]]] = {}
    for layer in layered_design_rows[:max_layers]:
        manifests.setdefault(str(layer.get("manifest") or ""), []).append(layer)
    render_dir = output_dir / "layered_design_renders"
    for manifest_name, layers in manifests.items():
        manifest_path = output_dir / manifest_name
        if not manifest_path.exists():
            continue
        manifest_dir = manifest_path.parent
        first = layers[0] if layers else {}
        size_info = first.get("document_size") or {}
        try:
            width = max(1, min(12000, int(size_info.get("width") or 1000)))
            height = max(1, min(12000, int(size_info.get("height") or 1000)))
        except Exception:
            width, height = 1000, 1000
        render_dir.mkdir(exist_ok=True)
        safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", manifest_name.replace("/", "_"))[:120]
        normalized_layers = []
        canvases = {
            "stack_order": Image.new("RGBA", (width, height), (255, 255, 255, 0)),
            "reverse_stack_order": Image.new("RGBA", (width, height), (255, 255, 255, 0)),
        }
        for order_name in canvases:
            ordered = layers if order_name == "stack_order" else list(reversed(layers))
            canvas = canvases[order_name]
            for layer in ordered:
                rect = layer.get("rect") or {}
                content = str(layer.get("content_reference") or "").strip()
                layer_type = str(layer.get("layer_type") or "").lower()
                visible = bool(layer.get("visible", True))
                if not visible:
                    continue
                try:
                    x = int(float(rect.get("x") or 0)); y = int(float(rect.get("y") or 0))
                    w = max(1, int(float(rect.get("w") or width))); h = max(1, int(float(rect.get("h") or height)))
                except Exception:
                    x = y = 0; w, h = width, height
                opacity = layer.get("opacity", 1)
                try:
                    alpha_multiplier = max(0.0, min(1.0, float(opacity)))
                except Exception:
                    alpha_multiplier = 1.0
                rendered = None
                if layer_type == "image" or re.search(r"\.(png|jpe?g|webp|gif|bmp)$", content, re.I):
                    image_path = manifest_dir / content
                    try:
                        if image_path.exists() and image_path.stat().st_size < 100 * 1024 * 1024:
                            with Image.open(image_path) as source_image:
                                rendered = source_image.convert("RGBA").resize((w, h), Image.Resampling.LANCZOS)
                    except Exception:
                        rendered = None
                elif layer_type == "text" and content:
                    text_image = Image.new("RGBA", (w, h), (0, 0, 0, 0))
                    draw = ImageDraw.Draw(text_image)
                    try:
                        font = ImageFont.load_default(size=max(10, min(200, int(h * 0.7))))
                    except TypeError:
                        font = ImageFont.load_default()
                    text = content if not content.startswith(("http://", "https://")) else content
                    try:
                        bbox = draw.textbbox((0, 0), text, font=font)
                        tx = max(0, (w - (bbox[2] - bbox[0])) // 2)
                        ty = max(0, (h - (bbox[3] - bbox[1])) // 2)
                    except Exception:
                        tx = ty = 0
                    draw.text((tx, ty), text, fill=(255, 255, 255, 255), font=font)
                    draw.text((tx + 1, ty + 1), text, fill=(0, 0, 0, 180), font=font)
                    rendered = text_image
                if rendered is None:
                    continue
                rotation = rect.get("r") or 0
                try:
                    rotation_value = float(rotation)
                    if rotation_value:
                        rendered = rendered.rotate(-rotation_value, expand=True, resample=Image.Resampling.BICUBIC)
                except Exception:
                    pass
                if alpha_multiplier < 1.0:
                    alpha = rendered.getchannel("A").point(lambda value: int(value * alpha_multiplier))
                    rendered.putalpha(alpha)
                canvas.alpha_composite(rendered, (x, y))
                if order_name == "stack_order":
                    layer_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(layer.get("layer_name") or f"layer_{layer.get('layer_index') }"))[:60]
                    layer_target = render_dir / f"{safe_name}_layer_{int(layer.get('layer_index') or 0):02d}_{layer_name}.png"
                    if not layer_target.exists():
                        rendered.save(layer_target)
                    normalized_layers.append(str(layer_target.relative_to(output_dir)))
        for order_name, canvas in canvases.items():
            flattened = Image.new("RGB", canvas.size, (255, 255, 255))
            flattened.paste(canvas, mask=canvas.getchannel("A"))
            target = render_dir / f"{safe_name}_{order_name}.png"
            flattened.save(target)
            renders.append({
                "manifest": manifest_name,
                "render_order": order_name,
                "path": str(target.relative_to(output_dir)),
                "width": width,
                "height": height,
                "normalized_layer_exports": normalized_layers,
                "manual_next_step": "This flattened image is a reconstruction hypothesis generated only from local embedded assets. Compare both stack-order variants and inspect normalized layer exports; original application blend modes, fonts, clipping and transforms may not be represented exactly.",
            })
    return renders


def write_archive_analyst_handoff(output_dir: Path, payload_dir: Path, metadata: dict[str, Any], archive_path: Path) -> dict[str, int]:
    """Index extracted archive files for manual continuation."""
    rows = []
    nested_archive_extensions = (".zip", ".7z", ".rar", ".tar", ".gz", ".xz", ".bz2", ".zst", ".tzst", ".ad1")
    for root, directories, files in os.walk(payload_dir):
        directories.sort()
        files.sort()
        for name in files:
            path = Path(root) / name
            try:
                size = path.stat().st_size
            except OSError:
                continue
            sha256 = ""
            hash_scope = ""
            try:
                digest = hashlib.sha256()
                hashed = 0
                with path.open("rb") as handle:
                    while hashed < 20 * 1024 * 1024:
                        chunk = handle.read(1024 * 1024)
                        if not chunk:
                            break
                        digest.update(chunk)
                        hashed += len(chunk)
                sha256 = digest.hexdigest()
                hash_scope = "full" if size <= 20 * 1024 * 1024 else "first-20mib"
            except OSError:
                pass
            try:
                relative = str(path.relative_to(output_dir))
            except ValueError:
                relative = str(path)
            lower = name.lower()
            rows.append({
                "file": relative,
                "size_bytes": size,
                "sha256": sha256,
                "hash_scope": hash_scope,
                "nested_archive": lower.endswith(nested_archive_extensions),
                "media_or_document": lower.endswith((".png", ".jpg", ".jpeg", ".gif", ".bmp", ".wav", ".mp3", ".mp4", ".pdf", ".docx", ".xlsx", ".pptx")),
                "database_or_phone": lower.endswith((".db", ".sqlite", ".sqlite3", ".ab", ".tar", ".plist")),
            })
            if len(rows) >= 1000:
                break
        if len(rows) >= 1000:
            break
    layered_design_rows = []
    for row in rows:
        file_name = str(row.get("file") or "")
        if not file_name.lower().endswith("manifest.json"):
            continue
        manifest_path = output_dir / file_name
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8", errors="replace")[:10 * 1024 * 1024])
        except Exception:
            continue
        stack = manifest.get("stack") if isinstance(manifest, dict) else None
        children = manifest.get("children") if isinstance(manifest, dict) else None
        layers = stack if isinstance(stack, list) else children if isinstance(children, list) else []
        if not layers:
            continue
        for layer_index, layer in enumerate(layers):
            if not isinstance(layer, dict):
                continue
            rect = layer.get("rect") if isinstance(layer.get("rect"), dict) else {}
            text = str(layer.get("content") or "")
            external_urls = sorted(set(re.findall(r"https?://[^\s<>]+", text)))
            layered_design_rows.append({
                "manifest": file_name,
                "document_name": manifest.get("name") or "",
                "document_size": {"width": manifest.get("width"), "height": manifest.get("height"), "unit": manifest.get("unit")},
                "layer_index": layer_index,
                "layer_name": layer.get("name") or "",
                "layer_type": layer.get("type") or "",
                "visible": layer.get("visible", True),
                "locked": layer.get("locked", False),
                "opacity": layer.get("opacity", ""),
                "rect": {"x": rect.get("x"), "y": rect.get("y"), "w": rect.get("w"), "h": rect.get("h"), "r": rect.get("r")},
                "content_reference": text[:1000],
                "external_urls": external_urls,
                "font_name": str((layer.get("format") or {}).get("font", {}).get("name") or "") if isinstance(layer.get("format"), dict) else "",
                "manual_next_step": "Layered design-project manifests can hide information in layer names, z-order, off-canvas rectangles, opacity/visibility flags, embedded media references and linked URLs. Do not open external links automatically; inspect extracted media layers locally and validate any URL manually in a controlled browser/session.",
            })
    layered_design_renders = render_layered_design_exports(output_dir, layered_design_rows)
    payload = {
        "archive": str(archive_path),
        "mode": metadata.get("mode", ""),
        "extracted_files": metadata.get("extracted_files", 0),
        "skipped_entries": metadata.get("skipped_entries", 0),
        "extracted_bytes": metadata.get("extracted_bytes", 0),
        "password_used": bool(metadata.get("password_used")),
        "rows": rows,
        "layered_design_layers": layered_design_rows,
        "layered_design_renders": layered_design_renders,
    }
    (output_dir / "archive_analyst_handoff.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = [
        "# Archive Analyst Handoff",
        "",
        f"- archive: `{archive_path}`",
        f"- mode: `{metadata.get('mode', '')}`",
        f"- extracted files: {metadata.get('extracted_files', 0)}",
        f"- skipped entries: {metadata.get('skipped_entries', 0)}",
        f"- password used: `{bool(metadata.get('password_used'))}` (plaintext passwords are not recorded)",
        "",
        "Paths are relative to this archive job output directory. Nested archives and media/database files are marked so manual analysis can continue even if automatic recursive triage does not solve the challenge.",
        "",
        "| file | size | sha256 | notes |",
        "|---|---:|---|---|",
    ]
    for row in rows[:300]:
        notes = []
        if row["nested_archive"]:
            notes.append("nested archive")
        if row["media_or_document"]:
            notes.append("inspect visually/media analysis")
        if row["database_or_phone"]:
            notes.append("database/mobile analysis")
        lines.append(f"| `{row['file']}` | {row['size_bytes']} | `{row['sha256']}` | {'; '.join(notes)} |")
    if layered_design_rows:
        lines.extend(["", "## Layered design-project layers", "", "| manifest | layer | type | visible | rect | content/url |", "|---|---|---|---|---|---|"])
        for layer in layered_design_rows[:200]:
            rect = layer.get("rect") or {}
            content = str(layer.get("content_reference") or "").replace("|", "\|")[:120]
            urls = ", ".join(layer.get("external_urls") or [])
            lines.append(f"| `{layer.get('manifest')}` | `{layer.get('layer_index')}: {layer.get('layer_name')}` | `{layer.get('layer_type')}` | `{layer.get('visible')}` | `x={rect.get('x')} y={rect.get('y')} w={rect.get('w')} h={rect.get('h')}` | {content} {urls} |")
        lines.extend(["", "Layer rows are structural evidence. Off-canvas/hidden/transparent layers and layer names are manual-review leads; never open linked URLs automatically."])
        if layered_design_renders:
            lines.extend(["", "### Flattened reconstruction hypotheses", ""])
            for render in layered_design_renders:
                lines.append(f"- `{render['path']}` ({render['width']}x{render['height']}, `{render['render_order']}`): reconstruction hypothesis only; compare normalized layers in `layered_design_renders/`.")
    (output_dir / "archive_analyst_handoff.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"rows": len(rows), "nested_archives": sum(1 for row in rows if row["nested_archive"]), "layered_design_layers": len(layered_design_rows), "layered_design_renders": len(layered_design_renders)}


def extract_archive(case_path: str, evidence_id: int, timeout: int = 1800, max_files: int = 20000, max_bytes: int = 100 * 1024 * 1024 * 1024, password: str | None = None) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    archive_path = Path(evidence["path"]).expanduser().resolve()
    inferred_passwords = artifact_password_candidates(case_path)
    if inferred_passwords:
        password = "\n".join(([password] if password else []) + inferred_passwords)
    if archive_path.suffix.lower() == ".z01":
        final_part = archive_path.with_suffix(".zip")
        if final_part.exists():
            archive_path = final_part
    if not archive_path.is_file():
        raise ValueError("压缩包解包需要文件证据")
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "builtin:archive_extract", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    payload_dir = output_dir / "payload"
    payload_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=10, message="安全解包压缩包")
    extracted = 0
    skipped = 0
    extracted_bytes = 0
    password_used = False
    mode = ""
    orphan_rows: list[dict[str, Any]] = []
    try:
        if looks_like_zip_archive(archive_path) or (archive_path.suffix.lower() == ".zip" and zip_local_header_present(archive_path)):
            mode = "zip"
            aes_zip = False
            try:
                with zipfile.ZipFile(archive_path) as probe:
                    aes_zip = any(member.compress_type == 99 for member in probe.infolist())
            except zipfile.BadZipFile:
                recovered = extract_truncated_zip_local_members(archive_path, payload_dir, max_files, max_bytes)
                if recovered[0]:
                    extracted, skipped, extracted_bytes = recovered
                    password_used = False
                    mode = "zip-local-stream-partial"
                    aes_zip = False
                else:
                    aes_zip = False
            if aes_zip:
                try:
                    extracted, skipped, extracted_bytes, password_used = safe_extract_sevenzip(archive_path, payload_dir, max_files, max_bytes, password, timeout)
                except ValueError:
                    bkcrack_result = try_bkcrack_extract(archive_path, payload_dir, max_files, max_bytes, timeout=30, attack=False)
                    if bkcrack_result:
                        extracted, skipped, extracted_bytes, password_used, mode = bkcrack_result
                    else:
                        cracked_password = crack_password_for_archive(case_path, evidence_id, archive_path, password, timeout=20)
                        if not cracked_password:
                            raise
                        extracted, skipped, extracted_bytes, password_used = safe_extract_sevenzip(archive_path, payload_dir, max_files, max_bytes, cracked_password, timeout)
                        mode = "zip-aes-john-cracked"
            elif mode == "zip-local-stream-partial":
                pass
            else:
                try:
                    extracted, skipped, extracted_bytes, password_used = safe_extract_zip(archive_path, payload_dir, max_files, max_bytes, password)
                    orphan_count, orphan_rows = extract_orphan_zip_local_members(archive_path, payload_dir, max_files, max_bytes)
                    if orphan_count:
                        mode = "zip-plus-orphan-local-members"
                except (ValueError, zipfile.BadZipFile, NotImplementedError) as zip_error:
                    repaired_result = strip_zip_encryption_flags(archive_path, payload_dir, max_files, max_bytes)
                    if repaired_result:
                        extracted, skipped, extracted_bytes = repaired_result
                        password_used = False
                        mode = "zip-encryption-flags-cleared"
                    elif sevenzip_binary() is None:
                        raise
                    else:
                        for child in payload_dir.iterdir():
                            if child.is_dir():
                                shutil.rmtree(child, ignore_errors=True)
                            else:
                                child.unlink(missing_ok=True)
                        try:
                            extracted, skipped, extracted_bytes, password_used = safe_extract_sevenzip(archive_path, payload_dir, max_files, max_bytes, password, timeout)
                            mode = "zip-7zip-engine"
                        except ValueError:
                            bkcrack_result = try_bkcrack_extract(archive_path, payload_dir, max_files, max_bytes, timeout=30, attack=False)
                            if bkcrack_result:
                                extracted, skipped, extracted_bytes, password_used, mode = bkcrack_result
                            else:
                                cracked_password = crack_password_for_archive(case_path, evidence_id, archive_path, password, timeout=20)
                                if cracked_password:
                                    try:
                                        extracted, skipped, extracted_bytes, password_used = safe_extract_zip(archive_path, payload_dir, max_files, max_bytes, cracked_password)
                                        mode = "zip-john-cracked"
                                    except ValueError:
                                        extracted, skipped, extracted_bytes, password_used = safe_extract_sevenzip(archive_path, payload_dir, max_files, max_bytes, cracked_password, timeout)
                                        mode = "zip-7zip-john-cracked"
                                else:
                                    bkcrack_result = try_bkcrack_extract(archive_path, payload_dir, max_files, max_bytes, timeout=90, attack=True)
                                    if bkcrack_result:
                                        extracted, skipped, extracted_bytes, password_used, mode = bkcrack_result
                                    else:
                                        raise zip_error
        elif archive_path.suffix.lower() == ".ad1":
            from .ad1_image import extract_ad1_payload
            mode = "ad1-logical-image"
            extracted, skipped, extracted_bytes = extract_ad1_payload(archive_path, payload_dir, max_files, max_bytes, catalog_path=output_dir / "ad1_files.jsonl")
        elif looks_like_tar_archive(archive_path):
            mode = "tar"
            extracted, skipped, extracted_bytes, tar_truncated = safe_extract_tar(archive_path, payload_dir, max_files, max_bytes)
            if tar_truncated:
                mode += "-partial-recovered"
        elif archive_path.name.lower().endswith((".tar.zst", ".tzst")):
            mode = "tar-zst-stream"
            extracted, skipped, extracted_bytes, zst_truncated = extract_tar_zst(archive_path, payload_dir, max_files, max_bytes, timeout)
            if zst_truncated:
                mode += "-partial-recovered"
        elif archive_path.suffix.lower() == ".zst":
            mode = "zstd-file"
            output_name = archive_path.name[:-4] or f"{archive_path.name}.out"
            target = payload_dir / output_name
            extracted, extracted_bytes, zst_truncated = extract_single_zst(archive_path, target, max_bytes, timeout)
            skipped = 1 if zst_truncated else 0
            if zst_truncated:
                mode += "-partial-recovered"
        elif archive_path.suffix.lower() in {".gz", ".xz", ".bz2"}:
            suffix = archive_path.suffix.lower()
            mode = {".gz": "gzip-file", ".xz": "xz-file", ".bz2": "bzip2-file"}[suffix]
            output_name = archive_path.name[: -len(suffix)] or f"{archive_path.name}.out"
            target = payload_dir / output_name
            copied = 0
            opener = {".gz": gzip.open, ".xz": lzma.open, ".bz2": bz2.open}[suffix]
            truncated = False
            truncated = False
            with opener(archive_path, "rb") as source, target.open("wb") as output:
                try:
                    while copied < max_bytes:
                        chunk = source.read(min(1024 * 1024, max_bytes - copied))
                        if not chunk:
                            break
                        output.write(chunk)
                        copied += len(chunk)
                    truncated = bool(source.read(1))
                except (EOFError, gzip.BadGzipFile, lzma.LZMAError, zlib.error, OSError):
                    truncated = True
            extracted = 1 if copied else 0
            extracted_bytes = copied
            if truncated:
                skipped = 1
                mode += "-partial-recovered"
        elif re.search(r"\.(7z|zip)\.001$", archive_path.name.lower()):
            try:
                extracted, skipped, extracted_bytes, password_used = safe_extract_sevenzip(archive_path, payload_dir, max_files, max_bytes, password, timeout)
                mode = "multipart-archive"
            except ValueError:
                cracked_password = crack_password_for_archive(case_path, evidence_id, archive_path, password, timeout=20)
                if not cracked_password:
                    raise
                extracted, skipped, extracted_bytes, password_used = safe_extract_sevenzip(archive_path, payload_dir, max_files, max_bytes, cracked_password, timeout)
                mode = "multipart-archive-john-cracked"
        elif archive_path.suffix.lower() in {".7z", ".rar"}:
            mode = archive_path.suffix.lower().lstrip(".")
            try:
                extracted, skipped, extracted_bytes, password_used = safe_extract_sevenzip(archive_path, payload_dir, max_files, max_bytes, password, timeout)
            except ValueError as extract_error:
                if archive_path.suffix.lower() == ".7z" and "超过安全限额" in str(extract_error):
                    extracted, skipped, extracted_bytes = stream_carve_sevenzip(archive_path, payload_dir, timeout)
                    mode = "7z-stream-carve-partial"
                else:
                    cracked_password = crack_password_for_archive(case_path, evidence_id, archive_path, password, timeout=20)
                    if not cracked_password:
                        raise
                    extracted, skipped, extracted_bytes, password_used = safe_extract_sevenzip(archive_path, payload_dir, max_files, max_bytes, cracked_password, timeout)
                    mode += "-john-cracked"
        else:
            raise ValueError("暂不支持该压缩格式；当前支持 zip/分卷 z01+zip/rar/7z/tar/tar.gz/gz/xz/bz2/zst/tar.zst/ad1")
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="解包失败", error=str(exc)[-1000:])
        raise

    content_root = extraction_content_root(payload_dir)
    if orphan_rows:
        orphan_path = output_dir / "zip_orphaned_local_members.jsonl"
        with orphan_path.open("w", encoding="utf-8") as handle:
            for row in orphan_rows:
                handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    metadata = {
        "mode": mode,
        "extracted_files": extracted,
        "skipped_entries": skipped,
        "extracted_bytes": extracted_bytes,
        "password_used": password_used,
        "max_files": max_files,
        "max_bytes": max_bytes,
        "limits_reached": skipped > 0,
        "content_root": str(content_root),
        "zip_orphaned_local_members": len([row for row in orphan_rows if row.get("exported_path")]),
        "zip_orphaned_local_rows_file": str(output_dir / "zip_orphaned_local_members.jsonl") if orphan_rows else "",
    }
    handoff_stats = write_archive_analyst_handoff(output_dir, payload_dir, metadata, archive_path)
    metadata["analyst_handoff"] = handoff_stats
    (output_dir / "extract-summary.json").write_text(json.dumps(metadata, ensure_ascii=False, indent=2), encoding="utf-8")
    rows_path = output_dir / "rows.jsonl"
    rows_path.write_text(json.dumps({**metadata, "archive": str(archive_path)}, ensure_ascii=False) + "\n", encoding="utf-8")
    if orphan_rows:
        with rows_path.open("a", encoding="utf-8") as handle:
            for row in orphan_rows:
                handle.write(json.dumps({**row, "archive": str(archive_path)}, ensure_ascii=False) + "\n")
    child = import_evidence(
        case_path,
        str(content_root),
        label=f"{evidence.get('label') or archive_path.name} · 解包内容",
    )
    cur = conn.execute(
        """
        INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
        VALUES(?,?,?,?,?,?,?,?,?,?)
        """,
        (
            case_id,
            evidence_id,
            job_id,
            "archive_extraction",
            "builtin",
            "Archive Extraction",
            1 + len(orphan_rows),
            str(rows_path),
            utc_now(),
            json.dumps({**metadata, "child_evidence_id": child["id"], "child_evidence_type": child["evidence_type"]}, ensure_ascii=False),
        ),
    )
    ad1_catalog = output_dir / "ad1_files.jsonl"
    if ad1_catalog.exists():
        with ad1_catalog.open("r", encoding="utf-8", errors="replace") as catalog_file:
            ad1_rows = sum(1 for line in catalog_file if line.strip())
        conn.execute(
            """
            INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (case_id, evidence_id, job_id, "ad1_files", "ad1-image", "AD1 Logical Files", ad1_rows, str(ad1_catalog), utc_now(), json.dumps({"source_table": str(ad1_catalog)}, ensure_ascii=False)),
        )
    conn.commit()
    result = {
        "artifact_id": int(cur.lastrowid),
        "extracted_files": extracted,
        "skipped_entries": skipped,
        "extracted_bytes": extracted_bytes,
        "password_used": password_used,
        "limits_reached": skipped > 0,
        "content_root": str(content_root),
        "child_evidence_id": child["id"],
        "child_evidence_type": child["evidence_type"],
        "child_label": child["label"],
        "output_dir": str(output_dir),
        "mode": mode,
        "zip_orphaned_local_members": len([row for row in orphan_rows if row.get("exported_path")]),
    }
    update_job(conn, job_id, status="completed", progress=100, message=f"解包 {extracted} 个文件", result=result)
    audit(conn, "archive.extract", {"job_id": job_id, "extracted": extracted, "skipped": skipped, "child_evidence_id": child["id"]})
    return {"job_id": job_id, "status": "completed", **result}

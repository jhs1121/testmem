"""OneDrive/SharePoint sync-client forensic analysis.

Parses binary OneDrive ODL/ODLGZ records, unobfuscates strings with
ObfuscationStringMap.txt and, when available, general.keystore. The binary
record parser is a clean Python adaptation of the format logic published in
Yogesh Khatri's MIT-licensed OneDrive odl.py project, with additional
handoff-oriented fields. It never contacts OneDrive or executes evidence.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import re
import struct
import string
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import unpad
except Exception:
    AES = None
    unpad = None

ODL_EXTENSIONS = {".odl", ".odlgz", ".odlsent", ".aodl", ".aold"}
ODL_MAGIC = b"EBFGONED"
PRINTABLE = string.printable.replace("\\", "\\\\").replace("[", "\\[").replace("]", "\\]").encode()
ASCII_RE = re.compile(b"[{" + PRINTABLE + b"}]{4,}")
PATH_RE = re.compile(r"(?:[A-Za-z]:\\(?:[^\s\r\n<>|\\]{1,120}\\)*[^\s\r\n<>|\\]{1,120}|/Users/(?:[^\s\r\n<>|/]{1,120}/)*[^\s\r\n<>|/]{1,120})")
URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.I)
INTERESTING_RE = re.compile(r"upload|download|delete|remove|rename|move|error|fail|denied|share|sharing|sync root|added|created|modified", re.I)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def unix_ms(value: int) -> str:
    try:
        return datetime.fromtimestamp(value / 1000, tz=timezone.utc).isoformat().replace("+00:00", "Z")
    except Exception:
        return ""


def read_string(data: bytes, offset: int = 0) -> tuple[int, str]:
    if len(data) - offset < 4:
        return 4, ""
    size = struct.unpack_from("<I", data, offset)[0]
    if size == 0 or size > len(data) - offset - 4:
        return 4, ""
    return 4 + size, data[offset + 4:offset + 4 + size].decode("utf-8", "replace")


def guess_text_encoding(path: Path) -> str:
    try:
        head = path.read_bytes()[:4]
    except OSError:
        return "utf-16le"
    if len(head) == 4 and head[1] == 0 and head[3] == 0 and head[0] != 0 and head[2] != 0:
        return "utf-16le"
    return "utf-8"


def read_obfuscation_map(path: Path | None) -> dict[str, str]:
    if path is None or not path.is_file():
        return {}
    result: dict[str, str] = {}
    last_key = ""
    try:
        lines = path.read_text(encoding=guess_text_encoding(path), errors="replace").splitlines()
    except OSError:
        return {}
    for line in lines:
        line = line.rstrip("\n")
        terms = line.split("\t")
        if len(terms) == 2:
            if terms[0] not in result:
                result[terms[0]] = terms[1]
            last_key = terms[0]
        elif last_key and last_key in result:
            result[last_key] += "\n" + line
    return result


def load_keystore(path: Path | None) -> tuple[bytes, str]:
    if path is None or not path.is_file() or AES is None:
        return b"", ""
    try:
        obj = json.loads(path.read_text(encoding=guess_text_encoding(path), errors="replace"))
        encoded = str(obj[0].get("Key", ""))
        utf_type = "utf32" if encoded.endswith("\\u0000\\u0000") or encoded.endswith("\x00\x00") else "utf16"
        candidates = [encoded, encoded.rstrip("\x00"), encoded.replace("\\u0000", "")]
        for candidate in candidates:
            try:
                key = base64.b64decode(candidate)
                if key:
                    return key, utf_type
            except Exception:
                pass
    except Exception:
        pass
    return b"", ""


def decrypt_obfuscated(cipher_text: str, key: bytes, utf_type: str) -> str:
    if not key or AES is None or len(cipher_text) < 22:
        return ""
    remainder = len(cipher_text) % 4
    if remainder == 1:
        return ""
    if remainder in {2, 3}:
        cipher_text += "=" * (4 - remainder)
    try:
        cipher_text = cipher_text.replace("_", "/").replace("-", "+")
        encrypted = base64.b64decode(cipher_text)
    except Exception:
        return ""
    if not encrypted or len(encrypted) % 16:
        return ""
    try:
        plain = AES.new(key, AES.MODE_CBC, iv=b"\0" * 16).decrypt(encrypted)
        if unpad is not None:
            plain = unpad(plain, 16)
        encoding = "utf-32-le" if utf_type == "utf32" else "utf-16-le"
        return plain.decode(encoding)
    except Exception:
        return ""


def tokenized_replace(value: str, mapping: dict[str, str], key: bytes = b"", utf_type: str = "") -> str:
    tokens = ':\\.@%#&*|{}!?<>;:~()//"\''
    output = ""
    word = ""
    token = ""

    def flush_word() -> None:
        nonlocal output, word
        if not word:
            return
        decrypted = decrypt_obfuscated(word, key, utf_type)
        output += decrypted or mapping.get(word, word)
        word = ""

    def flush_token() -> None:
        nonlocal output, token
        if token:
            output += token
            token = ""

    for char in value:
        if char in tokens:
            flush_word()
            token += char
        else:
            flush_token()
            word += char
    flush_word()
    flush_token()
    return output


def extract_length_prefixed_strings(data: bytes) -> list[str]:
    values: list[str] = []
    pos = 0
    while pos + 4 <= len(data):
        size = struct.unpack_from("<I", data, pos)[0]
        if 0 < size <= len(data) - pos - 4 and size < 4096:
            raw = data[pos + 4:pos + 4 + size]
            try:
                value = raw.decode("utf-8")
                if value and all(char in string.printable or ord(char) >= 128 for char in value):
                    values.append(value.strip("\r\n"))
                    pos += 4 + size
                    continue
            except Exception:
                pass
        pos += 1
    if values:
        return values
    return [match.group().decode("utf-8", "replace") for match in ASCII_RE.finditer(data)]


def extract_params(data: bytes, mapping: dict[str, str], key: bytes, utf_type: str) -> tuple[list[str], list[str]]:
    raw_values = extract_length_prefixed_strings(data)
    decoded = [tokenized_replace(value, mapping, key, utf_type) for value in raw_values]
    return raw_values, decoded


def parse_v2_records(payload: bytes) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    pos = 0
    index = 1
    while pos + 56 <= len(payload):
        header = payload[pos:pos + 56]
        pos += 56
        if header[:4] != b"\xcc\xdd\xee\xff":
            break
        timestamp = struct.unpack_from("<Q", header, 8)[0]
        data_len = struct.unpack_from("<I", header, 48)[0]
        if data_len <= 4 or pos + data_len > len(payload):
            break
        data = payload[pos:pos + data_len]
        pos += data_len
        used, code_file = read_string(data)
        used += 4
        consumed, function = read_string(data, used)
        used += consumed
        rows.append({"index": index, "timestamp_ms": timestamp, "timestamp": unix_ms(timestamp), "code_file": code_file, "function": function, "params_data": data[used:] if used < len(data) else b"", "format_version": 2})
        index += 1
    return rows


def parse_v3_records(payload: bytes) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    pos = 0
    index = 1
    while pos + 32 <= len(payload):
        header = payload[pos:pos + 32]
        pos += 32
        if header[:4] != b"\xcc\xdd\xee\xff":
            break
        context_len = struct.unpack_from("<H", header, 4)[0]
        timestamp = struct.unpack_from("<Q", header, 8)[0]
        data_len = struct.unpack_from("<I", header, 24)[0]
        if data_len <= 4:
            break
        if context_len == 0:
            if pos + 24 > len(payload):
                break
            pos += 24
            body_len = data_len - 24
        else:
            if pos + context_len > len(payload):
                break
            pos += context_len
            body_len = data_len - context_len
        if body_len <= 0 or pos + body_len > len(payload):
            break
        data = payload[pos:pos + body_len]
        pos += body_len
        used, code_file = read_string(data)
        used += 4
        consumed, function = read_string(data, used)
        used += consumed
        rows.append({"index": index, "timestamp_ms": timestamp, "timestamp": unix_ms(timestamp), "code_file": code_file, "function": function, "params_data": data[used:] if used < len(data) else b"", "format_version": 3})
        index += 1
    return rows


def parse_odl_file(path: Path, mapping: dict[str, str], key: bytes = b"", utf_type: str = "") -> tuple[list[dict[str, Any]], dict[str, Any]]:
    try:
        raw = path.read_bytes()
    except OSError:
        return [], {"error": "read failed"}
    version = 2
    payload = raw
    onedrive_version = ""
    windows_version = ""
    compressed = False
    if raw.startswith(ODL_MAGIC) and len(raw) >= 0x100:
        version = struct.unpack_from("<I", raw, 8)[0]
        onedrive_version = raw[28:92].split(b"\0", 1)[0].decode("utf-8", "replace")
        windows_version = raw[92:156].split(b"\0", 1)[0].decode("utf-8", "replace")
        payload = raw[0x100:]
    if payload.startswith(b"\x1f\x8b"):
        try:
            payload = gzip.decompress(payload)
            compressed = True
        except Exception as exc:
            return [], {"error": f"gzip decompress failed: {exc}"}
    records = parse_v3_records(payload) if version == 3 else parse_v2_records(payload)
    rows: list[dict[str, Any]] = []
    for record in records:
        raw_values, decoded_values = extract_params(record.pop("params_data"), mapping, key, utf_type)
        decoded_text = " | ".join(value for value in decoded_values if value)
        raw_text = " | ".join(value for value in raw_values if value)
        paths = sorted(set(PATH_RE.findall(decoded_text)))[:20]
        urls = sorted(set(URL_RE.findall(decoded_text)))[:20]
        interesting = bool(INTERESTING_RE.search(decoded_text) or INTERESTING_RE.search(str(record.get("function", ""))))
        rows.append({
            "kind": "onedrive_sync_event",
            "severity": "medium" if interesting else "info",
            "source_file": str(path),
            "source_sha256": sha256_file(path),
            "log_file_index": record["index"],
            "timestamp": record["timestamp"],
            "format_version": record["format_version"],
            "code_file": record["code_file"],
            "function": record["function"],
            "params_obfuscated": raw_text[:10000],
            "params_decoded": decoded_text[:10000],
            "deobfuscated": decoded_text != raw_text,
            "path_indicators": paths,
            "url_indicators": urls,
            "answer_candidate": paths[0] if paths else decoded_text[:500],
            "manual_next_step": "Correlate timestamp, code function, decoded file path and sync-account folder with NTFS/USN/browser evidence. ODL records are client telemetry; validate upload/delete meaning with surrounding records before treating it as proof.",
        })
    meta = {"compressed": compressed, "format_version": version, "onedrive_version": onedrive_version, "windows_version": windows_version, "record_count": len(rows)}
    return rows, meta


def nearest_auxiliary(path: Path, filename: str, root: Path) -> Path | None:
    candidates = [path.parent / filename, path.parent.parent / filename if path.parent.parent != path.parent else path.parent / filename]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    try:
        for candidate in root.rglob(filename):
            if candidate.is_file():
                return candidate
    except OSError:
        pass
    return None


def discover_onedrive_logs(root: Path, max_files: int = 200) -> list[Path]:
    if root.is_file():
        return [root] if root.suffix.lower() in ODL_EXTENSIONS else []
    files: list[Path] = []
    try:
        for path in root.rglob("*"):
            if len(files) >= max_files:
                break
            lower = str(path).lower()
            if path.is_file() and path.suffix.lower() in ODL_EXTENSIONS and ("onedrive" in lower or "skydrive" in lower):
                files.append(path)
    except OSError:
        pass
    return files


def scan_onedrive(root: Path, output_dir: Path, max_files: int = 200) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    output_dir.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []
    file_meta: list[dict[str, Any]] = []
    files = discover_onedrive_logs(root, max_files=max_files)
    for path in files:
        mapping_path = nearest_auxiliary(path, "ObfuscationStringMap.txt", root)
        keystore_path = nearest_auxiliary(path, "general.keystore", root)
        mapping = read_obfuscation_map(mapping_path)
        key, utf_type = load_keystore(keystore_path)
        parsed, meta = parse_odl_file(path, mapping, key, utf_type)
        for row in parsed:
            row["obfuscation_map_path"] = str(mapping_path) if mapping_path else ""
            row["keystore_path"] = str(keystore_path) if keystore_path else ""
        rows.extend(parsed)
        meta.update({"file": str(path), "rows": len(parsed), "mapping_path": str(mapping_path) if mapping_path else "", "keystore_path": str(keystore_path) if keystore_path else ""})
        file_meta.append(meta)
    rows.sort(key=lambda row: row.get("timestamp", ""))
    rows_path = output_dir / "onedrive_sync_events.jsonl"
    with rows_path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
    csv_path = output_dir / "onedrive_sync_events.csv"
    with csv_path.open("w", encoding="utf-8") as handle:
        handle.write("timestamp,source_file,function,code_file,params_decoded\n")
        for row in rows:
            def esc(value: Any) -> str:
                return '"' + str(value).replace('"', '""').replace("\n", " ") + '"'
            handle.write(",".join([esc(row.get("timestamp", "")), esc(row.get("source_file", "")), esc(row.get("function", "")), esc(row.get("code_file", "")), esc(row.get("params_decoded", ""))]) + "\n")
    handoff = output_dir / "onedrive_analyst_handoff.md"
    interesting = [row for row in rows if row.get("severity") == "medium"]
    lines = [
        "# OneDrive sync analyst handoff",
        "",
        f"- JSONL rows: `{rows_path}`",
        f"- CSV timeline: `{csv_path}`",
        f"- ODL files discovered: `{len(files)}`; decoded events: `{len(rows)}`; interesting upload/download/delete/error events: `{len(interesting)}`",
        "",
        "Rows preserve source file SHA256, record index, code file/function, raw obfuscated parameters, decoded parameters, paths and URLs. Treat sync telemetry as an investigative lead and corroborate important upload/delete actions with USN/MFT/browser/cloud-account evidence.",
        "",
        "## Interesting events",
    ]
    for row in interesting[:100]:
        lines.append(f"- `{row.get('timestamp')}` `{row.get('function')}`: {str(row.get('params_decoded',''))[:300]}")
    handoff.write_text("\n".join(lines) + "\n", encoding="utf-8")
    summary = {"rows": len(rows), "files": len(files), "interesting_rows": len(interesting), "rows_path": str(rows_path), "csv_path": str(csv_path), "handoff_md": str(handoff), "file_metadata": file_meta[:50]}
    return rows, summary

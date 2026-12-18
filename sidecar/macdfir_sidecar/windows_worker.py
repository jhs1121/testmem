from __future__ import annotations

import base64
import binascii
import json
import re
import sqlite3
import struct
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import quote

from evtx import PyEvtxParser
from regipy.registry import RegistryHive
try:
    from mft import PyMftParser
except ImportError:
    PyMftParser = None

REGISTRY_NAMES = {"SAM", "SYSTEM", "SECURITY", "SOFTWARE", "NTUSER.DAT", "USRCLASS.DAT", "DEFAULT"}
MAX_SCAN_FILES = 5000
MAX_ROWS_PER_SOURCE = 100000


def append_jsonl(path: Path, rows: Iterator[dict[str, Any]]) -> int:
    count = 0
    with path.open("a", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
            count += 1
    return count


def file_header(path: Path, length: int = 16) -> bytes:
    try:
        with path.open("rb") as handle:
            return handle.read(length)
    except OSError:
        return b""


def candidate_kind(path: Path) -> str:
    if not path.is_file():
        return ""
    header = file_header(path)
    name = path.name.lower()
    if header.startswith(b"ElfFile\x00") or path.suffix.lower() == ".evtx":
        return "evtx"
    if header.startswith(b"regf") or path.name.upper() in REGISTRY_NAMES:
        return "registry"
    if header.startswith(b"SQLite format 3\x00") and name in {"history", "places.sqlite"}:
        return "browser"
    if name.startswith("$mft") or (header.startswith(b"FILE") and path.stat().st_size >= 1024):
        return "mft"
    if name == "$j" or "usnjrnl" in name:
        return "usn"
    return ""


def iter_candidates(input_path: Path) -> Iterator[Path]:
    if input_path.is_file():
        yield input_path
        return
    scanned = 0
    for child in sorted(input_path.rglob("*")):
        if scanned >= MAX_SCAN_FILES:
            break
        if not child.is_file():
            continue
        scanned += 1
        yield child


def compact_value(value: Any, depth: int = 0) -> Any:
    if depth >= 4:
        return str(value)[:2048]
    if isinstance(value, str):
        return value if len(value) <= 4096 else value[:4096] + "…[truncated]"
    if isinstance(value, bytes):
        text = repr(value)
        return text if len(text) <= 4096 else text[:4096] + "…[truncated]"
    if isinstance(value, list):
        return [compact_value(item, depth + 1) for item in value[:50]]
    if isinstance(value, tuple):
        return [compact_value(item, depth + 1) for item in list(value)[:50]]
    if isinstance(value, dict):
        return {str(key)[:120]: compact_value(item, depth + 1) for key, item in list(value.items())[:80]}
    return value


def parse_json_data(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            value = json.loads(raw)
            return value if isinstance(value, dict) else {}
        except json.JSONDecodeError:
            return {}
    return {}


def flatten_event(event: dict[str, Any], source: Path) -> dict[str, Any]:
    data = parse_json_data(event.get("data"))
    event_data = data.get("Event") or {}
    system = event_data.get("System") or {}
    provider = system.get("Provider") or {}
    provider_attributes = provider.get("#attributes") or {}
    execution = system.get("Execution") or {}
    execution_attributes = execution.get("#attributes") or {}
    time_created = system.get("TimeCreated") or {}
    time_attributes = time_created.get("#attributes") or {}
    event_data_values = event_data.get("EventData") or event_data.get("UserData") or {}
    row = {
        "timestamp": event.get("timestamp") or time_attributes.get("SystemTime"),
        "event_record_id": event.get("event_record_id") or system.get("EventRecordID"),
        "event_id": system.get("EventID"),
        "channel": system.get("Channel"),
        "computer": system.get("Computer"),
        "provider": provider_attributes.get("Name"),
        "provider_guid": provider_attributes.get("Guid"),
        "level": system.get("Level"),
        "task": system.get("Task"),
        "opcode": system.get("Opcode"),
        "keywords": system.get("Keywords"),
        "process_id": execution_attributes.get("ProcessID"),
        "thread_id": execution_attributes.get("ThreadID"),
        "recovered": event.get("recovered"),
        "source_file": str(source),
    }
    if isinstance(event_data_values, dict):
        for key, value in event_data_values.items():
            clean_key = str(key).replace("#", "").replace("@", "")[:80]
            if clean_key and clean_key not in row:
                row[f"data_{clean_key}"] = compact_value(value)
    return row


def parse_evtx_file(path: Path, max_rows: int) -> tuple[list[dict[str, Any]], str]:
    rows: list[dict[str, Any]] = []
    error = ""
    try:
        parser = PyEvtxParser(str(path), skip_errors=True)
        for record in parser.records_json():
            rows.append(flatten_event(record, path))
            if len(rows) >= max_rows:
                break
    except Exception as exc:
        error = str(exc)[-1000:]
    return rows, error


def parse_registry_file(path: Path, max_rows: int) -> tuple[list[dict[str, Any]], str]:
    rows: list[dict[str, Any]] = []
    error = ""
    try:
        hive = RegistryHive(str(path))
        hive_type = getattr(hive, "hive_type", "")
        for subkey in hive.recurse_subkeys(as_json=True):
            item = subkey.to_dict() if hasattr(subkey, "to_dict") else dict(subkey)
            values = []
            for value in item.get("values") or []:
                if isinstance(value, dict):
                    values.append(value)
                else:
                    values.append({"name": getattr(value, "name", ""), "value": compact_value(getattr(value, "value", "")), "value_type": getattr(value, "value_type", "")})
            row = {
                "timestamp": item.get("timestamp"),
                "key_path": item.get("path"),
                "key_name": item.get("subkey_name"),
                "values_count": item.get("values_count"),
                "values": [compact_value(value) for value in values[:100]],
                "hive_type": hive_type,
                "source_file": str(path),
            }
            rows.append(row)
            if len(rows) >= max_rows:
                break
    except Exception as exc:
        error = str(exc)[-1000:]
    return rows, error


ASCII_STRING_RE = re.compile(rb"[ -~]{8,400}")
UTF16LE_STRING_RE = re.compile(rb"(?:[ -~]\x00){8,400}")
FLAG_RE = re.compile(r"(?i)(?:flagy|flag|ctf|dasctf|nssctf|cyberpeace)\{[^\r\n\t\x00{}]{4,180}\}")


def xor_encoded_text(text: str, key_bytes: bytes) -> str:
    raw = text.encode("latin1", "ignore")
    if not key_bytes:
        return ""
    return bytes(value ^ key_bytes[index % len(key_bytes)] for index, value in enumerate(raw)).decode("latin1", "ignore")


def decode_archive_confession(encoded_name: str) -> dict[str, Any]:
    """Decode archive filenames used as self-describing covert notes.

    Public triage images have used base64-encoded archive names containing a
    plaintext confession such as ``Encoding: XOR with 01`` and an encoded flag.
    Keep the raw and intermediate values so an analyst can reproduce each step.
    """
    row: dict[str, Any] = {"base64_filename": encoded_name}
    padded = encoded_name + "=" * ((4 - len(encoded_name) % 4) % 4)
    try:
        decoded = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        row["status"] = "not-valid-base64"
        return row
    row["decoded_bytes_hex"] = decoded[:256].hex()
    text = decoded.decode("utf-8", "replace")
    row["decoded_text"] = text
    encoding = re.search(r"(?im)^\s*Encoding\s*:\s*XOR\s+with\s+([0-9A-Fa-fxX]+)\s*$", text)
    encoded_flag = re.search(r"(?im)^\s*Encoded\s+Flag\s*:\s*([^\r\n]+)\s*$", text)
    if encoded_flag:
        row["encoded_flag"] = encoded_flag.group(1).strip()
    if encoding and encoded_flag:
        key_text = encoding.group(1).strip()
        try:
            key_bytes = bytes.fromhex(key_text[2:] if key_text.lower().startswith("0x") else key_text)
        except ValueError:
            key_bytes = key_text.encode("latin1", "ignore")
        plaintext = xor_encoded_text(row["encoded_flag"], key_bytes)
        row["xor_key_hex"] = key_bytes.hex()
        row["xor_plaintext"] = plaintext
        match = FLAG_RE.search(plaintext)
        if match:
            row["flag_candidate"] = match.group(0)
            row["status"] = "flag-decoded"
        else:
            row["status"] = "xor-decoded"
    else:
        match = FLAG_RE.search(text)
        if match:
            row["flag_candidate"] = match.group(0)
            row["status"] = "flag-in-decoded-name"
        else:
            row["status"] = "decoded"
    return row


def scan_registry_transaction_log(path: Path, max_strings: int = 20000) -> tuple[list[dict[str, Any]], str]:
    rows: list[dict[str, Any]] = []
    error = ""
    try:
        data = path.read_bytes()
    except OSError as exc:
        return rows, str(exc)
    seen: set[str] = set()
    try:
        string_matches = [(match.start(), match.group().decode("latin1", "ignore"), "ascii") for match in ASCII_STRING_RE.finditer(data)]
        string_matches.extend((match.start(), match.group().decode("utf-16le", "ignore"), "utf16le") for match in UTF16LE_STRING_RE.finditer(data))
        for offset, text, string_encoding in sorted(string_matches):
            if len(rows) >= max_strings:
                break
            if not re.search(r"(?i)\.(zip|rar|7z)\b", text):
                continue
            archive_paths = re.findall(r"(?i)(?:[A-Za-z]:\\|\\\\)?[^\s\"'<>|]{8,260}?\.(?:zip|rar|7z)", text)
            for archive_path in archive_paths:
                if archive_path in seen:
                    continue
                seen.add(archive_path)
                basename = archive_path.replace("/", "\\").rsplit("\\", 1)[-1]
                stem = basename.rsplit(".", 1)[0]
                row = {
                    "kind": "registry_transaction_archive_name",
                    "source_file": str(path),
                    "offset": offset,
                    "string_encoding": string_encoding,
                    "raw_string": text[:1000],
                    "archive_path": archive_path,
                    "archive_name": basename,
                    "archive_name_sha256": __import__("hashlib").sha256(basename.encode("utf-8", "ignore")).hexdigest(),
                }
                if re.fullmatch(r"[A-Za-z0-9+/]{20,240}={0,2}", stem):
                    row.update(decode_archive_confession(stem))
                direct_flag = FLAG_RE.search(text)
                if direct_flag and not row.get("flag_candidate"):
                    row["flag_candidate"] = direct_flag.group(0)
                rows.append(row)
    except Exception as exc:
        error = str(exc)[-1000:]
    return rows, error


def iter_registry_transaction_logs(input_path: Path) -> Iterator[Path]:
    candidates: list[Path] = []
    if input_path.is_file():
        name = input_path.name.lower()
        if name.endswith((".log1", ".log2")):
            candidates.append(input_path)
        else:
            for suffix in (".LOG1", ".LOG2", ".log1", ".log2"):
                sibling = input_path.with_name(input_path.name + suffix)
                if sibling.is_file():
                    candidates.append(sibling)
    elif input_path.is_dir():
        scanned = 0
        for child in sorted(input_path.rglob("*")):
            if scanned >= MAX_SCAN_FILES:
                break
            if child.is_file():
                scanned += 1
                if child.name.lower().endswith((".log1", ".log2")) and child.stat().st_size <= 512 * 1024 * 1024:
                    candidates.append(child)
    seen: set[Path] = set()
    for path in candidates:
        try:
            resolved = path.resolve()
        except OSError:
            resolved = path
        if resolved not in seen:
            seen.add(resolved)
            yield path


def write_registry_log_handoff(output_dir: Path, rows: list[dict[str, Any]]) -> str:
    if not rows:
        return ""
    path = output_dir / "registry_transaction_log_handoff.md"
    lines = [
        "# Registry transaction-log analyst handoff",
        "",
        "These strings came from dirty/uncommitted `.LOG1`/`.LOG2` registry transaction data, not necessarily the committed hive keys.",
        "",
    ]
    for row in rows[:100]:
        lines.append(f"## `{row.get('archive_path')}`")
        lines.append(f"- source `{row.get('source_file')}` offset `{row.get('offset')}`")
        lines.append(f"- archive name SHA256 `{row.get('archive_name_sha256')}`")
        if row.get("decoded_text"):
            lines.append("- base64-decoded filename text:")
            lines.append("```text")
            lines.append(str(row.get("decoded_text"))[:1200])
            lines.append("```")
        if row.get("xor_plaintext"):
            lines.append(f"- XOR key hex `{row.get('xor_key_hex')}` plaintext `{row.get('xor_plaintext')}`")
        if row.get("flag_candidate"):
            lines.append(f"- flag candidate `{row.get('flag_candidate')}`")
        lines.append("")
    lines.append("Manual next step: replay the base64 and XOR transforms exactly as recorded, then inspect the recovered archive filename/path in the original filesystem or triage collection.")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(path)

def chrome_time(value: Any) -> Any:
    if not isinstance(value, (int, float)) or value <= 0:
        return value
    try:
        return (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=value)).isoformat()
    except (OverflowError, ValueError):
        return value


def unix_micro_time(value: Any) -> Any:
    if not isinstance(value, (int, float)) or value <= 0:
        return value
    try:
        return datetime.fromtimestamp(value / 1_000_000, tz=timezone.utc).isoformat()
    except (OverflowError, ValueError):
        return value


def connect_sqlite_readonly(path: Path) -> sqlite3.Connection:
    quoted = quote(str(path.resolve()), safe="/")
    conn = sqlite3.connect(f"file:{quoted}?mode=ro&immutable=1", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def table_exists(conn: sqlite3.Connection, name: str) -> bool:
    return bool(conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone())


def table_columns(conn: sqlite3.Connection, name: str) -> set[str]:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({name})").fetchall()}


def parse_chrome_history(conn: sqlite3.Connection, source: Path, max_rows: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    history: list[dict[str, Any]] = []
    downloads: list[dict[str, Any]] = []
    if table_exists(conn, "visits") and table_exists(conn, "urls"):
        query = """
        SELECT visits.id AS visit_id, visits.visit_time, visits.transition, visits.visit_duration,
               urls.url, urls.title, urls.visit_count, urls.typed_count
        FROM visits JOIN urls ON urls.id=visits.url
        ORDER BY visits.visit_time DESC LIMIT ?
        """
        for row in conn.execute(query, (max_rows,)).fetchall():
            history.append({
                "browser": "chromium",
                "timestamp": chrome_time(row["visit_time"]),
                "url": row["url"],
                "title": row["title"],
                "visit_count": row["visit_count"],
                "typed_count": row["typed_count"],
                "transition": row["transition"],
                "visit_duration_us": row["visit_duration"],
                "source_file": str(source),
            })
    elif table_exists(conn, "urls"):
        for row in conn.execute("SELECT * FROM urls ORDER BY last_visit_time DESC LIMIT ?", (max_rows,)).fetchall():
            history.append({
                "browser": "chromium",
                "timestamp": chrome_time(row["last_visit_time"]),
                "url": row["url"],
                "title": row["title"],
                "visit_count": row["visit_count"],
                "typed_count": row["typed_count"],
                "source_file": str(source),
            })
    if table_exists(conn, "downloads"):
        columns = table_columns(conn, "downloads")
        for row in conn.execute("SELECT * FROM downloads LIMIT ?", (max_rows,)).fetchall():
            item = {key: compact_value(row[key]) for key in row.keys()}
            for key in list(item):
                if key.endswith("_time"):
                    item[key] = chrome_time(item[key])
            item["browser"] = "chromium"
            item["source_file"] = str(source)
            item["columns"] = sorted(columns)
            downloads.append(item)
    return history, downloads


def parse_firefox_history(conn: sqlite3.Connection, source: Path, max_rows: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    history: list[dict[str, Any]] = []
    if table_exists(conn, "moz_historyvisits") and table_exists(conn, "moz_places"):
        query = """
        SELECT h.id AS visit_id, h.visit_date, h.visit_type,
               p.url, p.title, p.visit_count, p.last_visit_date
        FROM moz_historyvisits h JOIN moz_places p ON p.id=h.place_id
        ORDER BY h.visit_date DESC LIMIT ?
        """
        for row in conn.execute(query, (max_rows,)).fetchall():
            history.append({
                "browser": "firefox",
                "timestamp": unix_micro_time(row["visit_date"]),
                "url": row["url"],
                "title": row["title"],
                "visit_count": row["visit_count"],
                "visit_type": row["visit_type"],
                "last_visit_time": unix_micro_time(row["last_visit_date"]),
                "source_file": str(source),
            })
    elif table_exists(conn, "moz_places"):
        for row in conn.execute("SELECT * FROM moz_places ORDER BY last_visit_date DESC LIMIT ?", (max_rows,)).fetchall():
            history.append({
                "browser": "firefox",
                "timestamp": unix_micro_time(row["last_visit_date"]),
                "url": row["url"],
                "title": row["title"],
                "visit_count": row["visit_count"],
                "source_file": str(source),
            })
    return history, []


def parse_browser_file(path: Path, max_rows: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str]:
    try:
        conn = connect_sqlite_readonly(path)
        try:
            tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "moz_places" in tables:
                history, downloads = parse_firefox_history(conn, path, max_rows)
            else:
                history, downloads = parse_chrome_history(conn, path, max_rows)
            return history, downloads, ""
        finally:
            conn.close()
    except Exception as exc:
        return [], [], str(exc)[-1000:]


def flatten_mft_entry(raw: str, source: Path) -> dict[str, Any]:
    try:
        item = json.loads(raw)
    except json.JSONDecodeError:
        return {"source_file": str(source), "parse_error": "invalid MFT JSON entry"}
    header = item.get("header") or {}
    standard: dict[str, Any] = {}
    filename: dict[str, Any] = {}
    data_sizes = []
    attribute_types = []
    for attribute in item.get("attributes") or []:
        attr_header = attribute.get("header") or {}
        attr_data = attribute.get("data") or {}
        attr_type = str(attr_header.get("type_code") or "")
        attribute_types.append(attr_type)
        if attr_type == "StandardInformation" and isinstance(attr_data, dict):
            standard = attr_data
        elif attr_type == "FileName" and isinstance(attr_data, dict):
            filename = attr_data
        elif attr_type.upper() == "DATA":
            residential = attr_header.get("residential_header") or {}
            try:
                data_sizes.append(int(residential.get("file_size") or 0))
            except (TypeError, ValueError):
                pass
    parent = filename.get("parent") or {}
    allocated = "ALLOCATED" in str(header.get("flags") or "")
    return {
        "record_number": header.get("record_number"),
        "sequence": header.get("sequence"),
        "allocated": allocated,
        "deleted": not allocated,
        "flags": header.get("flags"),
        "path": filename.get("name"),
        "name": filename.get("name"),
        "parent_record": parent.get("entry"),
        "logical_size": filename.get("logical_size"),
        "physical_size": filename.get("physical_size"),
        "data_size": max(data_sizes) if data_sizes else filename.get("logical_size"),
        "created": filename.get("created") or standard.get("created"),
        "modified": filename.get("modified") or standard.get("modified"),
        "mft_modified": filename.get("mft_modified") or standard.get("mft_modified"),
        "accessed": filename.get("accessed") or standard.get("accessed"),
        "file_flags": filename.get("flags") or standard.get("file_flags"),
        "attribute_types": attribute_types,
        "valid_fixup": item.get("valid_fixup"),
        "source_file": str(source),
    }


def iso_value(value: Any) -> Any:
    return value.isoformat() if hasattr(value, "isoformat") else value


def parse_mft_file(path: Path, max_rows: int) -> tuple[list[dict[str, Any]], str]:
    if PyMftParser is None:
        return [], "mft python package unavailable"
    rows: list[dict[str, Any]] = []
    error = ""
    try:
        parser = PyMftParser(str(path), skip_errors=True)
        for entry in parser.entries():
            standard = None
            filename = None
            data_sizes = []
            attribute_types = []
            try:
                attributes = entry.attributes()
            except Exception:
                attributes = []
            for attribute in attributes:
                type_name = str(getattr(attribute, "type_name", ""))
                attribute_types.append(type_name)
                content = getattr(attribute, "attribute_content", None)
                if type_name == "StandardInformation":
                    standard = content
                elif type_name == "FileName":
                    filename = content
                elif type_name.upper() == "DATA":
                    try:
                        data_sizes.append(int(getattr(content, "file_size", 0) or 0))
                    except (TypeError, ValueError):
                        pass
            rows.append({
                "record_number": getattr(entry, "entry_id", None),
                "sequence": getattr(entry, "sequence", None),
                "allocated": bool(getattr(entry, "is_allocated", False)),
                "deleted": not bool(getattr(entry, "is_allocated", False)),
                "is_directory": bool(getattr(entry, "is_dir", False)),
                "flags": getattr(entry, "flags", None),
                "path": getattr(entry, "full_path", "") or getattr(filename, "name", ""),
                "name": getattr(filename, "name", "") or str(getattr(entry, "full_path", "")).rsplit("/", 1)[-1],
                "parent_record": getattr(filename, "parent_entry_id", None),
                "parent_sequence": getattr(filename, "parent_entry_sequence", None),
                "logical_size": getattr(filename, "logical_size", None),
                "physical_size": getattr(filename, "physical_size", None),
                "file_size": getattr(entry, "file_size", None),
                "data_size": max(data_sizes) if data_sizes else getattr(filename, "logical_size", None),
                "created": iso_value(getattr(filename, "created", None) or getattr(standard, "created", None)),
                "modified": iso_value(getattr(filename, "modified", None) or getattr(standard, "modified", None)),
                "mft_modified": iso_value(getattr(filename, "mft_modified", None) or getattr(standard, "mft_modified", None)),
                "accessed": iso_value(getattr(filename, "accessed", None) or getattr(standard, "accessed", None)),
                "file_flags": getattr(filename, "flags", None) or getattr(standard, "file_flags", None),
                "attribute_types": attribute_types,
                "valid_fixup": getattr(entry, "valid_fixup", None),
                "source_file": str(path),
            })
            if len(rows) >= max_rows:
                break
    except Exception as exc:
        error = str(exc)[-1000:]
    return rows, error


USN_REASONS = [
    (0x00000001, "data_overwrite"),
    (0x00000002, "data_extend"),
    (0x00000004, "data_truncation"),
    (0x00000010, "named_data_overwrite"),
    (0x00000020, "named_data_extend"),
    (0x00000040, "named_data_truncation"),
    (0x00000100, "file_create"),
    (0x00000200, "file_delete"),
    (0x00000400, "ea_change"),
    (0x00000800, "security_change"),
    (0x00001000, "rename_old_name"),
    (0x00002000, "rename_new_name"),
    (0x00004000, "indexable_change"),
    (0x00008000, "basic_info_change"),
    (0x00010000, "hard_link_change"),
    (0x00020000, "compression_change"),
    (0x00040000, "encryption_change"),
    (0x00080000, "object_id_change"),
    (0x00100000, "reparse_point_change"),
    (0x00200000, "stream_change"),
    (0x80000000, "close"),
]


def filetime_iso(value: int) -> str:
    try:
        return (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=value / 10)).isoformat()
    except (OverflowError, ValueError):
        return ""


def parse_usn_journal(path: Path, max_rows: int, max_scan_bytes: int = 512 * 1024 * 1024) -> tuple[list[dict[str, Any]], str]:
    rows: list[dict[str, Any]] = []
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            data = handle.read(min(size, max_scan_bytes))
    except OSError as exc:
        return [], str(exc)[-1000:]
    offset = 0
    while offset + 60 <= len(data) and len(rows) < max_rows:
        record_length, major, minor = struct.unpack_from("<IHH", data, offset)
        valid = major == 2 and 60 <= record_length <= 1024 * 1024 and offset + record_length <= len(data)
        if valid:
            file_reference, parent_reference, usn, timestamp_raw, reason, source_info, security_id, attributes, filename_length, filename_offset = struct.unpack_from("<QQQqIIIIHH", data, offset + 8)
            valid = 0 < filename_length <= 520 and 56 <= filename_offset < record_length and filename_offset + filename_length <= record_length
        if not valid:
            if data[offset:offset + 8] == b"\x00" * 8:
                match = re_search_nonzero(data, offset + 8)
                if match < 0:
                    break
                offset = max(match - (match % 8), offset + 8)
            else:
                offset += 8
            continue
        filename = data[offset + filename_offset:offset + filename_offset + filename_length].decode("utf-16le", errors="replace")
        reason_names = [name for bit, name in USN_REASONS if reason & bit]
        rows.append({
            "timestamp": filetime_iso(timestamp_raw),
            "usn": usn,
            "file_reference": file_reference,
            "file_record_number": file_reference & 0xFFFFFFFFFFFF,
            "file_sequence": file_reference >> 48,
            "parent_reference": parent_reference,
            "parent_record_number": parent_reference & 0xFFFFFFFFFFFF,
            "parent_sequence": parent_reference >> 48,
            "name": filename,
            "reason": reason,
            "reasons": reason_names,
            "source_info": source_info,
            "security_id": security_id,
            "file_attributes": attributes,
            "record_length": record_length,
            "journal_offset": offset,
            "major_version": major,
            "minor_version": minor,
            "source_file": str(path),
        })
        offset += (record_length + 7) & ~7
    return rows, ""


def re_search_nonzero(data: bytes, start: int) -> int:
    chunk_size = 1024 * 1024
    position = start
    zeroes = b"\x00" * 4096
    while position < len(data):
        chunk = data[position:position + chunk_size]
        index = 0
        while index < len(chunk):
            if chunk[index:index + 4096] == zeroes[:len(chunk[index:index + 4096])]:
                index += 4096
                continue
            sub = chunk[index:index + 4096]
            for sub_index, value in enumerate(sub):
                if value:
                    return position + index + sub_index
            index += 4096
        position += len(chunk)
    return -1


def enrich_usn_with_mft(output_paths: dict[str, Path]) -> int:
    mft_path = output_paths.get("mft")
    usn_path = output_paths.get("usn")
    if not mft_path or not usn_path or not mft_path.exists() or not usn_path.exists() or usn_path.stat().st_size == 0:
        return 0
    records: dict[int, dict[str, Any]] = {}
    try:
        with mft_path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                try:
                    row = json.loads(line)
                    record = int(row.get("record_number"))
                except (json.JSONDecodeError, TypeError, ValueError):
                    continue
                records[record] = {
                    "mft_path": row.get("path"),
                    "mft_allocated": row.get("allocated"),
                    "mft_deleted": row.get("deleted"),
                    "mft_is_directory": row.get("is_directory"),
                    "mft_file_size": row.get("file_size") or row.get("data_size"),
                }
    except OSError:
        return 0
    if not records:
        return 0
    enriched = 0
    temp_path = usn_path.with_suffix(".jsonl.tmp")
    try:
        with usn_path.open("r", encoding="utf-8", errors="replace") as source, temp_path.open("w", encoding="utf-8") as target:
            for line in source:
                try:
                    row = json.loads(line)
                    record = int(row.get("file_record_number"))
                except (json.JSONDecodeError, TypeError, ValueError):
                    target.write(line)
                    continue
                match = records.get(record)
                if match:
                    row.update(match)
                    enriched += 1
                try:
                    parent_match = records.get(int(row.get("parent_record_number")))
                except (TypeError, ValueError):
                    parent_match = None
                if parent_match:
                    row["parent_mft_path"] = parent_match.get("mft_path")
                target.write(json.dumps(row, ensure_ascii=False) + "\n")
        temp_path.replace(usn_path)
    except OSError:
        temp_path.unlink(missing_ok=True)
        return 0
    return enriched


def main() -> int:
    if len(sys.argv) not in {3, 4}:
        print("usage: windows_worker.py input_path output_dir [max_rows_per_source]", file=sys.stderr)
        return 2
    input_path = Path(sys.argv[1])
    output_dir = Path(sys.argv[2])
    output_dir.mkdir(parents=True, exist_ok=True)
    max_rows = int(sys.argv[3]) if len(sys.argv) == 4 else MAX_ROWS_PER_SOURCE

    output_paths = {
        "evtx": output_dir / "windows_evtx_events.jsonl",
        "registry": output_dir / "windows_registry_keys.jsonl",
        "browser": output_dir / "browser_history.jsonl",
        "downloads": output_dir / "browser_downloads.jsonl",
        "mft": output_dir / "windows_mft_entries.jsonl",
        "usn": output_dir / "windows_usn_journal.jsonl",
        "registry_logs": output_dir / "windows_registry_transaction_logs.jsonl",
    }
    for output_path in [*output_paths.values(), output_dir / "windows_artifact_sources.jsonl"]:
        if output_path.exists():
            output_path.unlink()
    row_counts = {"evtx": 0, "registry": 0, "browser": 0, "downloads": 0, "mft": 0, "usn": 0, "registry_logs": 0}
    sources: list[dict[str, Any]] = []
    counts = {"candidate_files": 0, "parsed_files": 0, "errors": 0, "skipped_files": 0}

    for path in iter_candidates(input_path):
        kind = candidate_kind(path)
        if not kind:
            counts["skipped_files"] += 1
            continue
        counts["candidate_files"] += 1
        source_info: dict[str, Any] = {"path": str(path), "kind": kind, "size_bytes": path.stat().st_size}
        if kind == "evtx":
            rows, error = parse_evtx_file(path, max_rows)
            row_counts["evtx"] += append_jsonl(output_paths["evtx"], iter(rows))
            source_info["rows"] = len(rows)
        elif kind == "registry":
            rows, error = parse_registry_file(path, max_rows)
            row_counts["registry"] += append_jsonl(output_paths["registry"], iter(rows))
            source_info["rows"] = len(rows)
        elif kind == "browser":
            history, downloads, error = parse_browser_file(path, max_rows)
            row_counts["browser"] += append_jsonl(output_paths["browser"], iter(history))
            row_counts["downloads"] += append_jsonl(output_paths["downloads"], iter(downloads))
            source_info["rows"] = len(history) + len(downloads)
        elif kind == "usn":
            rows, error = parse_usn_journal(path, max_rows)
            row_counts["usn"] += append_jsonl(output_paths["usn"], iter(rows))
            source_info["rows"] = len(rows)
        else:
            rows, error = parse_mft_file(path, max_rows)
            row_counts["mft"] += append_jsonl(output_paths["mft"], iter(rows))
            source_info["rows"] = len(rows)
        source_info["error"] = error
        if error:
            counts["errors"] += 1
        else:
            counts["parsed_files"] += 1
        sources.append(source_info)

    registry_log_rows: list[dict[str, Any]] = []
    registry_log_errors: list[dict[str, str]] = []
    for log_path in iter_registry_transaction_logs(input_path):
        rows, error = scan_registry_transaction_log(log_path)
        registry_log_rows.extend(rows)
        if error:
            registry_log_errors.append({"path": str(log_path), "error": error})
    row_counts["registry_logs"] += append_jsonl(output_paths["registry_logs"], iter(registry_log_rows))
    registry_log_handoff = write_registry_log_handoff(output_dir, registry_log_rows)

    for output_path in output_paths.values():
        if not output_path.exists():
            output_path.write_text("", encoding="utf-8")
    usn_enriched = enrich_usn_with_mft(output_paths)
    output_counts = {
        "windows_evtx_events.jsonl": row_counts["evtx"],
        "windows_registry_keys.jsonl": row_counts["registry"],
        "browser_history.jsonl": row_counts["browser"],
        "browser_downloads.jsonl": row_counts["downloads"],
        "windows_mft_entries.jsonl": row_counts["mft"],
        "windows_usn_journal.jsonl": row_counts["usn"],
        "windows_registry_transaction_logs.jsonl": row_counts["registry_logs"],
        "windows_artifact_sources.jsonl": append_jsonl(output_dir / "windows_artifact_sources.jsonl", iter(sources)),
    }
    summary = {
        "status": "completed",
        **counts,
        "evtx_events": row_counts["evtx"],
        "registry_keys": row_counts["registry"],
        "browser_history_rows": row_counts["browser"],
        "browser_download_rows": row_counts["downloads"],
        "mft_entries": row_counts["mft"],
        "usn_records": row_counts["usn"],
        "registry_transaction_log_rows": row_counts["registry_logs"],
        "registry_transaction_log_flag_candidates": sum(1 for row in registry_log_rows if row.get("flag_candidate")),
        "registry_transaction_log_handoff": registry_log_handoff,
        "registry_transaction_log_errors": len(registry_log_errors),
        "usn_mft_enriched": usn_enriched,
        "output_counts": output_counts,
    }
    (output_dir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

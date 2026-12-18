from __future__ import annotations

import base64
import hashlib
import json
import os
import plistlib
import re
import shutil
import sqlite3
import tempfile
import time
import urllib.parse
import xml.etree.ElementTree as ET
import zlib
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job
from .sqlcipher import decrypt_sqlcipher_auto, entropy as byte_entropy, is_probable_sqlcipher, decrypt_sqlcipher_db, sqlite_output_valid, probe_sqlcipher_first_page
from .wechat_dat import decrypt_wechat_dat
from .wechat4_media import scan_wechat4_dat_files
from .wechat_sqlite import parse_wechat_sqlite_database
from .mmkv_forensics import iter_mmkv_candidates, parse_mmkv_file
from .qq_forensics import is_qq_database, parse_qq_sqlite_database, scan_qq_media_files
from .popular_apps import parse_json_event_lines, parse_popular_app_database, scan_popular_sqlcipher_recovery, scan_douyin_aweme_ids
from .android_lock import scan_android_lock_files
from .ios_restrictions import scan_ios_restrictions_material
from .vault_media import scan_vault_media_files
from .android_users import scan_android_user_xml
from .ios_diagnostics import scan_ios_diagnostic_files
from .opus_voice import scan_mobile_opus_files
from .android_bugreport import scan_android_bugreports
from .ios_hang_logs import scan_ios_hang_logs
from .safari_forensics import scan_safari_root
from .ios_reminders import parse_ios_reminders_database
from .android_samsung_secure_folder import parse_samsung_secure_folder_historylog
from .ios_accounts import parse_ios_accounts_database
from .ios_wifi import parse_ios_wifi_plist
from .ios_bluetooth import parse_ios_bluetooth_plist
from .ios_device_plist import parse_ios_device_plist
from .mobile_media_cache import run_mobile_media_cache_recovery
from .sqlite_media_extract import extract_sqlite_embedded_media
from .phonepe_forensics import run_phonepe_deep_parse
from .paytm_forensics import scan_paytm_root
from .apple_keyed_archive import decode_blob_fields as decode_apple_blob_fields, scan_keyed_archive_file
from .chinese_apps_forensics import scan_chinese_mobile_apps
from .biome_forensics import scan_biome_files
from .telegram_tl import decode_tl_object, truncate_decoded
from .signal_backup import decrypt_signal_backup, SignalBackupError
from .realm_forensics import is_plaintext_realm, scan_realm_file, scan_encrypted_realm_file
from .android_telephony import parse_android_telephony_database
from .android_system import parse_android_accounts_database, parse_android_packages_xml
from .android_email import parse_android_email_provider
from .android_calendar import parse_android_calendar_database
from .browser_bookmarks import scan_chromium_bookmarks
from .android_connectivity import parse_android_connectivity_file
from .android_usage import parse_android_usage_file
from .android_bugle import parse_google_messages_bugle
from .android_clock import parse_android_deskclock
from .android_notifications import parse_android_notification_database
from .android_gmail import parse_android_gmail_database
from .ios_keychain import parse_ios_keychain_backup, plaintext_keychain_entries, BackupKeybag, decrypt_itunes_keychain_entries, secret_redacted_fields
from .ios_backup import parse_ios_backup_manifest, export_ios_backup_file_map
from .ios_telephony import parse_ios_telephony_database, apple_time
from .ios_notes import parse_ios_notes_database
from .ios_photos import parse_ios_photos_database
from .ios_safari import parse_ios_safari_bookmarks
from .ios_location import parse_ios_location_database
from .ios_knowledgec import parse_ios_knowledgec_database
from .ios_datausage import parse_ios_datausage_database
from .ios_interactionc import parse_ios_interactionc_database
from .ios_calendar import parse_ios_calendar_database
from .ios_appstate import parse_ios_application_state_database
from .safari_forensics import scan_safari_root
try:
    from .browser_cache import scan_browser_caches
    from .browser_extensions import scan_browser_extensions
except ImportError:
    scan_browser_caches = scan_browser_extensions = None

DB_EXTENSIONS = {".db", ".sqlite", ".sqlite3", ".db3", ".sqlitedb", ".storedata"}
MAX_DB_BYTES = 1024 * 1024 * 1024
MAX_DBS = 300
CARVE_SOURCE_BYTES = 512 * 1024
CARVE_TIME_BUDGET_SECONDS = 25.0
SAMPLE_ROWS_PER_TABLE = 200
SEMANTIC_FIELDS = {
    "message", "content", "text", "body", "title", "sender", "receiver", "from", "to", "account", "username", "nickname",
    "amount", "money", "price", "pay", "payee", "payer", "transfer", "transaction", "txn", "utr", "rrn", "vpa", "upi", "bank", "currency", "instrument", "order", "phone", "mobile", "email", "url", "time", "timestamp", "create_time", "createtime", "date", "金额", "交易", "转账", "订单", "账单", "支付", "收款", "付款",
}
CHAT_HINTS = {"message", "msg", "chat", "conversation", "talk", "sms", "mms"}
PAYMENT_HINTS = {"pay", "payment", "transfer", "transaction", "txn", "upi", "vpa", "order", "wallet", "bill", "amount", "alipay", "phonepe", "wechatpay", "支付", "交易", "转账", "金额", "订单", "账单", "收款", "付款"}


def is_sqlite_file(path: Path) -> bool:
    if path.suffix.lower() in DB_EXTENSIONS:
        return True
    try:
        with path.open("rb") as handle:
            return handle.read(16) == b"SQLite format 3\x00"
    except OSError:
        return False


def sqlite_readonly_uri(path: Path) -> str:
    return "file:" + urllib.parse.quote(str(path), safe="/") + "?mode=ro"


@contextmanager
def sqlite_wal_work_copy(path: Path):
    """Open WAL-mode evidence without touching the source database files.

    SQLite's immutable mode deliberately ignores WAL files, which hides exactly
    the recent messages most relevant to mobile cases. Copy db/wal/shm into a
    temporary work directory and open that copy read-only; SQLite may replay or
    checkpoint the temporary WAL, while source evidence remains untouched.
    """
    wal = Path(str(path) + "-wal")
    shm = Path(str(path) + "-shm")
    if not wal.exists():
        yield path
        return
    with tempfile.TemporaryDirectory(prefix="macdfir-sqlite-wal-") as temp_dir:
        work = Path(temp_dir) / path.name
        shutil.copy2(path, work)
        shutil.copy2(wal, Path(str(work) + "-wal"))
        if shm.exists():
            shutil.copy2(shm, Path(str(work) + "-shm"))
        yield work


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def row_category(table: str, columns: list[str]) -> str:
    text = (table + " " + " ".join(columns)).lower()
    if any(hint in text for hint in PAYMENT_HINTS) and any(field in text for field in ["amount", "money", "price", "transaction", "transfer"]):
        return "payment_or_order"
    if any(hint in text for hint in CHAT_HINTS):
        return "chat_or_message"
    if any(field in text for field in ["contact", "phone", "mobile", "email", "account"]):
        return "account_or_contact"
    return "application_record"



def read_varint(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while offset < len(data) and shift < 70:
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, offset
        shift += 7
    raise ValueError("bad varint")


def printable_text(data: bytes) -> str:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return ""
    sample = text[:200]
    if not sample:
        return ""
    printable = sum(1 for char in sample if char.isprintable() or char in "\r\n\t")
    return text if printable / len(sample) > 0.85 else ""


def inflate_candidates(data: bytes) -> list[bytes]:
    outputs = []
    for wbits in (15, -15, 31):
        try:
            value = zlib.decompress(data, wbits)
        except zlib.error:
            continue
        if value and value not in outputs:
            outputs.append(value)
    return outputs


def parse_protobuf(data: bytes, depth: int = 0, max_fields: int = 80) -> list[dict[str, Any]]:
    if depth > 3 or not data or len(data) > 1024 * 1024:
        return []
    fields = []
    offset = 0
    try:
        while offset < len(data) and len(fields) < max_fields:
            key, offset = read_varint(data, offset)
            field_number = key >> 3
            wire_type = key & 7
            if field_number <= 0 or field_number > 100000:
                raise ValueError("invalid field")
            item: dict[str, Any] = {"field": field_number, "wire": wire_type}
            if wire_type == 0:
                item["value"], offset = read_varint(data, offset)
            elif wire_type == 1:
                if offset + 8 > len(data):
                    raise ValueError("truncated fixed64")
                item["hex"] = data[offset:offset + 8].hex()
                offset += 8
            elif wire_type == 2:
                length, offset = read_varint(data, offset)
                if length < 0 or offset + length > len(data):
                    raise ValueError("truncated bytes")
                value = data[offset:offset + length]
                offset += length
                text = printable_text(value)
                if text:
                    item["text"] = text[:2000]
                inflated = []
                for candidate in inflate_candidates(value):
                    inflated_text = printable_text(candidate)
                    if inflated_text:
                        inflated.append(inflated_text[:2000])
                if inflated:
                    item["inflated_text"] = inflated
                elif len(value) >= 4:
                    nested = parse_protobuf(value, depth + 1, max_fields=30)
                    if nested and sum(1 for field in nested if "text" in field or "inflated_text" in field):
                        item["nested"] = nested
                if not text and not inflated and "nested" not in item:
                    item["hex"] = value[:512].hex()
            elif wire_type == 5:
                if offset + 4 > len(data):
                    raise ValueError("truncated fixed32")
                item["hex"] = data[offset:offset + 4].hex()
                offset += 4
            else:
                raise ValueError("unsupported wire type")
            fields.append(item)
        if offset != len(data) or not fields:
            return []
        return fields
    except (ValueError, IndexError, OverflowError):
        return []


def collect_decoded_text(fields: list[dict[str, Any]]) -> list[str]:
    texts = []
    for field in fields:
        if field.get("text"):
            texts.append(str(field["text"]))
        for text in field.get("inflated_text") or []:
            texts.append(str(text))
        texts.extend(collect_decoded_text(field.get("nested") or []))
    return texts


def decode_binary_blob(value: bytes) -> dict[str, Any]:
    result: dict[str, Any] = {"size": len(value)}
    direct = printable_text(value)
    if direct:
        result["text"] = direct[:2000]
    inflated = []
    for candidate in inflate_candidates(value):
        text = printable_text(candidate)
        if text:
            inflated.append(text[:2000])
    if inflated:
        result["inflated_text"] = inflated
    apple_fields = decode_apple_blob_fields(value)
    if apple_fields:
        result.update(apple_fields)
    inflated_protobuf = []
    inflated_texts = []
    for candidate in inflate_candidates(value):
        nested_fields = parse_protobuf(candidate)
        if nested_fields:
            inflated_protobuf.append(nested_fields[:40])
            inflated_texts.extend(collect_decoded_text(nested_fields))
    if inflated_protobuf:
        result["inflated_protobuf_fields"] = inflated_protobuf[:3]
    if inflated_texts:
        result["inflated_protobuf_texts"] = list(dict.fromkeys(inflated_texts))[:30]
    fields = parse_protobuf(value)
    if fields:
        result["protobuf_fields"] = fields
        texts = collect_decoded_text(fields)
        if texts:
            result["protobuf_texts"] = texts[:30]
    return result


def carve_deflate_text(data: bytes, max_hits: int = 200, deadline: float | None = None) -> list[dict[str, Any]]:
    if len(data) > CARVE_SOURCE_BYTES:
        data = data[:CARVE_SOURCE_BYTES]
    candidates: list[tuple[int, bytes]] = []
    for offset in range(max(0, len(data) - 6)):
        if deadline is not None and offset % 4096 == 0 and time.monotonic() > deadline:
            break
        decompressor = zlib.decompressobj(-15)
        try:
            output = decompressor.decompress(data[offset:])
        except zlib.error:
            continue
        if len(output) < 8 or len(output) > 10000 or not decompressor.eof:
            continue
        printable = sum(32 <= byte < 127 or byte in (9, 10, 13) for byte in output) / len(output)
        unique_ratio = len(set(output)) / len(output)
        if printable > 0.9 and unique_ratio > 0.12 and b" " in output:
            candidates.append((offset, output))
        if len(candidates) >= max_hits * 4:
            break
    candidates.sort(key=lambda item: len(item[1]), reverse=True)
    kept: list[tuple[int, bytes]] = []
    for offset, output in candidates:
        if any(output in other for _, other in kept):
            continue
        kept.append((offset, output))
        if len(kept) >= max_hits:
            break
    return [{"offset": offset, "encoding": "raw-deflate", "text": output.decode("utf-8", "replace"), "length": len(output)} for offset, output in sorted(kept)]

RAW_PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{16,}")
RAW_TEXT_TOKENS = (
    "http", "flag{", "query", "search", "message", "user", "account", "token", "password", "latitude", "longitude",
    "eventtime", "timestamp", "url", "title", "body", "email", "phone", "location", "lat\",", "lng\",",
)


def carve_printable_text(data: bytes, max_hits: int = 120, deadline: float | None = None, max_source_bytes: int = 16 * 1024 * 1024) -> list[dict[str, Any]]:
    if len(data) > max_source_bytes:
        data = data[:max_source_bytes]
    rows = []
    seen = set()
    for match in RAW_PRINTABLE_RE.finditer(data):
        if deadline is not None and match.start() % 65536 == 0 and time.monotonic() > deadline:
            break
        raw = match.group()
        lowered = raw.lower()
        interesting = raw.startswith((b"{", b"[")) or any(token.encode() in lowered for token in RAW_TEXT_TOKENS)
        if not interesting and len(raw) < 120:
            continue
        text = raw[:4000].decode("utf-8", "replace")
        key = text[:500]
        if key in seen:
            continue
        seen.add(key)
        rows.append({"offset": match.start(), "encoding": "printable-ascii", "text": text, "length": len(raw)})
        if len(rows) >= max_hits:
            break
    return rows



def iso_from_epoch_ms(value: Any) -> str:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return ""
    if number > 10_000_000_000_000:
        number /= 1_000_000
    elif number > 10_000_000_000:
        number /= 1_000
    try:
        return datetime.fromtimestamp(number, tz=timezone.utc).isoformat()
    except (OSError, OverflowError, ValueError):
        return ""


def parse_x_dmv2_database(path: Path, relative: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        conn = sqlite3.connect(sqlite_readonly_uri(path), uri=True)
        conn.row_factory = sqlite3.Row
        tables = {str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"dm_entry", "dm_mark_read_event"}.issubset(tables):
            conn.close()
            return rows
        entries = {}
        for row in conn.execute("""
            SELECT entry_id, conversation_id, sequence_number, timestamp, entry_type, sender_id, plain_text, message_status
            FROM dm_entry ORDER BY timestamp
        """):
            item = dict(row)
            entries[item.get("sequence_number")] = item
            rows.append({
                "record_type": "x_dm_message",
                "database": relative,
                **item,
                "timestamp_utc": iso_from_epoch_ms(item.get("timestamp")),
            })
        for row in conn.execute("""
            SELECT dm_entry.sender_id, dm_entry.sequence_number, dm_entry.plain_text,
                   dm_entry.timestamp AS message_timestamp,
                   dm_mark_read_event.timestamp AS read_timestamp,
                   dm_mark_read_event.conversation_id,
                   dm_mark_read_event.seen_until_sequence_number
            FROM dm_entry
            LEFT JOIN dm_mark_read_event
              ON dm_entry.sequence_number = dm_mark_read_event.seen_until_sequence_number
            ORDER BY dm_entry.timestamp
        """):
            item = dict(row)
            if item.get("read_timestamp") is None:
                continue
            rows.append({
                "record_type": "x_dm_read_receipt",
                "database": relative,
                **item,
                "message_timestamp_utc": iso_from_epoch_ms(item.get("message_timestamp")),
                "read_timestamp_utc": iso_from_epoch_ms(item.get("read_timestamp")),
            })
        conn.close()
    except Exception as exc:
        rows.append({"record_type": "x_dm_error", "database": relative, "error": str(exc)[:500]})
    return rows


def embedded_json_objects(text: str, max_objects: int = 30) -> list[dict[str, Any]]:
    rows = []
    for match in re.finditer(r"\{[^{}]{20,5000}\}", text):
        try:
            value = json.loads(match.group())
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            rows.append((match.start(), value))
        if len(rows) >= max_objects:
            break
    return rows


SIGNAL_INCOMING_RE = re.compile(r"Received \(->\s*[^)]+\)\s+(\d{10,16})\s+\(serverTimestamp:\s*(\d{10,16})\)\s+w/\[([^\n]+?)\]\s+from\s+<ACI:([^>]+)>", re.I)
SIGNAL_SENDING_RE = re.compile(r"Sending\s+(TSOutgoingMessage|TypingIndicatorMessage|OWSReceiptsForSenderMessage|OWSReadReceiptsForLinkedDevicesMessage),\s+timestamp:\s*(\d{10,16})", re.I)
SIGNAL_SENT_RE = re.compile(r"Successfully sent message:\s+(TSOutgoingMessage|TypingIndicatorMessage|OWSReceiptsForSenderMessage|OWSReadReceiptsForLinkedDevicesMessage),.*?timestamp:\s*(\d{10,16})", re.I)
PHONE_LIKE_RE = re.compile(r"(?:\+?\d[\d().\-\s]{7,20}\d)")


def signal_log_timestamp_utc(value: Any) -> str:
    return iso_from_epoch_ms(value)


def parse_signal_log_file(path: Path, relative: str, max_rows: int = 5000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        handle = path.open("r", encoding="utf-8", errors="replace")
    except OSError:
        return rows
    with handle:
        for line_number, line in enumerate(handle, 1):
            if len(rows) >= max_rows:
                break
            match = SIGNAL_INCOMING_RE.search(line)
            if match:
                timestamp, server_timestamp, payload, service_id = match.groups()
                payload_lower = payload.lower()
                rows.append({
                    "record_type": "signal_message_event",
                    "direction": "incoming",
                    "event_type": "data" if payload_lower.startswith("data") or "data [" in payload_lower else payload.split()[0],
                    "timestamp": int(timestamp),
                    "timestamp_utc": signal_log_timestamp_utc(timestamp),
                    "server_timestamp": int(server_timestamp),
                    "server_timestamp_utc": signal_log_timestamp_utc(server_timestamp),
                    "service_id_redacted": service_id,
                    "payload_flags": payload[:300],
                    "log_path": relative,
                    "line_number": line_number,
                    "raw_excerpt": line.strip()[:1000],
                })
                continue
            match = SIGNAL_SENDING_RE.search(line)
            if match:
                message_type, timestamp = match.groups()
                rows.append({
                    "record_type": "signal_message_event",
                    "direction": "outgoing",
                    "event_type": "data" if message_type == "TSOutgoingMessage" else message_type,
                    "send_state": "sending",
                    "timestamp": int(timestamp),
                    "timestamp_utc": signal_log_timestamp_utc(timestamp),
                    "log_path": relative,
                    "line_number": line_number,
                    "raw_excerpt": line.strip()[:1000],
                })
                continue
            match = SIGNAL_SENT_RE.search(line)
            if match:
                message_type, timestamp = match.groups()
                rows.append({
                    "record_type": "signal_message_event",
                    "direction": "outgoing",
                    "event_type": "data" if message_type == "TSOutgoingMessage" else message_type,
                    "send_state": "sent",
                    "timestamp": int(timestamp),
                    "timestamp_utc": signal_log_timestamp_utc(timestamp),
                    "log_path": relative,
                    "line_number": line_number,
                    "raw_excerpt": line.strip()[:1000],
                })
    return rows


def format_elapsed_ms(delta_ms: int) -> str:
    hours, remainder = divmod(max(0, int(delta_ms)), 3_600_000)
    minutes, remainder = divmod(remainder, 60_000)
    seconds, milliseconds = divmod(remainder, 1000)
    return f"{hours:02d}:{minutes:02d}:{seconds:02d}.{milliseconds:03d}"


def correlate_x_signal_transitions(specialized_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    receipts = [row for row in specialized_rows if row.get("record_type") == "x_dm_read_receipt" and PHONE_LIKE_RE.search(str(row.get("plain_text") or ""))]
    signal_events = [row for row in specialized_rows if row.get("record_type") == "signal_message_event" and row.get("direction") == "incoming" and str(row.get("event_type") or "").lower() == "data"]
    output: list[dict[str, Any]] = []
    for receipt in receipts:
        try:
            read_ms = int(receipt.get("read_timestamp") or 0)
        except (TypeError, ValueError):
            continue
        candidates = []
        for event in signal_events:
            try:
                event_ms = int(event.get("timestamp") or 0)
            except (TypeError, ValueError):
                continue
            if event_ms >= read_ms:
                candidates.append((event_ms, event))
        if not candidates:
            continue
        event_ms, event = min(candidates)
        delta_ms = event_ms - read_ms
        output.append({
            "record_type": "cross_platform_message_transition",
            "source_platform": "x",
            "target_platform": "signal",
            "phone_text": receipt.get("plain_text") or "",
            "read_timestamp": read_ms,
            "read_timestamp_utc": receipt.get("read_timestamp_utc") or iso_from_epoch_ms(read_ms),
            "first_signal_timestamp": event_ms,
            "first_signal_timestamp_utc": event.get("timestamp_utc") or iso_from_epoch_ms(event_ms),
            "elapsed_ms": delta_ms,
            "elapsed_hhmmss_ms": format_elapsed_ms(delta_ms),
            "x_database": receipt.get("database") or "",
            "signal_log_path": event.get("log_path") or "",
            "signal_line_number": event.get("line_number") or "",
            "interpretation": "elapsed time between an X direct-message read receipt for a phone number and the first subsequent incoming Signal data message",
        })
    return output


def parse_mobile_analytics_events(carved_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen = set()
    interesting_keys = {"query", "title", "eventtime", "eventtype", "userid", "url", "latitude", "longitude", "lat", "lng", "message", "body", "search"}
    for carved in carved_rows:
        text = str(carved.get("text") or "")
        for offset, value in embedded_json_objects(text):
            lowered = {str(key).lower() for key in value}
            if not lowered.intersection(interesting_keys):
                continue
            key = (carved.get("database"), carved.get("offset"), offset, json.dumps(value, sort_keys=True, ensure_ascii=False)[:500])
            if key in seen:
                continue
            seen.add(key)
            row = {
                "record_type": "mobile_analytics_event",
                "database": carved.get("database"),
                "source": carved.get("source"),
                "carved_offset": carved.get("offset"),
                "json_offset": offset,
                "event": value,
            }
            for field in ["query", "title", "eventType", "eventTime", "userId", "url", "message", "body"]:
                if field in value:
                    row[field.lower()] = value[field]
            rows.append(row)
            if len(rows) >= 2000:
                return rows
    return rows


def integer_ip_text(value: int) -> str:
    if not 0 <= int(value) <= 0xFFFFFFFF:
        return ""
    number = int(value)
    return ".".join(str((number >> shift) & 0xFF) for shift in (24, 16, 8, 0))



def sqlite_varint(data: bytes, offset: int, limit: int) -> tuple[int, int] | None:
    value = 0
    for index in range(9):
        position = offset + index
        if position >= limit:
            return None
        byte = data[position]
        if index == 8:
            value = (value << 8) | byte
            return value, position + 1
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            return value, position + 1
    return None


def sqlite_serial_value(data: bytes, serial_type: int, offset: int, limit: int) -> tuple[Any, int] | None:
    sizes = {0: 0, 1: 1, 2: 2, 3: 3, 4: 4, 5: 6, 6: 8, 7: 8, 8: 0, 9: 0}
    if serial_type in sizes:
        size = sizes[serial_type]
        if offset + size > limit:
            return None
        raw = data[offset:offset + size]
        if serial_type == 0:
            value = None
        elif serial_type in {1, 2, 3, 4, 5, 6}:
            value = int.from_bytes(raw, "big", signed=True)
        elif serial_type == 7:
            import struct
            value = struct.unpack(">d", raw)[0]
        elif serial_type == 8:
            value = 0
        else:
            value = 1
        return value, offset + size
    size = (serial_type - 12) // 2 if serial_type % 2 == 0 else (serial_type - 13) // 2
    if size < 0 or offset + size > limit or size > 4096:
        return None
    raw = data[offset:offset + size]
    if serial_type % 2 == 0:
        value = {"blob_hex": raw[:96].hex(), "blob_bytes": len(raw)}
    else:
        value = raw.decode("utf-8", "replace")
    return value, offset + size


def decode_sqlite_cell_record(page: bytes, cell_offset: int) -> tuple[int, list[Any], int] | None:
    if cell_offset <= 0 or cell_offset >= len(page) - 2:
        return None
    first = sqlite_varint(page, cell_offset, len(page))
    if first is None:
        return None
    payload_size, offset = first
    rowid_result = sqlite_varint(page, offset, len(page))
    if rowid_result is None:
        return None
    rowid, offset = rowid_result
    if payload_size < 1 or payload_size > 65536 or offset + payload_size > len(page):
        return None
    payload = page[offset:offset + payload_size]
    header = sqlite_varint(payload, 0, len(payload))
    if header is None:
        return None
    header_size, header_pos = header
    if header_size < 2 or header_size > len(payload) or header_pos >= header_size:
        return None
    serial_types: list[int] = []
    while header_pos < header_size and len(serial_types) < 80:
        item = sqlite_varint(payload, header_pos, header_size)
        if item is None:
            break
        serial_type, header_pos = item
        serial_types.append(int(serial_type))
    if not serial_types:
        return None
    values: list[Any] = []
    value_offset = header_size
    for serial_type in serial_types:
        decoded = sqlite_serial_value(payload, int(serial_type), value_offset, len(payload))
        if decoded is None:
            return None
        value, value_offset = decoded
        values.append(value)
    if not values:
        return None
    return int(rowid), values, len(serial_types)


def plausible_deleted_sqlite_values(values: list[Any]) -> bool:
    strings = [str(value) for value in values if isinstance(value, str)]
    meaningful = [value for value in values if value not in (None, "", 0)]
    if not meaningful:
        return False
    if strings:
        longest = max(strings, key=len)
        printable = sum(32 <= ord(char) < 127 or ord(char) >= 0x80 or char in "\r\n\t" for char in longest)
        if len(longest) >= 4 and printable / max(len(longest), 1) > 0.85:
            return True
    return len(values) >= 2 and any(isinstance(value, int) and 0 < abs(value) < 2**48 for value in values)


def parse_sqlite_leaf_page(page: bytes, page_number: int, source_label: str, relative: str, max_records: int, seen: set[tuple[str, int, str]]) -> list[dict[str, Any]]:
    if len(page) < 16:
        return []
    header_offset = 100 if page_number == 1 and len(page) > 107 and page[:16] == b"SQLite format 3\x00" else 0
    if header_offset >= len(page) or page[header_offset] != 0x0D:
        return []
    try:
        cell_count = int.from_bytes(page[header_offset + 3:header_offset + 5], "big")
        pointer_offset = header_offset + 8
        if cell_count < 0 or cell_count > 500 or pointer_offset + cell_count * 2 > len(page):
            return []
    except Exception:
        return []
    rows: list[dict[str, Any]] = []

    def append_candidate(cell_offset: int, cell_index: int, recovery_method: str) -> None:
        decoded = decode_sqlite_cell_record(page, cell_offset)
        if decoded is None:
            return
        rowid, values, serial_count = decoded
        if recovery_method == "unallocated-scan" and not plausible_deleted_sqlite_values(values):
            return
        fingerprint = json.dumps(values, ensure_ascii=False, sort_keys=True, default=str)[:2000]
        key = (source_label, int(rowid), fingerprint)
        if key in seen:
            return
        seen.add(key)
        printable_values = [str(value) for value in values if isinstance(value, str) and len(value.strip()) >= 4]
        rows.append({
            "record_type": "sqlite_btree_record_candidate",
            "database": relative,
            "source": source_label,
            "page": page_number,
            "cell_index": cell_index,
            "cell_offset": cell_offset,
            "recovery_method": recovery_method,
            "rowid": int(rowid),
            "columns": serial_count,
            "values": values[:80],
            "text_preview": " | ".join(printable_values)[:1200],
            "decode_note": "Raw SQLite leaf-page record candidate recovered from database/WAL bytes; verify deleted-status manually because active and stale pages are both represented.",
        })

    direct_offsets: set[int] = set()
    for cell_index in range(min(cell_count, max_records)):
        cell_offset = int.from_bytes(page[pointer_offset + cell_index * 2:pointer_offset + cell_index * 2 + 2], "big")
        direct_offsets.add(cell_offset)
        append_candidate(cell_offset, cell_index, "cell-pointer")
        if len(rows) >= max_records:
            return rows
    # Deleted cells are no longer referenced by the pointer array. Scan page slack
    # byte-by-byte with strict record-shape validation; this is noisy by design but
    # gives analysts recoverable rows instead of only opaque printable strings.
    candidate_offsets: set[int] = set()
    for match in re.finditer(rb"[\x20-\x7e]{4,}", page):
        start = max(header_offset + 8, match.start() - 128)
        for cell_offset in range(start, match.start()):
            candidate_offsets.add(cell_offset)
        if len(candidate_offsets) > 5000:
            break
    for cell_offset in sorted(candidate_offsets):
        if cell_offset in direct_offsets:
            continue
        append_candidate(cell_offset, -1, "unallocated-scan")
        if len(rows) >= max_records:
            return rows
    return rows

def carve_sqlite_btree_records(path: Path, relative: str, max_records: int = 300) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()
    try:
        raw = path.read_bytes()
    except OSError:
        return rows
    if len(raw) < 100 or not raw.startswith(b"SQLite format 3\x00"):
        return rows
    page_size = int.from_bytes(raw[16:18], "big")
    page_size = 65536 if page_size == 1 else page_size
    if page_size < 512 or page_size > 65536 or len(raw) < page_size:
        return rows
    for page_number in range(1, min(len(raw) // page_size, 4096) + 1):
        page = raw[(page_number - 1) * page_size:page_number * page_size]
        rows.extend(parse_sqlite_leaf_page(page, page_number, "database_page_scan", relative, max_records - len(rows), seen))
        if len(rows) >= max_records:
            return rows
    wal_path = Path(str(path) + "-wal")
    if wal_path.exists() and wal_path.is_file():
        try:
            wal = wal_path.read_bytes()
        except OSError:
            wal = b""
        if len(wal) >= 56:
            wal_page_size = int.from_bytes(wal[8:12], "big") or page_size
            frame_size = wal_page_size + 24
            if 512 <= wal_page_size <= 65536:
                frame_number = 0
                position = 32
                while position + frame_size <= len(wal) and len(rows) < max_records and frame_number < 4096:
                    frame_number += 1
                    db_page_number = int.from_bytes(wal[position:position + 4], "big")
                    page = wal[position + 24:position + frame_size]
                    rows.extend(parse_sqlite_leaf_page(page, db_page_number or frame_number, "wal_frame_page_scan", relative, max_records - len(rows), seen))
                    position += frame_size
    return rows


UPI_VPA_RE = re.compile(r"(?<![A-Za-z0-9._+-])([A-Za-z0-9._+-]{2,64}@[A-Za-z]{2,32})(?![A-Za-z0-9._+-])")


def payment_semantic_summary(row_dict: dict[str, Any]) -> dict[str, Any]:
    text_parts=[]
    amount_candidates=[]
    references=[]
    currency=[]
    banks=[]
    vpas=[]
    for key,value in row_dict.items():
        lowered=str(key).lower()
        if value is None:
            continue
        if isinstance(value,(int,float)) and any(token in lowered for token in ("amount","money","price","fee","total","金额")):
            amount_candidates.append({"column":key,"raw_value":value,"interpretation_caveat":"units may be minor currency units, integer cents/fen/paise, or application-specific scaled values"})
        elif any(token in lowered for token in ("utr","rrn","transaction","txn","reference","order","bill","交易","订单","账单")):
            references.append({"column":key,"value":str(value)[:300]})
        elif "currency" in lowered or "币种" in str(key):
            currency.append({"column":key,"value":str(value)[:100]})
        elif "bank" in lowered or "银行" in str(key):
            banks.append({"column":key,"value":str(value)[:200]})
        if isinstance(value,str):
            text_parts.append(value[:2000])
            if any(token in lowered for token in ("vpa","upi","payee","payer","account")):
                vpas.extend({"column":key,"vpa":match} for match in UPI_VPA_RE.findall(value))
    if not vpas:
        vpas.extend({"column":"row-text","vpa":match} for match in UPI_VPA_RE.findall(" ".join(text_parts)))
    result={}
    if amount_candidates:result["amount_candidates"]=amount_candidates[:12]
    if references:result["transaction_references"]=references[:12]
    if currency:result["currency_fields"]=currency[:8]
    if banks:result["bank_fields"]=banks[:8]
    if vpas:result["upi_vpa_candidates"]=vpas[:12]
    if result:
        result["manual_next_step"]="Payment fields are normalized only as candidates. Validate currency unit scaling, signs, transaction direction, wallet/bank rail and timestamps in application schema or UI before treating them as financial facts."
    return result


def scan_sqlite_database(path: Path, relative: str, db_rows: list[dict[str, Any]], record_rows: list[dict[str, Any]], carved_rows: list[dict[str, Any]] | None = None, max_rows: int = SAMPLE_ROWS_PER_TABLE, carve_deadline: float | None = None) -> dict[str, Any]:
    conn = sqlite3.connect(sqlite_readonly_uri(path), uri=True)
    conn.row_factory = sqlite3.Row
    table_count = 0
    semantic_count = 0
    try:
        tables = conn.execute("SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").fetchall()
        table_count = len(tables)
        for table in tables:
            table_name = str(table["name"])
            schema = str(table["sql"] or "")
            try:
                count = int(conn.execute(f'SELECT COUNT(*) FROM "{table_name.replace(chr(34), chr(34)*2)}"').fetchone()[0])
            except Exception:
                count = -1
            columns = []
            try:
                columns = [str(row[1]) for row in conn.execute(f'PRAGMA table_info("{table_name.replace(chr(34), chr(34)*2)}")').fetchall()]
            except Exception:
                pass
            category = row_category(table_name, columns)
            interesting_columns = [column for column in columns if any(token in column.lower() for token in SEMANTIC_FIELDS)]
            if interesting_columns or category != "application_record":
                semantic_count += 1
                try:
                    selected = conn.execute(f'SELECT * FROM "{table_name.replace(chr(34), chr(34)*2)}" LIMIT ?', (max_rows,)).fetchall()
                    for row_index, row in enumerate(selected, 1):
                        row_dict = {key: row[key] for key in row.keys()}
                        compact = {key: value for key, value in row_dict.items() if key.lower() in interesting_columns or any(token in key.lower() for token in SEMANTIC_FIELDS)}
                        decoded_blobs = {}
                        for key, value in row_dict.items():
                            if isinstance(value, (bytes, bytearray)):
                                decoded = decode_binary_blob(bytes(value))
                                if any(name in decoded for name in ["text", "inflated_text", "protobuf_texts"]):
                                    decoded_blobs[key] = decoded
                        semantic_values = {}
                        for key, raw_value in row_dict.items():
                            lowered_key = str(key).lower()
                            if isinstance(raw_value, int) and (lowered_key == "ip" or lowered_key.endswith("_ip") or "ipaddr" in lowered_key or "ip_int" in lowered_key):
                                dotted = integer_ip_text(raw_value)
                                if dotted:
                                    semantic_values[f"{key}_inet_ntoa"] = dotted
                        if semantic_values:
                            compact.update(semantic_values)
                            row_dict.update(semantic_values)
                        record_rows.append({
                            "database": relative,
                            "table": table_name,
                            "row_index": row_index,
                            "category": category,
                            "interesting_values": compact,
                            "decoded_blobs": decoded_blobs,
                            "payment_semantics": payment_semantic_summary(row_dict) if category == "payment_or_order" else {},
                            "row": row_dict,
                        })
                except Exception as exc:
                    record_rows.append({"database": relative, "table": table_name, "category": category, "error": str(exc)[:300]})
            db_rows.append({
                "database": relative,
                "table": table_name,
                "row_count": count,
                "columns": columns,
                "interesting_columns": interesting_columns,
                "category": category,
                "schema": schema[:5000],
            })
    finally:
        conn.close()
    if carved_rows is not None:
        for suffix, label in [("", "database"), ("-wal", "wal"), ("-shm", "shm")]:
            source_path = Path(str(path) + suffix)
            if not source_path.exists() or not source_path.is_file():
                continue
            try:
                raw = source_path.read_bytes()
            except OSError:
                continue
            for hit in carve_printable_text(raw, deadline=carve_deadline):
                hit["database"] = relative
                hit["source"] = label
                carved_rows.append(hit)
            for hit in carve_deflate_text(raw, deadline=carve_deadline):
                hit["database"] = relative
                hit["source"] = label
                carved_rows.append(hit)
        for hit in carve_sqlite_btree_records(path, relative):
            carved_rows.append(hit)
    return {"tables": table_count, "semantic_tables": semantic_count}


SESSION_CONVERSATION_RE = re.compile(r"extensioncache/conversations/([0-9a-f]{64})(?:/|$)", re.I)



def telegram_epoch_utc(value: Any) -> str:
    try:
        number = int(value)
    except Exception:
        return ""
    if 946684800 <= number <= 4102444800:
        return datetime.fromtimestamp(number, tz=timezone.utc).isoformat()
    return ""



def plausible_tl_text(text: str, min_length: int = 4) -> bool:
    cleaned = text.strip("\x00").strip()
    if len(cleaned) < min_length:
        return False
    if any((ord(ch) < 32 and ch not in "\t\r\n") or ord(ch) == 0x7F for ch in cleaned):
        return False
    if len(cleaned) > 24 and not any(ch.isspace() for ch in cleaned):
        structured = bool(re.fullmatch(r"[+\w@./:_-]{8,}", cleaned) or re.search(r"^(application|image|audio|video)/", cleaned, re.I) or re.search(r"\.(tgs|jpe?g|png|mp4|ogg|opus|webp|pdf|zip)$", cleaned, re.I))
        if not structured:
            return False
    return True

def extract_tl_like_strings(data: bytes, min_length: int = 4, max_length: int = 4000) -> list[str]:
    """Extract Telegram TL-style length-prefixed printable strings without claiming full semantic decoding."""
    candidates: list[tuple[int, int, str]] = []
    printable = sum(1 for byte in data if 32 <= byte < 127)
    if not data or printable == 0:
        return []
    for index, length in enumerate(data[:-5]):
        if min_length <= length <= min(250, max_length):
            raw = data[index + 1:index + 1 + length]
            if len(raw) == length and sum(1 for byte in raw if 32 <= byte < 127 or byte in (9, 10, 13) or byte >= 0x80) / len(raw) >= 0.90:
                text = raw.decode("utf-8", "replace").replace("\ufffd", "").strip("\x00")
                if plausible_tl_text(text, min_length):
                    candidates.append((length, index, text.strip()))
        elif length == 0xFE and index + 4 < len(data):
            long_length = int.from_bytes(data[index + 1:index + 4], "little")
            if min_length <= long_length <= max_length:
                raw = data[index + 4:index + 4 + long_length]
                if len(raw) == long_length and sum(1 for byte in raw if 32 <= byte < 127 or byte in (9, 10, 13) or byte >= 0x80) / len(raw) >= 0.90:
                    text = raw.decode("utf-8", "replace").replace("\ufffd", "").strip("\x00")
                    if plausible_tl_text(text, min_length):
                        candidates.append((long_length, index, text.strip()))
    candidates.sort(key=lambda item: (item[0], -item[1]), reverse=True)
    selected: list[str] = []
    for _, _, text in candidates:
        if any(text in existing or (existing in text and len(existing) - len(text) < 8) for existing in selected):
            continue
        selected.append(text)
        if len(selected) >= 20:
            break
    return selected


def telegram_media_hint(strings: list[str]) -> str:
    joined = " ".join(strings).lower()
    if "application/x-tgsticker" in joined or ".tgs" in joined:
        return "animated_sticker"
    if re.search(r"\.jpe?g\b|image/", joined):
        return "image"
    if re.search(r"\.mp4\b|video/", joined):
        return "video"
    if re.search(r"\.ogg\b|\.opus\b|audio/", joined):
        return "audio"
    if re.search(r"/storage/emulated/|/android/data/", joined):
        return "file_or_media"
    return ""




def android_media_epoch(value: Any) -> str:
    try:
        number = int(value)
    except Exception:
        return ""
    if number > 10_000_000_000:
        number //= 1000
    if 946684800 <= number <= 4102444800:
        return datetime.fromtimestamp(number, tz=timezone.utc).isoformat()
    return ""


def android_media_app_hint(path_value: str, owner_package: str = "") -> str:
    lowered = (owner_package + " " + path_value).lower()
    hints = [
        ("doubao", "doubao"), ("豆包", "doubao"), ("wechat", "wechat"), ("weixin", "wechat"), ("com.tencent.mm", "wechat"),
        ("telegram", "telegram"), ("org.telegram", "telegram"), ("qq", "qq"), ("com.tencent.mobileqq", "qq"),
        ("wps", "wps"), ("com.kingsoft", "wps"), ("firefox", "firefox"), ("camera", "camera"), ("screenshot", "screenshot"),
    ]
    for token, label in hints:
        if token in lowered:
            return label
    return owner_package



DOCUMENT_EXTENSIONS_RE = re.compile(r"[^\s\"'`<>|\\/:*?]+\.(?:docx?|xlsx?|pptx?|pdf|txt|csv)(?:[?#][^\s\"'`<>]*)?", re.I)



def chromium_time(value: Any) -> str:
    try:
        number = int(value)
        if number > 11644473600000000:
            return datetime.fromtimestamp((number - 11644473600000000) / 1000000, tz=timezone.utc).isoformat()
        if number > 9466848000000:
            return datetime.fromtimestamp(number / 1000, tz=timezone.utc).isoformat()
        if number > 946684800:
            return datetime.fromtimestamp(number, tz=timezone.utc).isoformat()
    except Exception:
        pass
    return ""


def unix_us_time(value: Any) -> str:
    try:
        number = int(value)
    except Exception:
        return ""
    if number > 10_000_000_000_000:
        try:
            return datetime.fromtimestamp(number / 1_000_000, tz=timezone.utc).isoformat()
        except (OSError, OverflowError, ValueError):
            return ""
    return chromium_time(number)


def parse_mobile_browser_database(path: Path, relative: str, max_rows: int = 5000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        with sqlite_wal_work_copy(path) as work_path:
            conn = sqlite3.connect(sqlite_readonly_uri(work_path), uri=True)
    except Exception:
        return rows
    try:
        tables = {row[0]: [col[1].lower() for col in conn.execute(f'PRAGMA table_info("{row[0]}")')] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        safari_items: dict[Any, dict[str, Any]] = {}
        if "history_items" in tables and "url" in tables["history_items"]:
            item_cols=[name for name in ["id","url","domain_expansion","visit_count","status_code"] if name in tables["history_items"]]
            try:
                for values in conn.execute("SELECT "+",".join(item_cols)+" FROM history_items ORDER BY rowid DESC LIMIT ?",(max_rows,)):
                    item=dict(zip(item_cols,values))
                    safari_items[item.get("id")]=item
                    rows.append({"record_type":"ios_safari_history_item","database":relative,"item_id":item.get("id"),"url":item.get("url") or "","domain":item.get("domain_expansion") or "","visit_count":item.get("visit_count"),"status_code":item.get("status_code"),"manual_next_step":"Safari history_items row. Exact visit times live in history_visits; aggregate item rows preserve domain expansion/count/status metadata for pivoting."})
            except Exception:pass
        if "history_visits" in tables and "history_items" in tables:
            visit_cols=[name for name in ["id","history_item","visit_time","title","load_successful","synthesized","origin","score"] if name in tables["history_visits"]]
            if visit_cols:
                try:
                    for values in conn.execute("SELECT "+",".join(visit_cols)+" FROM history_visits ORDER BY visit_time DESC LIMIT ?",(max_rows,)):
                        item=dict(zip(visit_cols,values));linked=safari_items.get(item.get("history_item"),{})
                        rows.append({"record_type":"ios_safari_visit","database":relative,"visit_id":item.get("id"),"history_item_id":item.get("history_item"),"url":linked.get("url") or "","title":item.get("title") or "","visit_time_utc":apple_time(item.get("visit_time")),"load_successful":bool(item.get("load_successful")),"synthesized":bool(item.get("synthesized")),"origin":item.get("origin"),"score":item.get("score"),"manual_next_step":"Safari exact visit row. visit_time is Apple/Core Animation seconds since 2001-01-01 UTC; older schemas may omit status_code/origin, so preserve raw ids and linked item metadata."})
                except Exception:pass
        urls: dict[int, dict[str, Any]] = {}
        if "urls" in tables and "url" in tables["urls"]:
            cols = tables["urls"]
            select_cols = [name for name in ["id", "url", "title", "visit_count", "typed_count", "last_visit_time", "hidden"] if name in cols]
            if select_cols:
                for values in conn.execute(f"SELECT {','.join(select_cols)} FROM urls ORDER BY rowid DESC LIMIT ?", (max_rows,)):
                    row = dict(zip(select_cols, values))
                    url_row = {
                        "record_type": "mobile_browser_history",
                        "database": relative,
                        "url": row.get("url", ""),
                        "title": row.get("title", ""),
                        "visit_count": row.get("visit_count", ""),
                        "typed_count": row.get("typed_count", ""),
                        "last_visit_time_utc": chromium_time(row.get("last_visit_time", 0)),
                        "hidden": row.get("hidden", ""),
                        "manual_next_step": "Mobile Chromium-derived browser history row. For app-specific search questions, correlate keyword_search_terms/search terms rows with this URL/title and timestamps.",
                    }
                    rows.append(url_row)
                    try:
                        urls[int(row.get("id"))] = url_row
                    except Exception:
                        pass
        if "visits" in tables and "urls" in tables:
            visit_cols=tables["visits"]
            select_cols=[name for name in ["id","url","visit_time","from_visit","transition","segment_id","visit_duration","incremented_omnibox_typed_score","publicly_routable"] if name.lower() in visit_cols]
            if select_cols:
                try:
                    query="SELECT "+",".join("v."+name for name in select_cols)+",u.url AS linked_url,u.title AS linked_title FROM visits v LEFT JOIN urls u ON u.id=v.url ORDER BY v.visit_time DESC LIMIT ?"
                    for values in conn.execute(query,(max_rows,)):
                        names=select_cols+["linked_url","linked_title"];row=dict(zip(names,values))
                        rows.append({"record_type":"mobile_browser_visit","database":relative,"visit_id":row.get("id"),"url_id":row.get("url"),"url":row.get("linked_url") or "","title":row.get("linked_title") or "","visit_time_utc":chromium_time(row.get("visit_time")),"from_visit":row.get("from_visit"),"transition":row.get("transition"),"segment_id":row.get("segment_id"),"visit_duration_microseconds":row.get("visit_duration"),"typed_score_incremented":bool(row.get("incremented_omnibox_typed_score")),"publicly_routable":bool(row.get("publicly_routable")),"manual_next_step":"Chromium exact visit row. transition is a bitmask combining core transition type and qualifiers; preserve raw value and from_visit chain rather than reducing to simplistic typed/link labels."})
                except Exception:pass
        for search_table in ["keyword_search_terms", "search_terms", "searches"]:
            if search_table not in tables:
                continue
            cols = tables[search_table]
            select_cols = [name for name in ["keyword_id", "url_id", "term", "search_term", "keyword", "normalized_term", "time", "last_visit_time"] if name in cols]
            if not select_cols:
                select_cols = cols[:6]
            try:
                for values in conn.execute(f"SELECT {','.join(select_cols)} FROM \"{search_table}\" ORDER BY rowid DESC LIMIT ?", (max_rows,)):
                    row = dict(zip(select_cols, values))
                    term = str(row.get("term") or row.get("search_term") or row.get("keyword") or row.get("normalized_term") or "")
                    url_id = row.get("url_id") or row.get("keyword_id") or 0
                    linked = urls.get(int(url_id), {}) if str(url_id).isdigit() else {}
                    rows.append({
                        "record_type": "mobile_browser_search",
                        "database": relative,
                        "table": search_table,
                        "term": term,
                        "url_id": url_id,
                        "linked_url": linked.get("url", ""),
                        "linked_title": linked.get("title", ""),
                        "time_utc": chromium_time(row.get("time") or row.get("last_visit_time") or 0),
                        "answer_candidate": term,
                        "manual_next_step": "Recovered browser search term exactly as stored. Count rows per term for questions asking how many times a query was searched; inspect raw table if Quark uses custom columns.",
                    })
            except Exception:
                pass
        if "autofill" in tables:
            cols=tables["autofill"]
            select_cols=[name for name in ["name","value","value_lower","count","date_created","date_last_used"] if name.lower() in cols]
            if select_cols:
                try:
                    for values in conn.execute(f"SELECT {','.join(select_cols)} FROM autofill ORDER BY rowid DESC LIMIT ?",(max_rows,)):
                        row=dict(zip(select_cols,values))
                        rows.append({"record_type":"mobile_chromium_autofill_entry","database":relative,"field_name":row.get("name") or "","value":row.get("value") or "","count":row.get("count"),"date_created_utc":chromium_time(row.get("date_created")),"date_last_used_utc":chromium_time(row.get("date_last_used")),"manual_next_step":"Chromium autofill entry. Values are plaintext browser form history; validate field_name semantics and timestamps before attribution."})
                except Exception:pass
        if "autofill_profiles" in tables:
            cols=tables["autofill_profiles"]
            select_cols=[name for name in ["guid","company_name","street_address","dependent_locality","city","state","zip_code","sorting_code","country_code","date_modified","language_code","email_address","phone_number","full_name"] if name.lower() in cols]
            if select_cols:
                try:
                    for values in conn.execute(f"SELECT {','.join(select_cols)} FROM autofill_profiles ORDER BY rowid DESC LIMIT ?",(max_rows,)):
                        row=dict(zip(select_cols,values))
                        rows.append({"record_type":"mobile_chromium_autofill_profile","database":relative,"guid":row.get("guid") or "","full_name":row.get("full_name") or "","company_name":row.get("company_name") or "","street_address":row.get("street_address") or "","city":row.get("city") or "","state":row.get("state") or "","zip_code":row.get("zip_code") or "","country_code":row.get("country_code") or "","email_address":row.get("email_address") or "","phone_number":row.get("phone_number") or "","date_modified_utc":chromium_time(row.get("date_modified")),"manual_next_step":"Chromium autofill profile row. Personal identity/address fields are preserved because they are the forensic evidence itself; validate profile columns because older Chromium versions store names/emails/phones in auxiliary tables."})
                except Exception:pass
        if "masked_credit_cards" in tables:
            cols=tables["masked_credit_cards"]
            select_cols=[name for name in ["id","status","name_on_card","type","last_four","exp_month","exp_year"] if name.lower() in cols]
            if select_cols:
                try:
                    for values in conn.execute(f"SELECT {','.join(select_cols)} FROM masked_credit_cards ORDER BY rowid DESC LIMIT ?",(max_rows,)):
                        row=dict(zip(select_cols,values))
                        rows.append({"record_type":"mobile_chromium_masked_credit_card","database":relative,"card_id":row.get("id") or "","status":row.get("status") or "","name_on_card":row.get("name_on_card") or "","card_type":row.get("type") or "","last_four":row.get("last_four") or "","exp_month":row.get("exp_month"),"exp_year":row.get("exp_year"),"manual_next_step":"Masked credit card metadata only. Full encrypted card material is not exposed by this table; validate type/status constants and expiration fields manually."})
                except Exception:pass
        for table_name in ["credit_cards","unmasked_credit_cards"]:
            if table_name not in tables:continue
            cols=tables[table_name]
            select_cols=[name for name in ["id","guid","name_on_card","expiration_month","expiration_year","card_number_encrypted","date_modified","origin","use_count","use_date","unmask_date"] if name.lower() in cols]
            if not select_cols:continue
            try:
                for values in conn.execute("SELECT " + ",".join(select_cols) + " FROM " + chr(34) + table_name + chr(34) + " ORDER BY rowid DESC LIMIT ?",(max_rows,)):
                    row=dict(zip(select_cols,values))
                    encrypted=row.get("card_number_encrypted") or b""
                    if isinstance(encrypted,memoryview):encrypted=encrypted.tobytes()
                    rows.append({"record_type":"mobile_chromium_credit_card_inventory","database":relative,"table":table_name,"card_id":row.get("id") or row.get("guid") or "","name_on_card":row.get("name_on_card") or "","expiration_month":row.get("expiration_month"),"expiration_year":row.get("expiration_year"),"encrypted_card_length":len(encrypted) if isinstance(encrypted,(bytes,bytearray,str)) else 0,"encrypted_card_sha256":hashlib.sha256(bytes(encrypted) if isinstance(encrypted,(bytes,bytearray)) else str(encrypted).encode()).hexdigest() if encrypted else "","date_modified_utc":chromium_time(row.get("date_modified")),"use_count":row.get("use_count"),"use_date_utc":chromium_time(row.get("use_date")),"unmask_date_utc":chromium_time(row.get("unmask_date")),"manual_next_step":"Chromium credit-card inventory. Card number ciphertext is hash/length-only and never duplicated; use_count/use/unmask metadata may support behavior reconstruction but plaintext requires controlled key decryption."})
            except Exception:pass
        if "logins" in tables:
            cols=tables["logins"]
            select_cols=[name for name in ["origin_url","action_url","username_element","username_value","password_element","password_value","submit_element","signon_realm","date_created","date_last_used","date_password_modified","times_used","scheme","display_name"] if name.lower() in cols]
            if select_cols:
                try:
                    for values in conn.execute(f"SELECT {','.join(select_cols)} FROM logins ORDER BY rowid DESC LIMIT ?",(max_rows,)):
                        row=dict(zip(select_cols,values))
                        encrypted=row.get("password_value") or b""
                        if isinstance(encrypted,memoryview):encrypted=encrypted.tobytes()
                        rows.append({
                            "record_type":"mobile_chromium_login",
                            "database":relative,
                            "origin_url":row.get("origin_url") or "",
                            "action_url":row.get("action_url") or "",
                            "signon_realm":row.get("signon_realm") or "",
                            "username":row.get("username_value") or "",
                            "username_element":row.get("username_element") or "",
                            "password_element":row.get("password_element") or "",
                            "encrypted_password_length":len(encrypted) if isinstance(encrypted,(bytes,bytearray,str)) else 0,
                            "encrypted_password_sha256":hashlib.sha256(bytes(encrypted) if isinstance(encrypted,(bytes,bytearray)) else str(encrypted).encode()).hexdigest() if encrypted else "",
                            "times_used":row.get("times_used"),
                            "date_created_utc":chromium_time(row.get("date_created")),
                            "date_last_used_utc":chromium_time(row.get("date_last_used")),
                            "date_password_modified_utc":chromium_time(row.get("date_password_modified")),
                            "manual_next_step":"Mobile Chromium login row. Usernames/URLs/times are plaintext metadata, but password_value remains encrypted blob material hashed for correlation; do not claim plaintext without platform key decryption.",
                        })
                except Exception:
                    pass
        if "cookies" in tables:
            cols = tables["cookies"]
            select_cols = [name for name in ["creation_utc","host_key","top_frame_site_key","name","value","encrypted_value","path","expires_utc","is_secure","is_httponly","last_access_utc","last_update_utc","source_scheme","source_port"] if name.lower() in cols]
            if select_cols:
                try:
                    for values in conn.execute(f"SELECT {','.join(select_cols)} FROM cookies ORDER BY rowid DESC LIMIT ?", (max_rows,)):
                        row=dict(zip(select_cols,values))
                        rows.append({
                            "record_type":"mobile_chromium_cookie",
                            "database":relative,
                            "host":row.get("host_key") or "",
                            "name":row.get("name") or "",
                            "value":row.get("value") or "",
                            "encrypted_value_present":bool(row.get("encrypted_value")),
                            "encrypted_value_length":len(row.get("encrypted_value") or b""),
                            "path":row.get("path") or "",
                            "creation_time_utc":chromium_time(row.get("creation_utc")),
                            "expires_time_utc":chromium_time(row.get("expires_utc")),
                            "last_access_time_utc":chromium_time(row.get("last_access_utc") or row.get("last_update_utc")),
                            "secure":bool(row.get("is_secure")),
                            "httponly":bool(row.get("is_httponly")),
                            "manual_next_step":"Mobile Chromium cookie row. Plaintext value is preserved when stored plaintext; encrypted_value blobs are inventoried by length/presence only here and require platform-specific key decryption before claiming session content.",
                        })
                except Exception:
                    pass
        if "moz_formhistory" in tables:
            cols=tables["moz_formhistory"]
            select_cols=[name for name in ["id","fieldname","value","timesUsed","firstUsed","lastUsed","guid"] if name.lower() in cols]
            if select_cols:
                try:
                    for values in conn.execute(f"SELECT {','.join(select_cols)} FROM moz_formhistory ORDER BY rowid DESC LIMIT ?",(max_rows,)):
                        row=dict(zip(select_cols,values))
                        rows.append({"record_type":"firefox_form_history","database":relative,"formhistory_id":row.get("id"),"field_name":row.get("fieldname") or "","value":row.get("value") or "","times_used":row.get("timesUsed") or row.get("timesused"),"first_used_utc":unix_us_time(row.get("firstUsed") or row.get("firstused")),"last_used_utc":unix_us_time(row.get("lastUsed") or row.get("lastused")),"guid":row.get("guid") or "","manual_next_step":"Firefox form history row. firstUsed/lastUsed are Unix microseconds; field/value pairs are plaintext browser evidence and should be correlated with host/session manually."})
                except Exception:pass
        if "moz_cookies" in tables:
            cols=tables["moz_cookies"]
            select_cols=[name for name in ["id","host","name","value","path","expiry","lastAccessed","creationTime","isSecure","isHttpOnly","inBrowserElement","sameSite","schemeMap"] if name.lower() in cols]
            if select_cols:
                try:
                    for values in conn.execute(f"SELECT {','.join(select_cols)} FROM moz_cookies ORDER BY rowid DESC LIMIT ?",(max_rows,)):
                        row=dict(zip(select_cols,values))
                        rows.append({
                            "record_type":"mobile_firefox_cookie",
                            "database":relative,
                            "cookie_id":row.get("id"),
                            "host":row.get("host") or "",
                            "name":row.get("name") or "",
                            "value":row.get("value") or "",
                            "path":row.get("path") or "",
                            "expiry_utc":chromium_time(row.get("expiry")),
                            "last_accessed_utc":unix_us_time(row.get("lastAccessed")),
                            "creation_time_utc":unix_us_time(row.get("creationTime")),
                            "secure":bool(row.get("isSecure")),
                            "httponly":bool(row.get("isHttpOnly")),
                            "same_site":row.get("sameSite"),
                            "manual_next_step":"Firefox mobile cookie row. Firefox creation/lastAccessed timestamps are Unix microseconds while expiry is normally seconds; validate flags/domain/path before treating cookies as active sessions.",
                        })
                except Exception:
                    pass
        if "moz_places" in tables:
            cols=tables["moz_places"]
            select_cols=[name for name in ["id","url","title","rev_host","visit_count","hidden","typed","frecency","last_visit_date","guid","foreign_count","url_hash","description","preview_image_url","origin_id"] if name.lower() in cols]
            if select_cols:
                try:
                    for values in conn.execute(f"SELECT {','.join(select_cols)} FROM moz_places ORDER BY rowid DESC LIMIT ?",(max_rows,)):
                        row=dict(zip(select_cols,values))
                        rows.append({"record_type":"firefox_history_place","database":relative,"place_id":row.get("id"),"url":row.get("url") or "","title":row.get("title") or "","rev_host":row.get("rev_host") or "","visit_count":row.get("visit_count"),"hidden":bool(row.get("hidden")),"typed":bool(row.get("typed")),"frecency":row.get("frecency"),"last_visit_utc":unix_us_time(row.get("last_visit_date")),"guid":row.get("guid") or "","manual_next_step":"Firefox moz_places URL row. visit_count/hidden/typed are plaintext metadata; join place_id to moz_historyvisits for exact per-visit times/types."})
                except Exception:pass
        if "moz_historyvisits" in tables and "moz_places" in tables:
            hv_cols=tables["moz_historyvisits"]
            select_cols=[name for name in ["id","from_visit","place_id","visit_date","visit_type","session"] if name.lower() in hv_cols]
            if select_cols:
                try:
                    query="SELECT "+",".join("h."+name for name in select_cols)+",p.url,p.title FROM moz_historyvisits h LEFT JOIN moz_places p ON p.id=h.place_id ORDER BY h.visit_date DESC LIMIT ?"
                    for values in conn.execute(query,(max_rows,)):
                        names=select_cols+["url","title"];row=dict(zip(names,values))
                        rows.append({"record_type":"firefox_history_visit","database":relative,"visit_id":row.get("id"),"from_visit":row.get("from_visit"),"place_id":row.get("place_id"),"url":row.get("url") or "","title":row.get("title") or "","visit_utc":unix_us_time(row.get("visit_date")),"visit_type":row.get("visit_type"),"session":row.get("session"),"manual_next_step":"Firefox per-visit row. visit_type constants distinguish link/typed/bookmark/redirect/download/framed_link transitions; preserve exact numeric value because meanings are Firefox-version specific."})
                except Exception:pass
        if "moz_bookmarks" in tables and "moz_places" in tables:
            bookmark_cols = tables["moz_bookmarks"]
            place_cols = tables["moz_places"]
            if "fk" in bookmark_cols and "id" in place_cols and "url" in place_cols:
                select_cols = [name for name in ["id", "type", "parent", "position", "title", "dateAdded", "lastModified"] if name.lower() in bookmark_cols]
                try:
                    query = f"SELECT {','.join('b.' + name for name in select_cols)},p.url,p.title AS place_title,p.visit_count,p.last_visit_date FROM moz_bookmarks b LEFT JOIN moz_places p ON p.id=b.fk ORDER BY b.dateAdded DESC LIMIT ?"
                    for values in conn.execute(query, (max_rows,)):
                        names = select_cols + ["url", "place_title", "visit_count", "last_visit_date"]
                        row = dict(zip(names, values))
                        rows.append({
                            "record_type": "mobile_firefox_bookmark",
                            "database": relative,
                            "bookmark_id": row.get("id"),
                            "bookmark_type": row.get("type"),
                            "parent_folder_id": row.get("parent"),
                            "position": row.get("position"),
                            "title": row.get("title") or row.get("place_title") or "",
                            "url": row.get("url") or "",
                            "visit_count": row.get("visit_count"),
                            "date_added_utc": unix_us_time(row.get("dateAdded")),
                            "last_modified_utc": unix_us_time(row.get("lastModified")),
                            "last_visit_utc": unix_us_time(row.get("last_visit_date")),
                            "manual_next_step": "Firefox mobile bookmark row joined to moz_places. Firefox timestamps are microseconds since Unix epoch; parent_folder_id can be walked through moz_bookmarks folders for exact folder reconstruction.",
                        })
                except Exception:
                    pass
        if "downloads" in tables:
            cols = tables["downloads"]
            select_cols = [name for name in ["id","guid","target_path", "tab_url","site_url", "url", "start_time", "end_time","last_access_time", "file_name","original_mime_type","mime_type","received_bytes","total_bytes","state","danger_type","interrupt_reason","hash","opened","transient","referrer_url"] if name.lower() in cols]
            if select_cols:
                try:
                    for values in conn.execute(f"SELECT {','.join(select_cols)} FROM downloads ORDER BY rowid DESC LIMIT ?", (max_rows,)):
                        row = dict(zip(select_cols, values))
                        download_hash = row.get("hash") or b""
                        if isinstance(download_hash, memoryview):
                            download_hash = download_hash.tobytes()
                        rows.append({"record_type": "mobile_browser_download", "database": relative, "download_id": row.get("id"), "guid": row.get("guid") or "", "target_path": row.get("target_path", ""), "url": row.get("tab_url") or row.get("url") or row.get("site_url") or "", "site_url": row.get("site_url") or "", "referrer_url": row.get("referrer_url") or "", "file_name": row.get("file_name", ""), "mime_type": row.get("mime_type") or row.get("original_mime_type") or "", "received_bytes": row.get("received_bytes"), "total_bytes": row.get("total_bytes"), "state": row.get("state"), "danger_type": row.get("danger_type"), "interrupt_reason": row.get("interrupt_reason"), "download_hash_hex": bytes(download_hash).hex() if isinstance(download_hash, (bytes, bytearray)) else str(download_hash or ""), "opened": bool(row.get("opened")), "transient": bool(row.get("transient")), "start_time_utc": chromium_time(row.get("start_time", 0)), "end_time_utc": chromium_time(row.get("end_time", 0)), "last_access_time_utc": chromium_time(row.get("last_access_time", 0)), "manual_next_step": "Chromium download row. State/danger/interrupt values are version-specific constants; target path, URL/referrer, byte counts, hash blob and opened/transient flags are preserved for controlled file recovery and validation."})
                except Exception:
                    pass
    except Exception:
        return rows
    finally:
        conn.close()
    return rows


def scan_mobile_document_references(path: Path, relative: str, max_hits: int = 200, rows_per_table: int = 1000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    try:
        conn = sqlite3.connect(sqlite_readonly_uri(path), uri=True)
        conn.row_factory = sqlite3.Row
    except Exception:
        return rows
    try:
        tables = [str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        for table in tables[:120]:
            if len(rows) >= max_hits:
                break
            try:
                cursor = conn.execute(f"SELECT * FROM \"{table.replace(chr(34), chr(34)*2)}\" LIMIT ?", (rows_per_table,))
                column_names = [item[0] for item in cursor.description or []]
                for row_index, record in enumerate(cursor.fetchall()):
                    values = dict(record)
                    text_parts: list[str] = []
                    for key, value in values.items():
                        if isinstance(value, str):
                            text_parts.append(value)
                        elif isinstance(value, bytes) and len(value) <= 4096:
                            decoded = value.decode("utf-8", "ignore")
                            if decoded:
                                text_parts.append(decoded)
                    joined = "\n".join(text_parts)
                    matches = []
                    for match in DOCUMENT_EXTENSIONS_RE.finditer(joined):
                        candidate = match.group(0).strip("\"',;")
                        if len(candidate) >= 5:
                            matches.append(candidate)
                    if not matches:
                        continue
                    for document in matches[:5]:
                        key = (table, document)
                        if key in seen:
                            continue
                        seen.add(key)
                        temporal_columns = {name: values.get(name) for name in column_names if any(token in name.lower() for token in ("time", "date", "modified", "access"))}
                        rows.append({
                            "record_type": "android_document_reference",
                            "database": relative,
                            "table": table,
                            "row_index": row_index,
                            "document": document,
                            "filename": document.rsplit("/", 1)[-1],
                            "columns": column_names[:30],
                            "temporal_values": temporal_columns,
                            "text_preview": joined[:1200],
                            "app_hint": android_media_app_hint(relative + " " + document),
                            "manual_next_step": "Document references were found inside application SQLite rows rather than decoded through a vendor-specific schema. Use database/table/columns/timestamps to identify the owning app and validate last-opened or edited semantics manually.",
                        })
                        if len(rows) >= max_hits:
                            break
                    if len(rows) >= max_hits:
                        break
            except Exception:
                continue
        return rows
    finally:
        conn.close()


def parse_android_media_store(path: Path, relative: str, max_rows: int = 30000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        conn = sqlite3.connect(sqlite_readonly_uri(path), uri=True)
        conn.row_factory = sqlite3.Row
    except Exception:
        return rows
    try:
        tables = {str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        candidates = [table for table in ("files", "images", "video", "audio") if table in tables]
        if "files" not in candidates:
            return rows
        total = 0
        counts: dict[str, int] = {}
        for table in candidates:
            columns = {str(row[1]) for row in conn.execute(f"PRAGMA table_info({table})")}
            if "_data" not in columns:
                continue
            selected = [column for column in ("_id", "_data", "_display_name", "mime_type", "_size", "date_added", "date_modified", "datetaken", "latitude", "longitude", "duration", "width", "height", "volume_name", "owner_package_name", "relative_path", "bucket_display_name", "is_pending", "is_trashed") if column in columns]
            if not selected:
                continue
            query = f"SELECT {', '.join(selected)} FROM {table} LIMIT ?"
            for record in conn.execute(query, (max_rows,)):
                item = dict(record)
                file_path = str(item.get("_data") or "")
                owner = str(item.get("owner_package_name") or "")
                hint = android_media_app_hint(file_path, owner)
                counts[hint or "unknown"] = counts.get(hint or "unknown", 0) + 1
                total += 1
                rows.append({
                    "record_type": "android_media_store_item",
                    "database": relative,
                    "table": table,
                    "media_id": item.get("_id"),
                    "file_path": file_path,
                    "display_name": item.get("_display_name") or file_path.rsplit("/", 1)[-1],
                    "mime_type": item.get("mime_type") or "",
                    "size_bytes": item.get("_size") or "",
                    "date_added_utc": android_media_epoch(item.get("date_added")),
                    "date_modified_utc": android_media_epoch(item.get("date_modified")),
                    "owner_package_name": owner,
                    "app_hint": hint,
                    "date_taken_utc": android_media_epoch(item.get("datetaken")),
                    "latitude": item.get("latitude") or "",
                    "longitude": item.get("longitude") or "",
                    "duration_ms": item.get("duration") or "",
                    "width": item.get("width") or "",
                    "height": item.get("height") or "",
                    "volume_name": item.get("volume_name") or "",
                    "relative_path": item.get("relative_path") or "",
                    "bucket_display_name": item.get("bucket_display_name") or "",
                    "is_pending": item.get("is_pending") or "",
                    "is_trashed": item.get("is_trashed") or "",
                    "event_time": android_media_epoch(item.get("date_modified")) or android_media_epoch(item.get("date_added")),
                    "manual_next_step": "Android MediaStore rows tie gallery-visible files to paths, source package names, buckets and timestamps; filter app_hint/owner_package_name to answer source-application counts; GPS, datetaken, dimensions and volume values are retained when MediaStore records them.",
                })
                if total >= max_rows:
                    break
            if total >= max_rows:
                break
        if total:
            rows.insert(0, {"record_type": "android_media_store_summary", "database": relative, "total_rows": total, "app_counts": counts, "manual_next_step": "app_counts are heuristic owner/path based pivots; inspect underlying android_media_store_item rows before treating counts as final evidence."})
        return rows
    except Exception:
        return rows
    finally:
        conn.close()


ANDROID_CODENAME_MODELS = {
    "violet": "Redmi Note 7 Pro",
    "lavender": "Redmi Note 7",
    "cepheus": "Xiaomi Mi 9",
    "davinci": "Redmi K20 / Xiaomi Mi 9T",
    "raphael": "Redmi K20 Pro / Xiaomi Mi 9T Pro",
    "beryllium": "Pocophone F1",
    "dipper": "Xiaomi Mi 8",
    "polaris": "Xiaomi Mi MIX 2S",
    "sakura": "Redmi 6 Pro",
    "cactus": "Redmi 6A",
    "cereus": "Redmi 6",
    "whyred": "Redmi Note 5 Pro",
    "vince": "Redmi 5 Plus",
    "rosy": "Redmi 5",
    "riva": "Redmi 5A",
    "surya": "Poco X3 NFC",
    "gauguin": "Redmi Note 9 Pro 5G / Mi 10T Lite",
    "sweet": "Redmi Note 10 Pro",
    "spes": "Redmi Note 11",
    "veux": "Redmi Note 11 Pro 5G",
    "fog": "Redmi 10C",
    "selene": "Redmi 10",
    "camellia": "Redmi Note 10 5G",
    " alioth": "Redmi K40 / Poco F3",
}
ANDROID_CODENAME_MODELS.update({"alioth": "Redmi K40 / Poco F3", "lisa": "Xiaomi 11 Lite 5G NE", "courbet": "Mi 11 Lite 4G", "renoir": "Mi 11 Lite 5G", "venus": "Mi 11", "star": "Mi 11 Ultra", "cupid": "Xiaomi 12", "zeus": "Xiaomi 12 Pro"})
ANDROID_CODENAME_MODELS.pop(" alioth", None)


def parse_android_property_file(path: Path, relative: str) -> list[dict[str, Any]]:
    try:
        text = path.read_bytes().decode("utf-8", "replace")
    except Exception:
        return []
    keys = {
        "ro.serialno": "serial_number",
        "ro.product.model": "model",
        "ro.product.device": "device",
        "ro.product.manufacturer": "manufacturer",
        "ro.product.brand": "brand",
        "ro.build.version.release": "android_release",
        "ro.build.version.sdk": "android_sdk",
        "ro.build.date": "build_date",
        "ro.build.display.id": "build_display_id",
        "ro.build.fingerprint": "build_fingerprint",
        "ro.product.name": "product_name",
        "persist.sys.timezone": "timezone",
    }
    values: dict[str, str] = {}
    comments: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if "=" not in stripped:
            comments.append(stripped)
            continue
        key, value = stripped.split("=", 1)
        if key in keys:
            values[keys[key]] = value.strip()
    fingerprint = values.get("build_fingerprint", "")
    if fingerprint:
        parts = fingerprint.split(":", 1)
        before = parts[0].split("/")
        if len(before) >= 3:
            values.setdefault("fingerprint_brand", before[0])
            values.setdefault("fingerprint_product", before[1])
            values.setdefault("fingerprint_device", before[2])
            codename = before[2].lower()
            if codename in ANDROID_CODENAME_MODELS:
                values["marketing_model_guess"] = ANDROID_CODENAME_MODELS[codename]
                values["marketing_model_confidence"] = "codename-mapping-heuristic"
    if not any(values.get(key) for key in ("serial_number", "model", "manufacturer", "device", "build_fingerprint")):
        return []
    return [{
        "record_type": "android_device_properties",
        "database": relative,
        **values,
        "raw_comments": comments[:20],
        "manual_next_step": "Android build/vendor/default property files preserve device serial/model/manufacturer and build metadata. Correlate build date and app usage artifacts when a question asks model used on a specific date.",
    }]


def table_columns_map(conn: sqlite3.Connection, table: str) -> list[str]:
    try:
        return [str(row[1]) for row in conn.execute(f'PRAGMA table_info("{table.replace(chr(34), chr(34) * 2)}")')]
    except Exception:
        return []


def parse_whatsapp_sqlite_database(path: Path, relative: str, max_messages: int = 10000, max_contacts: int = 5000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        conn = sqlite3.connect(sqlite_readonly_uri(path), uri=True)
        conn.row_factory = sqlite3.Row
    except Exception:
        return rows
    try:
        tables = {str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not ({"messages", "message"} & tables):
            return rows
        jid_map: dict[int, str] = {}
        if "jid" in tables:
            try:
                for item in conn.execute("SELECT _id, raw_string, user, server FROM jid LIMIT ?", (max_contacts,)):
                    jid_map[int(item["_id"])] = str(item["raw_string"] or item["user"] or "")
            except Exception:
                pass
        chat_map: dict[int, str] = {}
        if "chat" in tables:
            try:
                columns = table_columns_map(conn, "chat")
                select = ", ".join(f'"{column}"' for column in columns)
                for item in conn.execute(f"SELECT {select} FROM chat LIMIT ?", (max_contacts,)):
                    row = dict(item)
                    chat_id = int(row.get("_id") or row.get("id") or 0)
                    jid_value = row.get("jid_row_id")
                    jid_text = jid_map.get(int(jid_value), "") if jid_value is not None and str(jid_value).isdigit() else ""
                    chat_map[chat_id] = str(row.get("subject") or jid_text or row.get("raw_string") or row.get("display_name") or "")
            except Exception:
                pass
        if "wa_contacts" in tables:
            try:
                columns = table_columns_map(conn, "wa_contacts")
                select = ", ".join(f'"{column}"' for column in columns)
                for item in conn.execute(f"SELECT {select} FROM wa_contacts LIMIT ?", (max_contacts,)):
                    row = dict(item)
                    rows.append({
                        "record_type": "whatsapp_contact",
                        "database": relative,
                        "jid": str(row.get("jid") or row.get("raw_string") or row.get("number") or ""),
                        "phone": str(row.get("number") or row.get("phone") or row.get("jid") or ""),
                        "display_name": str(row.get("display_name") or row.get("name") or row.get("given_name") or ""),
                        "wa_name": str(row.get("wa_name") or row.get("pushname") or ""),
                        "raw_subset": {key: row.get(key) for key in ["jid", "number", "display_name", "wa_name", "status", "is_whatsapp_user", "is_wa_created_contact"] if key in row},
                        "manual_next_step": "WhatsApp contact row preserved from wa_contacts. Correlate jid/phone with chat_row_id and message sender_jid_row_id mappings; exact application version can change schema semantics.",
                    })
            except Exception:
                pass
        if "message_media" in tables:
            try:
                media_columns = table_columns_map(conn, "message_media")
                media_select = ", ".join(f'"{column}"' for column in media_columns)
                for item in conn.execute(f"SELECT {media_select} FROM message_media LIMIT ?", (max_messages,)):
                    media_row = dict(item)
                    lower_media = {str(key).lower(): key for key in media_row}
                    def media_pick(*names):
                        for name in names:
                            key = lower_media.get(name.lower())
                            if key is not None and media_row.get(key) not in {None, ""}:
                                return media_row.get(key)
                        return ""
                    rows.append({
                        "record_type": "whatsapp_message_media",
                        "database": relative,
                        "table": "message_media",
                        "row_id": media_pick("_id", "id"),
                        "message_row_id": media_pick("message_row_id", "message_id"),
                        "file_path": media_pick("file_path", "media_file_path", "filePath"),
                        "media_name": media_pick("media_name", "file_name"),
                        "mime_type": media_pick("mime_type", "media_mime_type"),
                        "media_size": media_pick("file_size", "media_size"),
                        "media_hash": media_pick("media_hash", "file_hash"),
                        "media_key_timestamp": media_pick("media_key_timestamp"),
                        "raw_subset": {key: media_row.get(key) for key in list(media_row)[:30]},
                        "manual_next_step": "WhatsApp message_media row links a message row to application media paths/hashes. Validate whether the referenced file still exists under the extraction root and correlate message_row_id with the message table before claiming sent/received media content.",
                    })
            except Exception:
                pass
        table = "message" if "message" in tables else "messages"
        columns = table_columns_map(conn, table)
        select = ", ".join(f'"{column}"' for column in columns)
        order = "timestamp" if "timestamp" in columns else "_id" if "_id" in columns else "rowid"
        for item in conn.execute(f"SELECT {select} FROM \"{table}\" ORDER BY {order} LIMIT ?", (max_messages,)):
            row = dict(item)
            lower_keys = {str(key).lower(): key for key in row}
            def pick(*names):
                for name in names:
                    key = lower_keys.get(name.lower())
                    if key is not None and row.get(key) not in {None, ""}:
                        return row.get(key)
                return ""
            text = pick("text_data", "data", "text", "message", "body", "media_caption")
            remote_jid = pick("key_remote_jid", "remote_jid", "jid", "remote_resource")
            chat_row_id = pick("chat_row_id")
            sender_row_id = pick("sender_jid_row_id")
            if not remote_jid and chat_row_id not in {"", None}:
                try:
                    remote_jid = chat_map.get(int(chat_row_id), "")
                except Exception:
                    pass
            sender = jid_map.get(int(sender_row_id), "") if sender_row_id not in {"", None} and str(sender_row_id).isdigit() else ""
            message_type = pick("message_type", "media_wa_type", "type")
            timestamp = pick("timestamp", "received_timestamp", "creation", "date")
            rows.append({
                "record_type": "whatsapp_message",
                "database": relative,
                "table": table,
                "row_id": pick("_id", "id"),
                "key_id": pick("key_id", "key_id_value"),
                "timestamp": timestamp,
                "timestamp_utc": iso_from_epoch_ms(timestamp),
                "chat": remote_jid,
                "sender": sender,
                "from_me": pick("from_me", "key_from_me"),
                "message_type": message_type,
                "text": str(text or "")[:8000],
                "media_name": pick("media_name", "media_url", "media_file_path"),
                "media_hash": pick("media_hash"),
                "raw_subset": {key: row.get(key) for key in ["_id", "key_remote_jid", "key_from_me", "from_me", "timestamp", "text_data", "data", "message_type", "media_wa_type", "chat_row_id", "sender_jid_row_id", "media_name", "media_hash", "media_url"] if key in row},
                "manual_next_step": "WhatsApp semantic row. Schema varies by year/version: validate group sender versus chat JID using jid/chat mapping tables and inspect raw_subset/media references before drawing conclusions.",
            })
        return rows
    except Exception:
        return rows
    finally:
        conn.close()


def parse_telegram_cache_database(path: Path, relative: str, output_dir: Path, max_messages: int = 10000, max_users: int = 5000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        conn = sqlite3.connect(sqlite_readonly_uri(path), uri=True)
    except Exception:
        return rows
    try:
        tables = {str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "messages_v2" not in tables or "users" not in tables:
            return rows
        users: dict[int, dict[str, Any]] = {}
        for uid, name, data in conn.execute("SELECT uid, name, data FROM users LIMIT ?", (max_users,)):
            strings = extract_tl_like_strings(data or b"", max_length=1000)
            tl_object, tl_error = decode_tl_object(data or b"")
            parts = str(name or "").split(";;;")
            display_name = parts[0] if parts else ""
            username = parts[1] if len(parts) > 1 else ""
            phone = next((text for text in strings if re.fullmatch(r"\+?\d{7,15}", text)), "")
            row = {
                "record_type": "telegram_user",
                "app": "telegram_android",
                "database": relative,
                "uid": uid,
                "display_name": display_name,
                "username": username,
                "phone": phone,
                "tl_strings": strings[:10],
                "tl_object": truncate_decoded(tl_object) if tl_object else {},
                "tl_decode_error": tl_error,
                "manual_next_step": "Telegram user blobs are serialized TL objects; schema-driven decoded fields are included when recognized, while exact bytes/database uid and bounded strings remain the provenance for manual validation.",
            }
            rows.append(row)
            users[int(uid)] = row
        for did, date, unread_count, last_mid, data in conn.execute("SELECT did,date,unread_count,last_mid,data FROM dialogs LIMIT 5000"):
            dialog_tl, dialog_tl_error = decode_tl_object(data or b"")
            rows.append({
                "record_type": "telegram_dialog",
                "app": "telegram_android",
                "database": relative,
                "dialog_id": did,
                "peer": users.get(int(did), {}).get("display_name") or users.get(int(did), {}).get("username") or "",
                "last_activity": telegram_epoch_utc(date),
                "unread_count": unread_count,
                "last_message_id": last_mid,
                "tl_strings": extract_tl_like_strings(data or b"", max_length=1000)[:10],
                "tl_object": truncate_decoded(dialog_tl) if dialog_tl else {},
                "tl_decode_error": dialog_tl_error,
                "event_time": telegram_epoch_utc(date),
                "manual_next_step": "Dialog metadata ties peer id, last activity and unread state; correlate dialog_id with message uid and extracted media paths.",
            })
        blob_dir = output_dir / "telegram_blobs"
        for mid, uid, read_state, send_state, date, data, out, ttl, media, thread_reply_id, is_channel in conn.execute(
            "SELECT mid,uid,read_state,send_state,date,data,out,ttl,media,thread_reply_id,is_channel FROM messages_v2 ORDER BY date LIMIT ?", (max_messages,)
        ):
            blob = data or b""
            strings = extract_tl_like_strings(blob)
            tl_object, tl_error = decode_tl_object(blob)
            media_hint = telegram_media_hint(strings)
            text = ""
            if tl_object:
                for key in ("message", "text", "caption"):
                    value = tl_object.get(key)
                    if isinstance(value, str) and len(value) >= 3:
                        text = value
                        break
            for candidate in strings:
                if text:
                    break
                if re.search(r"application/|/storage/emulated/|/android/data/|\.tgs$|\.jpe?g$|\.mp4$|\.ogg$", candidate, re.I):
                    continue
                if len(candidate) >= 3:
                    text = candidate
                    break
            digest = hashlib.sha256(blob).hexdigest()
            blob_path = ""
            if blob and len(blob) <= 256 * 1024:
                blob_dir.mkdir(parents=True, exist_ok=True)
                target = blob_dir / f"{digest[:16]}_mid{mid}.tlblob"
                if not target.exists():
                    target.write_bytes(blob)
                blob_path = str(target)
            rows.append({
                "record_type": "telegram_message",
                "app": "telegram_android",
                "database": relative,
                "message_id": mid,
                "peer_id": uid,
                "peer": users.get(int(uid), {}).get("display_name") or users.get(int(uid), {}).get("username") or "",
                "timestamp_utc": telegram_epoch_utc(date),
                "outgoing": bool(out),
                "read_state": read_state,
                "send_state": send_state,
                "ttl": ttl,
                "media_flag": media,
                "thread_reply_id": thread_reply_id,
                "is_channel": bool(is_channel),
                "text": text,
                "tl_strings": strings[:12],
                "tl_object": truncate_decoded(tl_object) if tl_object else {},
                "tl_decode_error": tl_error,
                "media_hint": media_hint,
                "media_paths": [item for item in strings if item.startswith(("/storage/", "/Android/", "/android/"))][:5],
                "blob_sha256": digest,
                "blob_size": len(blob),
                "blob_path": blob_path,
                "event_time": telegram_epoch_utc(date),
                "manual_next_step": "Telegram messages are serialized TL objects. Schema-driven decoded fields are included when a constructor/layer is recognized; exact blob export, hash, database metadata, strings and media paths remain provenance. Validate ambiguous constructor layers before attributing fields.",
            })
        return rows
    except Exception:
        return rows
    finally:
        conn.close()


def parse_session_extension_cache(files: list[Path], root_path: Path) -> list[dict[str, Any]]:
    conversations: dict[str, dict[str, Any]] = {}
    for path in files:
        if root_path.is_file():
            relative = path.name
        else:
            try:
                relative = path.relative_to(root_path).as_posix()
            except ValueError:
                continue
        match = SESSION_CONVERSATION_RE.search(relative.lower())
        if not match:
            continue
        conversation_id = match.group(1)
        item = conversations.setdefault(conversation_id, {
            "record_type": "session_conversation_summary",
            "app": "session",
            "conversation_id": conversation_id,
            "cached_object_count": 0,
            "dedupe_count": 0,
            "dump_count": 0,
            "other_cache_count": 0,
            "example_paths": [],
        })
        item["cached_object_count"] += 1
        lowered = relative.lower()
        if "/dedupe/" in lowered:
            item["dedupe_count"] += 1
        elif "/dumps/" in lowered:
            item["dump_count"] += 1
        else:
            item["other_cache_count"] += 1
        if len(item["example_paths"]) < 5:
            item["example_paths"].append(relative)
    rows = list(conversations.values())
    if rows:
        probable_self = [row for row in rows if row.get("dump_count") and not row.get("dedupe_count") and sum(1 for other in rows if other.get("dedupe_count"))]
        self_count = min(1, len(probable_self))
        rows.append({
            "record_type": "session_conversation_overview",
            "app": "session",
            "conversation_count": len(conversations),
            "probable_self_thread_count": self_count,
            "estimated_external_contact_count": max(0, len(conversations) - self_count),
            "probable_self_conversation_ids": [row["conversation_id"] for row in probable_self[:3]],
            "confidence": "heuristic" if self_count else "low",
            "interpretation": "extensionCache conversation directories survive even when Session.sqlite is SQLCipher-encrypted; a dump-only conversation is a probable self-thread, so contacts are estimated as total conversations minus that thread",
        })
    return rows




def whatsapp_relative(path: Path, root_path: Path) -> str:
    try:
        return path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
    except ValueError:
        return path.name



def protobuf_varint(data: bytes, offset: int) -> tuple[int, int]:
    value = shift = 0
    while offset < len(data):
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, offset
        shift += 7
        if shift > 70:
            break
    raise ValueError("invalid protobuf varint")


def protobuf_length_delimited_fields(data: bytes) -> dict[int, list[bytes]]:
    fields: dict[int, list[bytes]] = {}
    offset = 0
    while offset < len(data):
        tag, offset = protobuf_varint(data, offset)
        field_number, wire_type = tag >> 3, tag & 7
        if wire_type == 0:
            _, offset = protobuf_varint(data, offset)
        elif wire_type == 1:
            offset += 8
        elif wire_type == 2:
            length, offset = protobuf_varint(data, offset)
            fields.setdefault(field_number, []).append(data[offset:offset + length])
            offset += length
        elif wire_type == 5:
            offset += 4
        else:
            raise ValueError("unsupported protobuf wire type")
    return fields


def whatsapp_crypt14_header(data: bytes) -> tuple[bytes, bytes, int]:
    """Return (key signature, IV, ciphertext offset) for a crypt14 protobuf envelope.

    Layout follows the MIT-licensed WhatsApp-Chat-Exporter android_crypt parser:
    the outer length-delimited field 2 contains a nested message whose field 3
    is the key signature and whose field 5 is the AES-GCM IV. The encrypted
    stream is followed by a 16-byte GCM tag and then a 16-byte trailer.
    """
    header_length, offset = protobuf_varint(data, 0)
    if data[offset:offset + 1] == b"\x01" and data[offset + 1:offset + 2] != b"\x08":
        offset += 1
    top = protobuf_length_delimited_fields(data[offset:offset + header_length])
    inner = protobuf_length_delimited_fields(top[2][0])
    return inner[3][0], inner[5][0], offset + header_length



def whatsapp_crypt15_header(data: bytes) -> tuple[bytes, int]:
    """Return (IV, ciphertext offset) for a crypt15 protobuf envelope."""
    header_length, offset = protobuf_varint(data, 0)
    top = protobuf_length_delimited_fields(data[offset:offset + header_length])
    inner = protobuf_length_delimited_fields(top[3][0])
    iv = inner[1][0]
    if len(iv) != 16:
        raise ValueError("crypt15 IV is not 16 bytes")
    return iv, offset + header_length


def decrypt_whatsapp_crypt12_payload(encrypted: bytes, key: bytes) -> tuple[bytes, str]:
    """Authenticated crypt12 payload decryption with its raw 67-byte header."""
    from Crypto.Cipher import AES  # type: ignore
    if len(encrypted) < 67 + 52:
        raise ValueError("crypt12 payload too short")
    header = encrypted[:67]
    iv = encrypted[51:67]
    payload = encrypted[67:]
    ciphertext = payload[:-36]
    tag = payload[-36:-20]
    checksum = payload[-20:-4]
    multifile = hashlib.md5(header + ciphertext + tag).digest() != checksum
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    compressed = cipher.decrypt(ciphertext)
    if multifile:
        compressed += cipher.decrypt(tag)
        cipher.verify(checksum)
        layout = "crypt12-raw-header-multifile"
    else:
        cipher.verify(tag)
        layout = "crypt12-raw-header-verified"
    return compressed, layout


def decrypt_whatsapp_crypt15_payload(encrypted: bytes, key: bytes) -> tuple[bytes, str]:
    from Crypto.Cipher import AES  # type: ignore
    """Authenticated crypt15 payload decryption.

    The encrypted stream is AES-GCM ciphertext, a 16-byte authentication tag and
    normally an MD5 checksum of ciphertext+tag. Multifile backups omit the MD5
    checksum and use the final 16 bytes as the tag instead.
    """
    iv, payload_offset = whatsapp_crypt15_header(encrypted)
    payload = encrypted[payload_offset:]
    if len(payload) < 48:
        raise ValueError("crypt15 payload too short")
    checksum = payload[-16:]
    tag = payload[-32:-16]
    ciphertext = payload[:-32]
    multifile = hashlib.md5(encrypted[:payload_offset] + ciphertext + tag).digest() != checksum
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    compressed = cipher.decrypt(ciphertext)
    if multifile:
        compressed += cipher.decrypt(tag)
        cipher.verify(checksum)
        layout = "crypt15-protobuf-multifile"
    else:
        cipher.verify(tag)
        layout = "crypt15-protobuf-verified"
    return compressed, layout


def parse_whatsapp_key_material(path: Path) -> bytes | None:
    """Extract crypt14 or crypt15 root key bytes without persisting them."""
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    if len(raw) == 32:
        return raw
    if raw[:2] == b"\xac\xed":
        marker = raw.find(b"\x78\x70")
        if marker >= 0 and marker + 38 <= len(raw) and int.from_bytes(raw[marker + 2:marker + 6], "big") == 32:
            return raw[marker + 6:marker + 38]
    if len(raw) >= 158:
        return raw
    try:
        text = re.sub(r"[\s-]", "", raw.decode("ascii"))
        if re.fullmatch(r"[0-9A-Fa-f]{64}", text):
            return bytes.fromhex(text)
    except UnicodeDecodeError:
        pass
    return None



def parse_whatsapp_incremental_zip(zip_path: Path, source_database: str, max_rows: int = 500) -> list[dict[str, Any]]:
    """Parse documented JSON members of WhatsApp incremental backup containers."""
    rows: list[dict[str, Any]] = []
    try:
        import zipfile
        with zipfile.ZipFile(zip_path) as archive:
            for member in archive.namelist():
                if len(rows) >= max_rows:
                    break
                lower = member.lower()
                if lower == "messages.bin":
                    data = archive.read(member)
                    rows.append({
                        "record_type": "whatsapp_incremental_protobuf_messages",
                        "database": source_database,
                        "member": member,
                        "size_bytes": len(data),
                        "sha256": hashlib.sha256(data).hexdigest(),
                        "manual_next_step": "messages.bin is WhatsApp's internal protobuf-like incremental message container; the authenticated member bytes are preserved in the decrypted ZIP for manual/reverse-engineering continuation.",
                    })
                    continue
                if not lower.endswith(".json"):
                    continue
                try:
                    parsed = json.loads(archive.read(member).decode("utf-8", "replace"))
                except Exception:
                    continue
                if "header" in parsed and isinstance(parsed.get("header"), dict):
                    rows.append({"record_type": "whatsapp_incremental_header", "database": source_database, "member": member, **{str(k): v for k, v in parsed["header"].items() if isinstance(v, (str, int, float, bool))}})
                    continue
                for table, value in parsed.items():
                    if not isinstance(value, list):
                        continue
                    for item in value[:max_rows]:
                        if len(rows) >= max_rows:
                            break
                        base = {"record_type": "whatsapp_incremental_record", "database": source_database, "member": member, "table": table}
                        if isinstance(item, dict):
                            base.update({str(k): v for k, v in item.items() if isinstance(v, (str, int, float, bool))})
                        else:
                            base["value"] = item
                            if table == "deleted_ids":
                                base["deleted_id"] = item
                        rows.append(base)
    except Exception:
        return rows
    return rows


def decrypt_whatsapp_crypt_databases(files: list[Path], root_path: Path, output_dir: Path, db_rows: list[dict[str, Any]], record_rows: list[dict[str, Any]], carved_rows: list[dict[str, Any]], max_databases: int = 4, max_bytes: int = 300 * 1024 * 1024) -> list[dict[str, Any]]:
    """Decrypt WhatsApp crypt12/14 backups when the companion key file is present.

    The widely documented format uses key bytes 126:158 of the 158-byte key file,
    database bytes 51:67 as the AES-GCM nonce, bytes before 51 as associated data,
    and the last 16 bytes as the authentication tag. Keys are never written out.
    """
    targets: list[Path] = []
    keys: list[Path] = []
    for path in files:
        if not path.is_file():
            continue
        lower = path.name.lower()
        relative_lower = whatsapp_relative(path, root_path).lower()
        if lower.endswith((".crypt12", ".crypt14", ".crypt15")) and ("whatsapp" in relative_lower or lower.startswith(("msgstore", "wa.", "wa-")) or ".db.crypt" in lower or ".backup.crypt" in lower):
            targets.append(path)
        elif lower in {"key", "encrypted_backup.key"} and ("whatsapp" in relative_lower or "msgstore" in relative_lower or path.parent == root_path or "files" in relative_lower):
            keys.append(path)
    rows: list[dict[str, Any]] = []
    if not targets:
        return rows
    if not keys:
        for target in targets[:max_databases]:
            rows.append({"record_type": "whatsapp_crypt_database", "database": whatsapp_relative(target, root_path), "status": "key_missing", "manual_next_step": "Provide the WhatsApp `key` file from data/data/com.whatsapp/files/key; crypt12/14 AES-GCM decryption is implemented once the key is present."})
        return rows
    try:
        from Crypto.Cipher import AES  # type: ignore
    except Exception:
        for target in targets[:max_databases]:
            rows.append({"record_type": "whatsapp_crypt_database", "database": whatsapp_relative(target, root_path), "status": "crypto_dependency_missing", "manual_next_step": "Install pycryptodome in the runtime to decrypt crypt12/14 WhatsApp backups."})
        return rows
    output_root = output_dir / "decrypted_whatsapp"
    output_root.mkdir(parents=True, exist_ok=True)
    for index, target in enumerate(targets[:max_databases], 1):
        relative = whatsapp_relative(target, root_path)
        try:
            if target.stat().st_size > max_bytes:
                rows.append({"record_type": "whatsapp_crypt_database", "database": relative, "status": "skipped_large", "size_bytes": target.stat().st_size})
                continue
            encrypted = target.read_bytes()
        except OSError as exc:
            rows.append({"record_type": "whatsapp_crypt_database", "database": relative, "status": "read_failed", "error": str(exc)[:200]})
            continue
        key_candidates: list[tuple[Path, bytes]] = []
        for key_path in keys:
            material = parse_whatsapp_key_material(key_path)
            if material:
                key_candidates.append((key_path, material))
        if not key_candidates:
            rows.append({"record_type": "whatsapp_crypt_database", "database": relative, "status": "key_invalid_size"})
            continue
        selected_key, key_material = key_candidates[0]
        if not target.name.lower().endswith(".crypt15"):
            try:
                wanted_signature, _, _ = whatsapp_crypt14_header(encrypted)
                for candidate_path, candidate_material in key_candidates:
                    if len(candidate_material) >= 158 and candidate_material[30:62] == wanted_signature:
                        selected_key, key_material = candidate_path, candidate_material
                        break
            except Exception:
                pass
        key_pairs = list(key_candidates)
        key_hash = hashlib.sha256(key_material).hexdigest()
        row: dict[str, Any] = {
            "record_type": "whatsapp_crypt_database",
            "database": relative,
            "key_file": whatsapp_relative(selected_key, root_path),
            "key_file_sha256": key_hash,
            "encrypted_sha256": hashlib.sha256(encrypted).hexdigest(),
            "encrypted_bytes": len(encrypted),
        }
        deferred_semantic_rows: list[dict[str, Any]] = []
        try:
            import hmac as hmac_module
            raw_key = key_material[126:158] if len(key_material) >= 158 else key_material[:32]
            if len(raw_key) != 32:
                raise ValueError("WhatsApp key material does not contain a 32-byte key")
            crypt15_intermediate = hmac_module.new(b"\x00" * 32, raw_key, hashlib.sha256).digest()
            derived_key = hmac_module.new(crypt15_intermediate, b"backup encryption\x01", hashlib.sha256).digest()
            is_crypt15 = target.name.lower().endswith(".crypt15")
            key_candidates = ([derived_key, raw_key] if is_crypt15 else [raw_key, derived_key])
            layouts: list[tuple[str, int, int, bytes, int]] = []
            if not is_crypt15:
                legacy_nonce = encrypted[51:67]
                legacy_nonce = legacy_nonce[:12] if len(legacy_nonce) >= 12 else legacy_nonce
                layouts.append(("crypt12-legacy-aad", 51, 67, encrypted[:51], 16))
            layouts.extend([
                ("crypt14-layout-a", 67, 191, b"", 12),
                ("crypt14-layout-b", 67, 190, b"", 12),
                ("crypt15-layout-a", 8, 72, b"", 12),
                ("crypt15-layout-b", 10, 74, b"", 12),
                ("short-envelope", 12, 24, b"", 12),
            ])
            crypt14_signature = b""
            crypt14_key_mismatch = False
            if not is_crypt15:
                try:
                    crypt14_signature, crypt14_iv, crypt14_payload_offset = whatsapp_crypt14_header(encrypted)
                    nonce_offset = encrypted.find(crypt14_iv, 0, min(len(encrypted), 320))
                    if crypt14_signature == key_material[30:62] and nonce_offset >= 0:
                        layouts.insert(0, ("crypt14-protobuf-header-verified", nonce_offset, crypt14_payload_offset, b"", len(crypt14_iv)))
                        row["crypt14_header_key_signature_match"] = True
                        row["crypt14_payload_offset"] = crypt14_payload_offset
                    elif crypt14_signature:
                        crypt14_key_mismatch = True
                except Exception:
                    pass
            protobuf_iv_pos = encrypted.find(b"\x2a\x10", 0, min(len(encrypted), 260))
            if protobuf_iv_pos >= 0:
                dynamic_len = encrypted[0]
                for payload_offset in {dynamic_len + 2, dynamic_len + 1, dynamic_len, 194, 193, 192}:
                    if 0 < payload_offset < len(encrypted):
                        layouts.insert(0, ("crypt14-protobuf-dynamic", protobuf_iv_pos + 2, payload_offset, b"", 16))
            plaintext = b""
            selected_layout = ""
            auth_errors: list[str] = []
            if target.name.lower().endswith(".crypt12"):
                try:
                    compressed, crypt12_layout = decrypt_whatsapp_crypt12_payload(encrypted, raw_key)
                    inflated12 = b""
                    for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
                        try:
                            inflated12 = zlib.decompress(compressed, wbits)
                            break
                        except zlib.error:
                            pass
                    if not inflated12 and compressed.startswith((b"SQLite format 3\x00", b"PK\x03\x04")):
                        inflated12 = compressed
                    if inflated12:
                        plaintext = inflated12
                        selected_layout = crypt12_layout
                        row["crypt12_raw_header"] = True
                except Exception as exc:
                    auth_errors.append(f"crypt12 raw layout: {str(exc)[:100]}")
            if is_crypt15 and not plaintext:
                # crypt15 carries no key-file signature, so ordinary and Business
                # backups commonly have multiple plausible keys in one extraction.
                # Authenticated GCM lets us select the right key without exposing it.
                candidate_errors=[]
                for candidate_path, candidate_material in key_pairs:
                    candidate_raw_key = candidate_material[126:158] if len(candidate_material) >= 158 else candidate_material[:32]
                    if len(candidate_raw_key) != 32:
                        continue
                    candidate_intermediate = hmac_module.new(b"\x00" * 32, candidate_raw_key, hashlib.sha256).digest()
                    candidate_derived_key = hmac_module.new(candidate_intermediate, b"backup encryption\x01", hashlib.sha256).digest()
                    try:
                        compressed, crypt15_layout = decrypt_whatsapp_crypt15_payload(encrypted, candidate_derived_key)
                        inflated15 = b""
                        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
                            try:
                                inflated15 = zlib.decompress(compressed, wbits)
                                break
                            except zlib.error:
                                pass
                        if not inflated15 and compressed.startswith((b"SQLite format 3\x00", b"PK\x03\x04")):
                            inflated15 = compressed
                        if inflated15:
                            plaintext = inflated15
                            selected_layout = crypt15_layout
                            row["crypt15_protobuf_header"] = True
                            selected_key, key_material = candidate_path, candidate_material
                            derived_key = candidate_derived_key
                            key_candidates = [derived_key, candidate_raw_key]
                            row["key_file"] = whatsapp_relative(selected_key, root_path)
                            row["key_file_sha256"] = hashlib.sha256(key_material).hexdigest()
                            break
                    except Exception as exc:
                        candidate_errors.append(f"{candidate_path.name}: {str(exc)[:80]}")
                if not plaintext and candidate_errors:
                    auth_errors.append("crypt15 protobuf layout key candidates: " + "; ".join(candidate_errors[:3]))
            for key_candidate in [] if plaintext else key_candidates:
                for layout_name, nonce_offset, payload_offset, aad, nonce_length in layouts:
                    if len(encrypted) <= payload_offset + 16:
                        continue
                    nonce = encrypted[nonce_offset:nonce_offset + nonce_length]
                    if len(nonce) != nonce_length:
                        continue
                    if layout_name == "crypt14-protobuf-header-verified":
                        encrypted_tail = encrypted[payload_offset:]
                        ciphertext = encrypted_tail[:-32] if len(encrypted_tail) > 32 else b""
                        tag = encrypted_tail[-32:-16] if len(encrypted_tail) > 32 else b""
                    else:
                        ciphertext = encrypted[payload_offset:-16]
                        tag = encrypted[-16:]
                    try:
                        cipher = AES.new(key_candidate, AES.MODE_GCM, nonce=nonce)
                        if aad:
                            cipher.update(aad)
                        compressed = cipher.decrypt_and_verify(ciphertext, tag)
                    except Exception as exc:
                        auth_errors.append(str(exc)[:60])
                        continue
                    inflated = b""
                    for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
                        try:
                            # GCM authentication is already cryptographic proof;
                            # preserve any valid zlib plaintext even when it is an
                            # incremental ZIP/container rather than a msgstore SQLite DB.
                            inflated = zlib.decompress(compressed, wbits)
                            break
                        except zlib.error:
                            pass
                    if not inflated and compressed.startswith(b"SQLite format 3\x00"):
                        inflated = compressed
                    if inflated:
                        plaintext = inflated
                        selected_layout = layout_name
                        break
                if plaintext:
                    break
            if not plaintext:
                raise ValueError(("crypt14 key signature mismatch; " if crypt14_key_mismatch else "") + "GCM authentication/SQLite verification failed across crypt12/14/15 layouts: " + (auth_errors[0] if auth_errors else "no candidate layout"))
            safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", Path(relative).name) or f"msgstore_{index}"
            if plaintext.startswith(b"SQLite format 3\x00"):
                content_type = "sqlite_database"
                output = output_root / f"{safe_name}.decrypted.sqlite"
            elif plaintext.startswith((b"PK\x03\x04", b"PK\x05\x06")):
                content_type = "zip_container"
                output = output_root / f"{safe_name}.decrypted.zip"
            else:
                content_type = "authenticated_unknown_binary"
                output = output_root / f"{safe_name}.decrypted.bin"
            output.write_bytes(plaintext)
            zip_members: list[str] = []
            if content_type == "zip_container":
                try:
                    import zipfile
                    with zipfile.ZipFile(output) as archive:
                        zip_members = archive.namelist()[:200]
                except Exception:
                    pass
            row.update({
                "status": "authenticated_decrypted",
                "output_path": str(output),
                "output_sha256": hashlib.sha256(plaintext).hexdigest(),
                "output_bytes": len(plaintext),
                "decrypted_content_type": content_type,
                "decryption_format": f"whatsapp {selected_layout} AES-GCM + zlib",
            })
            if zip_members:
                row["zip_members"] = zip_members[:80]
                row["manual_next_step"] = "This is a WhatsApp incremental internal ZIP/container, not a full SQLite msgstore; extract or inspect the listed members manually as intermediate evidence."
            if content_type == "sqlite_database":
                scan_sqlite_database(output, f"whatsapp_decrypted/{relative}", db_rows, record_rows, carved_rows, max_rows=150)
                semantic_rows = parse_whatsapp_sqlite_database(output, f"whatsapp_decrypted/{relative}")
                if semantic_rows:
                    deferred_semantic_rows.extend(semantic_rows)
                    row["semantic_rows_extracted"] = len(semantic_rows)
        except Exception as exc:
            row.update({"status": "authentication_or_decode_failed", "error": str(exc)[:300], "manual_next_step": "Authentication failure usually means the key file does not belong to this backup or the crypt revision layout differs; preserve the encrypted database and key hashes for offline analysis."})
        rows.append(row)
        rows.extend(deferred_semantic_rows)
        if row.get("decrypted_content_type") == "zip_container" and row.get("output_path"):
            rows.extend(parse_whatsapp_incremental_zip(Path(str(row["output_path"])), relative))
    return rows


def correlate_whatsapp_media(specialized_rows: list[dict[str, Any]], output_dir: Path) -> dict[str, Any]:
    media_files=[]
    for row in specialized_rows:
        if str(row.get("record_type") or "")=="mobile_opus_voice_file":
            source=str(row.get("source_file") or "")
            media_files.append({"record_type":row.get("record_type"),"source_file":source,"name":Path(source).name.lower(),"stem":Path(source).stem.lower(),"exported_path":row.get("source_copy_path") or row.get("wav_path"),"wav_path":row.get("wav_path",""),"sha256":row.get("sha256","")})
    correlations=[];unmatched=0
    for row in specialized_rows:
        if str(row.get("record_type") or "")!="whatsapp_message_media":continue
        references=[]
        for key in ("file_path","media_name"):
            value=str(row.get(key) or "")
            if value:references.extend([Path(value).name.lower(),Path(value).stem.lower()])
        hits=[]
        for media in media_files:
            if media["name"] in references or media["stem"] in references or media["sha256"] and media["sha256"]==str(row.get("media_hash") or ""):
                hits.append(media)
        if hits:
            row["correlated_media"]=[{key:value for key,value in hit.items() if key not in {"name","stem"}} for hit in hits[:10]]
            correlations.append({"message_media_row_id":row.get("row_id"),"message_row_id":row.get("message_row_id"),"file_path":row.get("file_path"),"media_name":row.get("media_name"),"correlated_media":row["correlated_media"],"database":row.get("database")})
        else:unmatched+=1
    if not correlations and not unmatched:return {}
    corr_dir=output_dir/"whatsapp_media_correlation";corr_dir.mkdir(parents=True,exist_ok=True)
    jsonl=corr_dir/"correlation.jsonl";write_jsonl(jsonl,correlations)
    md=corr_dir/"correlation.md"
    with md.open("w",encoding="utf-8") as handle:
        handle.write("# WhatsApp media correlation\n\nExact basename/stem/hash matches between message_media rows and controlled media exports. Absence of a match does not imply deletion: path rewrites, missing folders and schema differences are common.\n\n")
        for item in correlations[:500]:
            handle.write(f"- message `{item.get('message_row_id')}` media `{item.get('file_path') or item.get('media_name')}` matched {len(item.get('correlated_media') or [])} exported file(s).\n")
    return {"correlations":len(correlations),"unmatched_media_rows":unmatched,"jsonl":str(jsonl),"markdown":str(md),"manual_next_step":"Exact filename/stem/hash correlation only. Open correlation.jsonl and the controlled Opus/WAV exports, then validate message_row_id against WhatsApp message rows before attribution."}


def correlate_classic_wechat_media(specialized_rows: list[dict[str, Any]], output_dir: Path) -> dict[str, Any]:
    media_index={}
    for row in specialized_rows:
        if str(row.get("record_type") or "") not in {"wechat_dat_decoded","wechat_voice_file","wechat_media_file"}:continue
        source=str(row.get("source_file") or row.get("relative_source") or "")
        name=Path(source).name.lower();stem=Path(name).stem.lower()
        for key in {name,stem}:
            if key:media_index.setdefault(key,[]).append(row)
    matches=[];unmatched=0
    for message in specialized_rows:
        if message.get("record_type")!="wechat_message":continue
        refs=[]
        media_path=str(message.get("media_path") or "")
        if media_path:
            base=Path(media_path.replace("\\","/")).name.lower();stem=Path(base).stem.lower()
            refs.extend([base,stem])
        content=str(message.get("content") or "")
        refs.extend(match.lower() for match in re.findall(r"(?i)(msg_\d{6,}|\b[0-9a-f]{16,64}\b)",content)[:4])
        hits=[];seen=set()
        for ref in refs:
            if not ref:continue
            for hit in media_index.get(ref,[]):
                ident=(hit.get("record_type"),hit.get("source_file") or hit.get("relative_source"))
                if ident in seen:continue
                seen.add(ident);hits.append(hit)
        if hits:
            message["correlated_media"]=[{"record_type":hit.get("record_type"),"source_file":hit.get("source_file") or hit.get("relative_source"),"decoded_path":hit.get("decoded_path") or hit.get("exported_path") or hit.get("wav_file"),"sha256":hit.get("decoded_sha256") or hit.get("sha256")} for hit in hits[:10]]
            matches.append({"message_source":message.get("source_database",""),"table":message.get("source_table",""),"message_id":message.get("message_id"),"media_count":len(hits),"media":message["correlated_media"]})
        elif media_path:unmatched+=1
    avatar_matches=0
    for contact in specialized_rows:
        if contact.get("record_type")!="wechat_contact":continue
        hits=[];seen=set()
        for name in contact.get("avatar_expected_names") or []:
            for hit in media_index.get(str(name).lower(),[]):
                ident=(hit.get("record_type"),hit.get("source_file") or hit.get("relative_source"))
                if ident in seen:continue
                seen.add(ident);hits.append(hit)
        if hits:
            contact["correlated_avatars"]=[{"source_file":hit.get("source_file") or hit.get("relative_source"),"exported_path":hit.get("exported_path") or hit.get("decoded_path"),"sha256":hit.get("sha256") or hit.get("decoded_sha256")} for hit in hits[:5]]
            avatar_matches+=1
    correlation_dir=output_dir/"wechat_media_correlation";correlation_dir.mkdir(parents=True,exist_ok=True)
    jsonl_path=correlation_dir/"classic_correlation.jsonl";md_path=correlation_dir/"classic_correlation.md"
    with jsonl_path.open("w",encoding="utf-8") as handle:
        for item in matches:handle.write(json.dumps(item,ensure_ascii=False)+"\n")
    with md_path.open("w",encoding="utf-8") as handle:
        handle.write("# Classic WeChat media correlation\n\nExact filename/stem correlation only. Review unmatched references manually because WeChat directory layout and version-specific prefixes vary.\n\n")
        for item in matches[:1000]:
            handle.write(f"- message `{item.get('message_id')}` in `{item.get('message_source')}` matched {item.get('media_count')} media object(s)\n")
            for media in item.get("media",[])[:5]:handle.write(f"  - `{media.get('decoded_path') or media.get('source_file')}` sha256 `{str(media.get('sha256',''))[:16]}`\n")
    return {"matched_messages":len(matches),"avatar_contacts_matched":avatar_matches,"unmatched_media_path_messages":unmatched,"jsonl":str(jsonl_path),"markdown":str(md_path)}


def build_modern_im_conversation_index(specialized_rows: list[dict[str, Any]], output_dir: Path, max_lines: int = 200000) -> dict[str, Any]:
    """Merge authenticated QQ NT/WeChat message exports into analyst-friendly chronological indexes."""
    entries=[]
    source_count=0
    for row in specialized_rows:
        record_type=str(row.get("record_type") or "")
        if record_type not in {"wechat4_sqlcipher_database","qqnt_sqlcipher_database"}:continue
        semantic=row.get("semantic_analysis") or {}
        app="wechat4" if record_type.startswith("wechat") else "qqnt"
        exports=[]
        for table,info in (semantic.get("message_exports") or {}).items():
            path=(info or {}).get("path","")
            if path:exports.append((table,path))
        if not exports and semantic.get("message_export"):exports.append(("messages",semantic["message_export"]))
        for table,path in exports:
            try:lines=Path(path).read_text(encoding="utf-8").splitlines()
            except Exception:continue
            source_count+=1
            for line in lines[:max_lines]:
                try:item=json.loads(line)
                except Exception:continue
                entries.append({"app":app,"database":row.get("file",""),"table":table,"timestamp":item.get("timestamp") or item.get("msg_time") or 0,"timestamp_utc":item.get("timestamp_utc",""),"conversation":item.get("conversation_display_name") or item.get("conversation_username") or item.get("peer_uin") or item.get("table") or table,"sender":item.get("sender_wxid") or item.get("sender_uin") or item.get("group_sender_wxid") or "","type":item.get("type_label") or item.get("msg_type") or item.get("type") or "","text":item.get("content") or item.get("display_text") or item.get("text_only") or "","source_export":path,"raw_sha256":item.get("raw_sha256","")})
    # Classic decrypted WeChat rows are already semantic objects rather than
    # per-table export files, so project them into the same index directly.
    for row in specialized_rows:
        if row.get("record_type")!="wechat_message":continue
        timestamp_text=str(row.get("timestamp") or "")
        numeric=0
        try:
            if timestamp_text:numeric=int(datetime.fromisoformat(timestamp_text.replace("Z","+00:00")).timestamp())
        except Exception:pass
        entries.append({"app":"wechat-classic","database":row.get("source_database",""),"table":row.get("source_table",""),"timestamp":numeric,"timestamp_utc":timestamp_text,"conversation":row.get("talker_remark") or row.get("talker_nickname") or row.get("talker") or row.get("conversation_table",""),"sender":row.get("group_sender_wxid") or row.get("sender_hint",""),"type":row.get("message_type",""),"text":row.get("content",""),"source_export":"mobile_app_specialized.jsonl","raw_sha256":row.get("content_sha256","")})
    entries.sort(key=lambda item:(int(item.get("timestamp") or 0),str(item.get("app")),str(item.get("table"))))
    index_dir=output_dir/"modern_im_index";index_dir.mkdir(parents=True,exist_ok=True)
    jsonl_path=index_dir/"conversation_index.jsonl";md_path=index_dir/"conversation_index.md"
    with jsonl_path.open("w",encoding="utf-8") as handle:
        for item in entries:handle.write(json.dumps(item,ensure_ascii=False)+"\n")
    with md_path.open("w",encoding="utf-8") as handle:
        handle.write("# Modern IM conversation index\n\nChronological projection of authenticated QQ NT and WeChat 4 message exports. Empty fields mean schema gaps, not absence of evidence; use source_export/raw_sha256 for line-level verification.\n\n")
        for item in entries[:2000]:
            text=str(item.get("text","")).replace("\n"," / ")[:500]
            handle.write(f"- `{item.get('timestamp_utc') or item.get('timestamp')}` **{item.get('app')}** `{item.get('conversation')}` `{item.get('sender')}` {text}\n")
    return {"entries":len(entries),"source_exports":source_count,"jsonl":str(jsonl_path),"markdown":str(md_path)}


def write_mobile_analyst_handoff(output_dir: Path, root_path: Path, files: list[Path], db_rows: list[dict[str, Any]], record_rows: list[dict[str, Any]], carved_rows: list[dict[str, Any]], specialized_rows: list[dict[str, Any]]) -> dict[str, int]:
    """Write a compact manual-continuation package for mobile application analysis."""
    import hashlib
    databases: dict[str, dict[str, Any]] = {}
    for row in db_rows:
        database = str(row.get("database") or "")
        item = databases.setdefault(database, {"database": database, "tables": 0, "total_rows": 0, "categories": set(), "interesting_tables": []})
        item["tables"] += 1
        count = int(row.get("row_count") or 0)
        if count > 0:
            item["total_rows"] += count
        category = str(row.get("category") or "")
        if category:
            item["categories"].add(category)
        if row.get("interesting_columns") or category != "application_record":
            item["interesting_tables"].append({"table": row.get("table"), "row_count": row.get("row_count"), "category": category, "interesting_columns": row.get("interesting_columns", [])[:12]})
    file_index = {}
    root_is_file = root_path.is_file()
    for path in files:
        try:
            relative = path.name if root_is_file else path.relative_to(root_path).as_posix()
            file_index[relative] = path
        except Exception:
            continue
    inventory = []
    for database, item in sorted(databases.items()):
        path = file_index.get(database)
        entry = {
            "database": database,
            "tables": item["tables"],
            "total_rows": item["total_rows"],
            "categories": sorted(item["categories"]),
            "interesting_tables": item["interesting_tables"][:12],
        }
        if path:
            try:
                stat = path.stat()
                entry["source_path"] = str(path)
                entry["size_bytes"] = stat.st_size
                if stat.st_size <= 50 * 1024 * 1024:
                    entry["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
            except OSError:
                pass
        inventory.append(entry)
    encrypted = [row for row in specialized_rows if row.get("record_type") == "sqlcipher_encrypted_database"]
    key_findings = [row for row in specialized_rows if row.get("record_type") != "sqlcipher_encrypted_database"]
    controlled_exports=[]
    for directory in sorted((path for path in output_dir.iterdir() if path.is_dir()),key=lambda item:item.name):
        try:
            children=[child for child in directory.rglob("*") if child.is_file()]
            controlled_exports.append({"directory":directory.name,"path":str(directory),"file_count":len(children),"size_bytes":sum(child.stat().st_size for child in children[:10000]),"example_files":[str(child) for child in children[:12]]})
        except OSError:pass
    payload = {
        "evidence_root": str(root_path),
        "controlled_exports": controlled_exports,
        "databases": inventory,
        "encrypted_databases": encrypted[:100],
        "semantic_record_count": len(record_rows),
        "carved_text_count": len(carved_rows),
        "specialized_record_count": len(specialized_rows),
        "tables_file": "mobile_db_tables.jsonl",
        "records_file": "mobile_app_records.jsonl",
        "carved_file": "mobile_carved_text.jsonl",
        "specialized_file": "mobile_app_specialized.jsonl",
    }
    (output_dir / "mobile_analyst_handoff.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = [
        "# Mobile application analyst handoff",
        "",
        f"- Evidence root: `{root_path}`",
        f"- SQLite databases inventoried: `{len(inventory)}`",
        f"- Semantic sample rows: `{len(record_rows)}`; carved compressed text rows: `{len(carved_rows)}`",
        f"- SQLCipher-encrypted databases: `{len(encrypted)}`",
        "",
        "The JSONL files beside this handoff are the primary intermediate evidence. `mobile_db_tables.jsonl` preserves schemas/table counts, `mobile_app_records.jsonl` preserves decoded sample rows and blobs, and `mobile_carved_text.jsonl` preserves recovered WAL/compressed text and raw SQLite b-tree/deleted-record candidates. Open the original database paths below in DB Browser/SQLite for manual continuation.",
        "",
        "## Database inventory",
    ]
    if controlled_exports:
        lines.extend(["", "## Controlled intermediate exports", ""])
        for item in controlled_exports[:60]:
            lines.append(f"- `{item['directory']}` — `{item['file_count']}` files, `{item['size_bytes']}` bytes, `{item['path']}`")
    for item in inventory[:80]:
        sha = str(item.get("sha256") or "")[:16]
        lines.append(f"- `{item['database']}` — {item['tables']} tables, {item['total_rows']} rows, categories `{', '.join(item['categories'][:5])}`" + (f", sha256 `{sha}`" if sha else ""))
        for table in item.get("interesting_tables", [])[:4]:
            lines.append(f"  - `{table.get('table')}` rows `{table.get('row_count')}`, category `{table.get('category')}`, columns `{', '.join(table.get('interesting_columns') or [])}`")
    if encrypted:
        lines.extend(["", "## Encrypted databases requiring keys"])
        for row in encrypted[:30]:
            lines.append(f"- `{row.get('database')}` entropy `{row.get('first_page_entropy')}`; next step: recover the app key/IMEI+UIN/key spec, then run SQLCipher decrypt against this exact file")
    counts: dict[str, int] = {}
    for row in specialized_rows:
        record_type = str(row.get("record_type") or "unknown")
        counts[record_type] = counts.get(record_type, 0) + 1
    if counts:
        lines.extend(["", "## Specialized artifact counts"])
        for record_type, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:80]:
            lines.append(f"- `{record_type}` — `{count}` rows")
    interesting_rows = [row for row in specialized_rows if row.get("answer_candidate") or row.get("text") or row.get("subject") or row.get("url") or row.get("title")]
    if interesting_rows:
        lines.extend(["", "## High-value manual-review rows"])
        for row in interesting_rows[:80]:
            stamp = row.get("timestamp_utc") or row.get("visit_time_utc") or row.get("last_visit_utc") or row.get("last_visit_time_utc") or row.get("time_utc") or row.get("sent_utc") or row.get("modified_utc") or ""
            title = row.get("answer_candidate") or row.get("text") or row.get("subject") or row.get("title") or row.get("url") or ""
            source = row.get("database") or row.get("source_file") or ""
            lines.append(f"- `{row.get('record_type')}` `{stamp}` `{source}` — `{str(title)[:160]}`")
    wechat_rows = [row for row in specialized_rows if str(row.get("record_type") or "").startswith("wechat_")]
    if wechat_rows:
        lines.extend(["", "## WeChat key recovery and decryption"])
        for row in wechat_rows[:40]:
            if row.get("record_type") == "wechat_key_candidate":
                lines.append(f"- key candidate SHA256 `{row.get('derived_key_sha256','')[:16]}` from IMEI `{row.get('imei')}` + UIN `{row.get('uin')}` ({row.get('derivation')}); passphrase redacted; sources `{row.get('imei_source')}`, `{row.get('uin_source')}`")
            else:
                lines.append(f"- `{row.get('database')}` status `{row.get('status')}` profile `{row.get('profile', '')}` output `{row.get('output_path', '')}` error `{str(row.get('error', ''))[:120]}`")
    telegram_rows = [row for row in specialized_rows if str(row.get("record_type") or "").startswith("telegram_")]
    if telegram_rows:
        lines.extend(["", "## Telegram Android extraction"])
        messages = [row for row in telegram_rows if row.get("record_type") == "telegram_message"]
        users = [row for row in telegram_rows if row.get("record_type") == "telegram_user"]
        lines.append(f"- users `{len(users)}`; messages `{len(messages)}`; exported TL blobs under `telegram_blobs/` with SHA256 in each row")
        for row in messages[:12]:
            lines.append(f"- `{row.get('timestamp_utc')}` peer `{row.get('peer') or row.get('peer_id')}` out `{row.get('outgoing')}` text `{str(row.get('text', ''))[:120]}` media `{row.get('media_hint', '')}`")
            if row.get("media_paths"):
                lines.append(f"  - media path `{row.get('media_paths')[0]}`")
    whatsapp_rows = [row for row in specialized_rows if row.get("record_type") == "whatsapp_crypt_database"]
    if whatsapp_rows:
        lines.extend(["", "## WhatsApp encrypted backup decryption"])
        for row in whatsapp_rows[:30]:
            lines.append(f"- `{row.get('database')}` status `{row.get('status')}`; key `{row.get('key_file', '')}` sha256 `{str(row.get('key_file_sha256', ''))[:16]}`; output `{row.get('output_path', '')}` output_sha256 `{str(row.get('output_sha256', ''))[:16]}`")
            if row.get("manual_next_step"):
                lines.append(f"  - Next step: {row.get('manual_next_step')}")
    secure_rows = [row for row in specialized_rows if str(row.get("record_type") or "") in {"ios_signal_sqlcipher_database", "ios_session_sqlcipher_database", "android_signal_sqlcipher_database", "signal_android_encrypted_backup", "plaintext_header_sqlcipher_database", "ios_findmy_page_aes_ofb_database", "android_samsung_sqlcipher_database", "qqnt_sqlcipher_database", "wechat4_sqlcipher_database"}]
    if secure_rows:
        lines.extend(["", "## Secure messaging decryption workbench"])
        for row in secure_rows[:40]:
            lines.append(f"- `{row.get('record_type')}` `{row.get('file') or row.get('database')}` decrypted `{bool(row.get('decrypted'))}`; output `{row.get('decrypted_database') or row.get('database') or row.get('decrypted_output_dir', '')}`; authenticated pages `{row.get('hmac_verified_pages', row.get('frames', ''))}`")
            if row.get("table_exports"):
                for table, export in list(row.get("table_exports", {}).items())[:6]:
                    if isinstance(export, dict):lines.append(f"  - table `{table}` JSONL `{export.get('path')}` rows `{export.get('rows_exported')}`")
            if row.get("attachment_analysis"):
                analysis=row["attachment_analysis"]
                lines.append(f"  - attachments decrypted `{analysis.get('decrypted_attachments')}`, failed `{analysis.get('failed_attachments')}`, unreferenced `{analysis.get('unreferenced_files')}`")
            semantic=row.get("semantic_analysis") or {}
            if semantic:
                lines.append(f"  - semantic messages `{semantic.get('message_rows', 0)}`, contacts `{semantic.get('contact_rows', 0)}`; export `{semantic.get('message_export') or semantic.get('contacts_export', '')}`")
                for table,export in list((semantic.get("message_exports") or {}).items())[:4]:
                    lines.append(f"  - message table `{table}` JSONL `{export.get('path')}` rows `{export.get('rows_exported')}`")
            if row.get("manual_next_step"):
                lines.append(f"  - Next step: {row.get('manual_next_step')}")
    voice_rows=[row for row in specialized_rows if row.get("record_type")=="wechat_voice_file"]
    if voice_rows:
        lines.extend(["", "## Legacy WeChat voice exports"])
        for row in voice_rows[:30]:
            lines.append(f"- `{row.get('source_file')}` container `{row.get('container')}` frames `{row.get('frames','')}` standard `{row.get('standard_silk', row.get('amr_export',''))}` wav `{row.get('wav_file','')}`")
    attachment_rows=[row for row in specialized_rows if row.get("record_type") in {"wechat4_file_attachment","wechat4_video_attachment"}]
    if attachment_rows:
        lines.extend(["", "## WeChat 4.x file/video attachment caches"])
        for row in attachment_rows[:30]:
            lines.append(f"- `{row.get('source_file')}` export `{row.get('exported_path','')}` size `{row.get('size_bytes')}` md5 `{row.get('md5','')}`")
            if row.get("manual_next_step"):lines.append(f"  - Next step: {row.get('manual_next_step')}")
    qq_media_rows=[row for row in specialized_rows if row.get("record_type")=="qq_media_file"]
    if qq_media_rows:
        lines.extend(["", "## QQ media/file controlled exports"])
        for row in qq_media_rows[:30]:
            lines.append(f"- `{row.get('source_file')}` export `{row.get('exported_path','')}` size `{row.get('size_bytes')}` sha256 `{str(row.get('sha256',''))[:16]}`")
            if row.get("manual_next_step"):lines.append(f"  - Next step: {row.get('manual_next_step')}")
    media_rows=[row for row in specialized_rows if row.get("record_type")=="wechat4_dat_media"]
    if media_rows:
        lines.extend(["", "## WeChat 4.x segmented media"])
        for row in media_rows[:30]:
            lines.append(f"- `{row.get('source_file')}` decrypted `{bool(row.get('decrypted'))}` output `{row.get('decoded_path','')}` type `{row.get('decoded_type','')}` sha256 `{str(row.get('decoded_sha256',''))[:16]}` wxid `{row.get('wxid','')}`")
            if row.get("hevc_stream"):lines.append(f"  - embedded HEVC stream `{row.get('hevc_stream')}`")
            for correlation in (row.get("correlated_messages") or [])[:3]:lines.append(f"  - correlated message `{correlation.get('message_export')}:{correlation.get('message_export_line')}` time `{correlation.get('timestamp_utc')}` sender `{correlation.get('sender_wxid')}`")
            if row.get("manual_next_step"):lines.append(f"  - Next step: {row.get('manual_next_step')}")
    backup_rows=[row for row in specialized_rows if row.get("record_type")=="itunes_encrypted_backup"]
    if backup_rows:
        lines.extend(["", "## Encrypted iTunes/Finder backup reconstruction"])
        for row in backup_rows[:20]:
            lines.append(f"- `{row.get('backup_root')}` status `{row.get('status')}` files `{row.get('decrypted_files')}/{row.get('encrypted_files')}`; reconstructed root `{row.get('reconstructed_root','')}`; inventory `{row.get('file_inventory','')}`")
            if row.get("decrypted_manifest"):lines.append(f"  - decrypted Manifest `{row.get('decrypted_manifest')}` sha256 `{str(row.get('manifest_sha256',''))[:16]}`")
    keychain_rows = [row for row in specialized_rows if str(row.get("record_type") or "") in {"ios_keychain_encrypted_dump_summary", "ios_keychain_decrypted_item", "itunes_keychain_backup"}]
    if keychain_rows:
        lines.extend(["", "## iOS keychain controlled plaintext exports"])
        for row in keychain_rows[:30]:
            if row.get("decrypted_entries_export"):
                lines.append(f"- `{row.get('record_type')}` `{row.get('source_file') or row.get('file')}` export `{row.get('decrypted_entries_export')}`; use only inside the controlled case workspace")
            elif row.get("record_type") == "ios_keychain_decrypted_item":
                fields=row.get("decrypted_fields") or {}
                lines.append(f"- keychain item table `{row.get('keychain_table')}` account `{fields.get('acct','')}` service `{fields.get('svce','')}` access-group `{fields.get('agrp','')}` (secret redacted in row)")
    modern_index=output_dir/"modern_im_index"/"conversation_index.md"
    if modern_index.exists():
        lines.extend(["", "## Modern IM chronological conversation index", f"- merged authenticated QQ NT/WeChat message exports: `{modern_index}`", "- JSONL line-level projection: `"+str(output_dir/"modern_im_index"/"conversation_index.jsonl")+"`", "- Use empty conversation/sender fields as schema-gap indicators and verify raw_sha256/source_export before attribution."])
    classic_corr=output_dir/"wechat_media_correlation"/"classic_correlation.md"
    if classic_corr.exists():
        lines.extend(["", "## Classic WeChat media correlation", f"- exact filename/stem correlation report: `{classic_corr}`", "- JSONL matches: `"+str(output_dir/"wechat_media_correlation"/"classic_correlation.jsonl")+"`", "- Unmatched references remain manual because imgPath, thumbnail prefixes and directory layouts vary by WeChat version."])
    if key_findings:
        lines.extend(["", "## Specialized parser findings"])
        for row in key_findings[:20]:
            lines.append(f"- `{row.get('record_type')}` `{row.get('app', '')}` `{row.get('database', row.get('path', ''))}`")
    (output_dir / "mobile_analyst_handoff.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"databases": len(inventory), "encrypted_databases": len(encrypted), "inventory_entries": len(inventory)}



def extract_wechat_key_material(files: list[Path], root_path: Path, max_files: int = 300) -> dict[str, Any]:
    """Recover IMEI/UIN evidence and derive classic Android WeChat SQLCipher keys.

    Classic Android WeChat versions derive the EnMicroMsg.db passphrase as the
    first seven lowercase hex chars of MD5(IMEI + UIN). Newer versions can use
    different schemes, so rows are marked as candidates rather than truth.
    """
    root_is_file = root_path.is_file()
    imeis: dict[str, str] = {}
    uins: dict[str, str] = {}
    scanned = 0
    interesting_names = {"systeminfo.cfg", "compatibleinfo.cfg", "com.tencent.mm_preferences.xml", "system_config_prefs.xml", "mm_userservice.xml"}
    for path in files:
        if scanned >= max_files:
            break
        try:
            relative = path.name if root_is_file else path.relative_to(root_path).as_posix()
        except Exception:
            relative = path.name
        lowered = relative.lower()
        if not any(token in lowered for token in ["tencent.mm", "micromsg", "shared_prefs", "systeminfo", "compatibleinfo"]):
            continue
        try:
            if not path.is_file() or path.stat().st_size > 4 * 1024 * 1024:
                continue
            raw = path.read_bytes()
        except OSError:
            continue
        scanned += 1
        text = raw.decode("utf-8", "ignore")
        if path.name.lower() in interesting_names or "shared_prefs" in lowered or "systeminfo" in lowered or "compatibleinfo" in lowered:
            for match in re.finditer(r"(?i)(?:imei|deviceid|device_id)[^0-9A-Za-z]{0,80}([0-9A-Fa-f]{14,16})", text):
                imeis.setdefault(match.group(1), relative)
            for match in re.finditer(r"(?i)(?:uin|last_login_uin|default_uin)[^0-9-]{0,80}(-?\d{5,12})", text):
                uins.setdefault(match.group(1), relative)
            for match in re.finditer(r"(?i)<int\s+name=\"(?:uin|last_login_uin|default_uin)\"\s+value=\"(-?\d+)\"", text):
                uins.setdefault(match.group(1), relative)
            for match in re.finditer(r"(?i)<string\s+name=\"(?:imei|device_id|deviceid)\">([0-9A-Fa-f]{14,16})</string>", text):
                imeis.setdefault(match.group(1), relative)
        # Java-serialized/protobuf-ish config files often preserve the IMEI as a
        # plain ASCII digit string even when surrounding keys are opaque.
        for match in re.finditer(rb"(?<!\d)(\d{15})(?!\d)", raw):
            imeis.setdefault(match.group(1).decode(), relative)
    if uins:
        # Android 10+ often prevents WeChat from reading the hardware IMEI; the
        # app then falls back to this exact uppercase placeholder. Keep the older
        # all-digit placeholder as a secondary candidate because many public
        # writeups/datasets were built before that behavior.
        imeis.setdefault("1234567890ABCDEF", "android10-plus-default-placeholder")
        imeis.setdefault("123456789012345", "legacy-default-placeholder")
    candidates = []
    for imei, imei_source in list(imeis.items())[:10]:
        for uin, uin_source in list(uins.items())[:10]:
            digest = hashlib.md5((imei + uin).encode()).hexdigest()
            candidates.append({
                "record_type": "wechat_key_candidate",
                "imei": imei,
                "uin": uin,
                "imei_source": imei_source,
                "uin_source": uin_source,
                "_derived_key": digest[:7],
                "derived_key_sha256": hashlib.sha256(digest[:7].encode()).hexdigest(),
                "derivation": "md5(imei+uin)[:7]",
                "confidence": "candidate",
            })
    return {"imei_count": len(imeis), "uin_count": len(uins), "scanned_files": scanned, "candidates": candidates[:30]}


def decrypt_wechat_databases(files: list[Path], root_path: Path, output_dir: Path, key_candidates: list[dict[str, Any]], db_rows: list[dict[str, Any]], record_rows: list[dict[str, Any]], carved_rows: list[dict[str, Any]], max_databases: int = 4, max_attempts: int = 8) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not key_candidates:
        return rows
    root_is_file = root_path.is_file()
    targets = []
    for path in files:
        if path.name.lower() != "enmicromsg.db":
            continue
        try:
            relative = path.name if root_is_file else path.relative_to(root_path).as_posix()
        except Exception:
            relative = path.name
        targets.append((path, relative))
        if len(targets) >= max_databases:
            break
    attempts = 0
    for target_index, (path, relative) in enumerate(targets, 1):
        success = False
        for candidate in key_candidates:
            if attempts >= max_attempts or success:
                break
            attempts += 1
            target_dir = output_dir / "wechat_decrypted" / f"{target_index:02d}_{re.sub(r'[^A-Za-z0-9_.-]+', '_', relative)[:80]}"
            result = decrypt_sqlcipher_auto(path, target_dir, passphrase=str(candidate.get("_derived_key") or ""))
            selected = result.get("selected") or {}
            row = {
                "record_type": "wechat_sqlcipher_decrypt_result",
                "database": relative,
                "imei": candidate.get("imei"),
                "uin": candidate.get("uin"),
                "derived_key_sha256": candidate.get("derived_key_sha256"),
                "secret_handling": "derived SQLCipher passphrase redacted; SHA256 retained only for candidate matching",
                "derivation": candidate.get("derivation"),
                "status": result.get("status"),
                "profile": selected.get("profile"),
                "output_path": selected.get("output_path"),
                "table_count": selected.get("table_count"),
                "error": result.get("error", "") if result.get("status") != "decrypted" else "",
            }
            rows.append(row)
            if result.get("status") == "decrypted" and selected.get("output_path"):
                success = True
                try:
                    scan_sqlite_database(Path(str(selected["output_path"])), f"wechat_decrypted/{relative}", db_rows, record_rows, carved_rows, max_rows=100)
                except Exception as exc:
                    row["post_decrypt_scan_error"] = str(exc)[:300]
        if not success and not any(item.get("database") == relative and item.get("status") == "decrypted" for item in rows):
            rows.append({"record_type": "wechat_sqlcipher_decrypt_result", "database": relative, "status": "failed", "error": "bounded IMEI/UIN candidates did not authenticate the first page"})
    return rows



AMAROK_MARKS = ("!amk", "!amk1", "!amk2")


def decode_amarok_filename(filename: str) -> tuple[str, str] | None:
    if not filename.startswith("."):
        return None
    mark = next((mark for mark in sorted(AMAROK_MARKS, key=len, reverse=True) if filename.endswith(mark)), "")
    if not mark:
        return None
    encoded = filename[1:-len(mark)] if mark else filename[1:]
    try:
        decoded = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)).decode("utf-8")
    except Exception:
        return None
    if not decoded or "/" in decoded or decoded in {".", ".."}:
        return None
    return decoded, mark


def restore_amarok_payload(data: bytes, mark: str) -> tuple[bytes, str]:
    if mark == "!amk1":
        return bytes((~byte) & 0xFF for byte in data), "bitwise-not whole file"
    if mark == "!amk2":
        return bytes((~byte) & 0xFF for byte in data[:8]) + data[8:], "bitwise-not first 8 bytes"
    return data, "filename-only obfuscation"



def parse_shared_pref_strings(path: Path) -> dict[str, str]:
    try:
        import xml.etree.ElementTree as ElementTree
        root = ElementTree.parse(path).getroot()
    except Exception:
        return {}
    values: dict[str, str] = {}
    for node in root.iter():
        name = node.attrib.get("name", "")
        if name and node.text is not None:
            values[name] = node.text.strip()
    return values


def decrypt_conceal_gcm(envelope: bytes, key: bytes, entity: str) -> tuple[bytes, dict[str, Any]]:
    if len(envelope) < 30 or envelope[0] != 1 or envelope[1] not in {1, 2}:
        raise ValueError("not a Conceal AES-GCM envelope")
    config_id = envelope[1]
    expected_key_len = 16 if config_id == 1 else 32
    if len(key) != expected_key_len:
        raise ValueError(f"key length {len(key)} does not match Conceal KEY_{expected_key_len * 8}")
    iv = envelope[2:14]
    ciphertext = envelope[14:-16]
    tag = envelope[-16:]
    from Crypto.Cipher import AES  # type: ignore
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    cipher.update(envelope[:2] + entity.encode("utf-8"))
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    return plaintext, {"conceal_config": "KEY_128" if config_id == 1 else "KEY_256", "iv_hex": iv.hex(), "tag_hex": tag.hex(), "ciphertext_bytes": len(ciphertext)}


def parse_hawk2_files(files: list[Path], root_path: Path, max_entries: int = 500) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    key_rows: list[dict[str, Any]] = []
    hawk_paths: list[tuple[Path, str]] = []
    for path in files:
        try:
            relative = path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
        except ValueError:
            relative = path.name
        lowered = relative.lower()
        name = path.name.lower()
        if name.startswith("crypto.key") and name.endswith(".xml") or (name.endswith(".xml") and "crypto.key" in lowered):
            values = parse_shared_pref_strings(path)
            encoded = values.get("cipher_key", "")
            if encoded:
                try:
                    key = base64.b64decode(encoded + "=" * (-len(encoded) % 4))
                except Exception:
                    continue
                key_rows.append({"file": relative, "key": key, "encoded_sha256": hashlib.sha256(encoded.encode()).hexdigest(), "key_len": len(key)})
        if name == "hawk2.xml" or name.startswith("hawk2"):
            hawk_paths.append((path, relative))
    if not hawk_paths:
        return rows
    for path, relative in hawk_paths:
        values = parse_shared_pref_strings(path)
        for pref_name, serialized in list(values.items())[:max_entries]:
            if "@" not in serialized:
                rows.append({"record_type": "hawk2_unencrypted_or_unknown_value", "file": relative, "preference": pref_name, "serialized_preview": serialized[:500]})
                continue
            metadata, encoded_cipher = serialized.rsplit("@", 1)
            encoded_cipher = encoded_cipher.strip()
            decrypted_row: dict[str, Any] | None = None
            errors: list[str] = []
            for key_row in key_rows:
                try:
                    envelope = base64.b64decode(encoded_cipher + "=" * (-len(encoded_cipher) % 4))
                    plaintext, crypto_meta = decrypt_conceal_gcm(envelope, key_row["key"], pref_name)
                    text = plaintext.decode("utf-8", "replace")
                    decrypted_row = {
                        "record_type": "hawk2_decrypted_value",
                        "file": relative,
                        "preference": pref_name,
                        "type_metadata": metadata,
                        "plaintext": text,
                        "plaintext_sha256": hashlib.sha256(plaintext).hexdigest(),
                        "key_source_file": key_row["file"],
                        "key_len": key_row["key_len"],
                        **crypto_meta,
                        "answer_candidate": text if pref_name.upper() in {"LOCK", "PASSWORD", "PWD", "R_PWD", "MXT_PWD"} else "",
                        "manual_next_step": "Conceal/Hawk2 AES-GCM authentication succeeded. AAD was the two-byte format/config header plus the preference name, and the key came from crypto.KEY_*.xml cipher_key; plaintext can be trusted if GCM verification succeeded.",
                    }
                    break
                except Exception as exc:
                    errors.append(str(exc)[:120])
            if decrypted_row:
                rows.append(decrypted_row)
            else:
                rows.append({
                    "record_type": "hawk2_encrypted_value",
                    "file": relative,
                    "preference": pref_name,
                    "type_metadata": metadata,
                    "encrypted_base64": encoded_cipher,
                    "encrypted_sha256": hashlib.sha256(encoded_cipher.encode()).hexdigest(),
                    "key_candidates": len(key_rows),
                    "error_preview": errors[:3],
                    "manual_next_step": "Hawk2 value uses Facebook Conceal: base64 envelope byte0=1, byte1=config id, 12-byte IV, ciphertext, 16-byte GCM tag; AAD is envelope[:2]+preference name. Supply/locate the correct crypto.KEY_*.xml cipher_key to decrypt.",
                })
    return rows


def scan_amarok_hidden_files(files: list[Path], root_path: Path, output_dir: Path, max_files: int = 1000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    restored_dir = output_dir / "amarok_restored"
    for path in files:
        if len(rows) >= max_files:
            break
        try:
            relative = path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
        except ValueError:
            relative = path.name
        lowered = relative.lower()
        decoded_name = ""
        mark = ""
        decoded = decode_amarok_filename(path.name)
        if decoded:
            decoded_name, mark = decoded
        if "deltazero.amarok" in lowered and path.stat().st_size <= 10 * 1024 * 1024:
            try:
                data = path.read_bytes()
            except OSError:
                continue
            folder_candidates = sorted(set(match.decode("utf-8", "replace") for match in re.findall(rb"/storage/(?:emulated/\d+/|)[A-Za-z0-9_./% -]{2,240}", data)))
            package_candidates = sorted(set(match.decode("utf-8", "replace") for match in re.findall(rb"(?:com|cn|org|net|io|me|tv|cc)\.[A-Za-z0-9_.]{3,120}", data)))
            rows.append({
                "record_type": "amarok_state_file",
                "file": relative,
                "hidden_folder_candidates": folder_candidates[:30],
                "hidden_app_package_candidates": package_candidates[:30],
                "file_size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "manual_next_step": "Amarok state is AndroidX DataStore/protobuf-like. Exact bytes are preserved; inspect hidden_folder_candidates and package candidates rather than assuming plaintext preferences.",
            })
        if not decoded_name:
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        restored, transform = restore_amarok_payload(data, mark)
        original_dir = str(Path(relative).parent).replace("/", "_").strip("_") or "root"
        target_dir = restored_dir / original_dir
        target_dir.mkdir(parents=True, exist_ok=True)
        target = target_dir / decoded_name
        counter = 1
        while target.exists():
            target = target_dir / f"{counter}_{decoded_name}"
            counter += 1
        target.write_bytes(restored)
        rows.append({
            "record_type": "amarok_hidden_file",
            "hidden_file": relative,
            "decoded_filename": decoded_name,
            "obfuscation_mark": mark,
            "restored_path": str(target),
            "restored_relative_path": str(target.relative_to(output_dir)),
            "transform": transform,
            "original_sha256": hashlib.sha256(data).hexdigest(),
            "restored_sha256": hashlib.sha256(restored).hexdigest(),
            "size_bytes": len(data),
            "answer_candidate": decoded_name,
            "manual_next_step": "Amarok obfuscate mode encodes filenames as leading-dot URL-safe base64 plus !amk/!amk1/!amk2. This row gives the decoded original filename and a restored payload copy; validate image/document contents manually.",
        })
    return rows


INTERESTING_PREF_KEYWORDS = (
    "account", "login", "user", "uid", "uin", "wxid", "qq", "sec_uid", "token", "session", "device", "imei", "androidid", "android_id",
    "phone", "mobile", "email", "nick", "name", "search", "history", "install_id", "iid", "openid", "uuid", "key",
)
SENSITIVE_PREF_KEYWORDS = ("token", "session", "password", "secret", "key")


def parse_shared_prefs_file(path: Path, relative: str, max_entries: int = 400) -> list[dict[str, Any]]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return []
    if "<map" not in text[:2000] and "<?xml" not in text[:200]:
        return []
    rows: list[dict[str, Any]] = []
    package = ""
    parts = relative.replace("\\", "/").split("/")
    if "data" in parts:
        for index, part in enumerate(parts):
            if part in {"data", "user_de"} and index + 1 < len(parts) and "." in parts[index + 1]:
                package = parts[index + 1]
                break
            if part == "0" and index + 1 < len(parts) and "." in parts[index + 1]:
                package = parts[index + 1]
                break
    pattern = re.compile(r"<(?P<tag>string|int|long|boolean|float|double)\s+name=\"(?P<name>[^\"]+)\"(?:\s+value=\"(?P<attr>[^\"]*)\")?\s*(?:/>|>(?P<body>.*?)</(?P=tag)>)", re.DOTALL)
    for match in pattern.finditer(text):
        name = html_unescape(match.group("name") or "")
        value = html_unescape(match.group("attr") if match.group("attr") is not None else (match.group("body") or ""))
        lowered = name.lower()
        if not any(keyword in lowered for keyword in INTERESTING_PREF_KEYWORDS):
            continue
        sensitive = any(keyword in lowered for keyword in SENSITIVE_PREF_KEYWORDS)
        rows.append({
            "record_type": "mobile_shared_preference",
            "source_file": relative,
            "package": package,
            "preference_name": name,
            "preference_type": match.group("tag"),
            "value": value[:4000],
            "value_length": len(value),
            "value_sha256": hashlib.sha256(value.encode()).hexdigest() if value else "",
            "sensitive_hint": sensitive,
            "manual_next_step": "SharedPreferences XML value. Correlate account identifiers/device IDs with encrypted databases and MMKV key candidates; JSON-looking values may contain search/login history arrays.",
        })
        if len(rows) >= max_entries:
            break
    return rows


def html_unescape(value: str) -> str:
    import html
    return html.unescape(str(value or ""))


def scan_shared_prefs_files(files: list[Path], root_path: Path, max_files: int = 500) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    count = 0
    root_is_file = root_path.is_file()
    for path in files:
        if count >= max_files or not path.is_file() or path.suffix.lower() != ".xml":
            continue
        lowered = str(path).lower().replace("\\", "/")
        if "shared_prefs" not in lowered:
            continue
        try:
            if path.stat().st_size > 8 * 1024 * 1024:
                continue
            relative = path.name if root_is_file else path.relative_to(root_path).as_posix()
        except Exception:
            relative = path.name
        count += 1
        try:
            rows.extend(parse_shared_prefs_file(path, relative))
        except Exception:
            continue
    return rows



def scan_wechat_voice_files(files: list[Path], root_path: Path, output_dir: Path, max_files: int = 500) -> list[dict[str, Any]]:
    """Export legacy WeChat voice files as standard SILK/WAV when possible."""
    rows=[];voice_dir=output_dir/"wechat_voice_decoded";count=0;root_is_file=root_path.is_file()
    for path in files:
        if count>=max_files:break
        lowered=path.name.lower()
        if not lowered.endswith((".amr",".silk",".voice")):continue
        try:
            data=path.read_bytes();relative=path.name if root_is_file else path.relative_to(root_path).as_posix()
        except OSError:continue
        if len(data)>20*1024*1024:continue
        is_silk=data.startswith((b"\x02#!SILK_V3",b"#!SILK_V3"))
        is_amr=data.startswith(b"#!AMR")
        if not is_silk and not is_amr:continue
        count+=1
        row={"record_type":"wechat_voice_file","source_file":relative,"source_sha256":hashlib.sha256(data).hexdigest(),"source_size":len(data),"container":"silk" if is_silk else "amr","manual_next_step":"Voice file exported with provenance. SILK files are standardized and decoded to WAV when the offline silk-decoder toolchain is installed; AMR files may require ffmpeg/manual playback."}
        voice_dir.mkdir(parents=True,exist_ok=True)
        safe=re.sub(r"[^A-Za-z0-9_.-]+","_",path.name)[:100]
        if is_silk:
            try:
                standard,meta=standardize_wechat_silk(data);silk_path=voice_dir/(safe+".standard.silk");silk_path.write_bytes(standard)
                row.update(meta);row["standard_silk"]=str(silk_path)
                wav_meta=decode_standard_silk_to_wav(silk_path,voice_dir/(safe+".wav"));row.update(wav_meta)
            except Exception as exc:row["decode_error"]=str(exc)[:200]
        else:
            export=voice_dir/(safe+".amr");export.write_bytes(data);row["amr_export"]=str(export)
        rows.append(row)
    return rows


def scan_wechat_unencrypted_media(files: list[Path], root_path: Path, output_dir: Path, max_files: int = 500, max_bytes: int = 200*1024*1024) -> list[dict[str, Any]]:
    rows=[];count=0;root_is_file=root_path.is_file();export_root=output_dir/"wechat_media_exports"
    extensions={".jpg",".jpeg",".png",".gif",".webp",".bmp",".mp4",".mov",".m4v",".amr",".silk"}
    for path in files:
        if count>=max_files:break
        if path.suffix.lower() not in extensions or not path.is_file():continue
        try:
            relative=path.name if root_is_file else path.relative_to(root_path).as_posix()
            size=path.stat().st_size
        except OSError:continue
        lowered=relative.lower().replace("\\","/")
        if not any(token in lowered for token in ["micromsg","wechat","weixin","tencent.mm","filestorage","voice2","video/","image2","com.tencent.xin","/img/","/audio/"]):continue
        if size<=0 or size>max_bytes:continue
        count+=1
        try:data=path.read_bytes()
        except OSError:continue
        digest=hashlib.sha256(data).hexdigest();export_root.mkdir(parents=True,exist_ok=True)
        safe=re.sub(r"[^A-Za-z0-9_.-]+","_",relative)[-140:]
        target=export_root/(digest[:16]+"_"+safe);target.write_bytes(data)
        rows.append({"record_type":"wechat_media_file","source_file":relative,"exported_path":str(target),"size_bytes":size,"sha256":digest,"md5":hashlib.md5(data).hexdigest(),"manual_next_step":"Unencrypted WeChat media exported with hashes. Correlate filename stem with message imgPath/server IDs and chat timestamps before attribution."})
    return rows


def scan_wechat_dat_files(files: list[Path], root_path: Path, output_dir: Path, max_files: int = 300) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    decoded_dir = output_dir / "wechat_dat_decoded"
    root_is_file = root_path.is_file()
    tried = 0
    for path in files:
        if tried >= max_files:
            break
        if path.suffix.lower() != ".dat" or not path.is_file():
            continue
        try:
            relative = path.name if root_is_file else path.relative_to(root_path).as_posix()
        except Exception:
            relative = path.name
        lowered = relative.lower().replace("\\", "/")
        # WeChat caches are the primary target, but trying other small .dat files
        # is safe because decoding is accepted only when a known plaintext magic
        # authenticates the inferred XOR key.
        if not any(token in lowered for token in ["wechat", "weixin", "tencent", "micromsg", "filestorage", "xwechat"]):
            try:
                if path.stat().st_size > 4 * 1024 * 1024:
                    continue
            except OSError:
                continue
        tried += 1
        row = decrypt_wechat_dat(path, decoded_dir)
        if row:
            row["relative_source"] = relative
            if row.get("decoded_path"):
                try:
                    row["decoded_relative_path"] = str(Path(str(row["decoded_path"])).relative_to(output_dir))
                except Exception:
                    pass
            rows.append(row)
    return rows


def parse_firefox_logins_json(path: Path, relative: str, max_rows: int = 5000) -> list[dict[str, Any]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return []
    rows: list[dict[str, Any]] = []
    key4_present = (path.parent / "key4.db").is_file()
    for entry in (data.get("logins") or [])[:max_rows]:
        if not isinstance(entry, dict):
            continue
        user_blob = str(entry.get("encryptedUsername") or "")
        pass_blob = str(entry.get("encryptedPassword") or "")
        rows.append({
            "record_type": "firefox_saved_login_inventory",
            "source_file": relative,
            "guid": entry.get("guid") or "",
            "hostname": entry.get("hostname") or "",
            "form_submit_url": entry.get("formSubmitURL") or "",
            "http_realm": entry.get("httpRealm") or "",
            "username_field": entry.get("usernameField") or "",
            "password_field": entry.get("passwordField") or "",
            "times_used": entry.get("timesUsed"),
            "time_created_utc": unix_us_time((entry.get("timeCreated") or 0) * 1000) if entry.get("timeCreated") else "",
            "time_last_used_utc": unix_us_time((entry.get("timeLastUsed") or 0) * 1000) if entry.get("timeLastUsed") else "",
            "encrypted_username_length": len(user_blob),
            "encrypted_username_sha256": hashlib.sha256(user_blob.encode()).hexdigest() if user_blob else "",
            "encrypted_password_length": len(pass_blob),
            "encrypted_password_sha256": hashlib.sha256(pass_blob.encode()).hexdigest() if pass_blob else "",
            "key4_db_present": key4_present,
            "manual_next_step": "Firefox logins.json inventory. ASN.1/NSS encrypted blobs are hash/length-only in derived output; with key4.db and any required master password, perform controlled NSS decryption rather than assuming plaintext availability.",
        })
    return rows


def scan_android_package_inventory(files: list[Path], root_path: Path, max_rows: int = 1000) -> list[dict[str, Any]]:
    rows=[]
    package_rows={}
    apk_rows=[]
    for path in files[:200000]:
        try:
            relative=path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
        except Exception:
            relative=str(path)
        lowered=relative.lower()
        try:
            if lowered.endswith("data/system/packages.xml") or lowered.endswith("misc_ce/0/packages.xml"):
                root=ET.parse(path).getroot()
                for package in root.findall("package")[:max_rows]:
                    name=package.get("name") or ""
                    if not name:
                        continue
                    package_rows[name]={"source_file":relative,"package":name,"version_name":package.get("versionName") or "","version_code":package.get("versionCode") or package.get("versionCodeMajor") or "","code_path":package.get("codePath") or "","native_library_path":package.get("nativeLibraryPath") or "","shared_user_id":package.get("sharedUserId") or package.get("userId") or "","first_install_time":package.get("firstInstallTime") or "","last_update_time":package.get("lastUpdateTime") or "","installer":package.get("installer") or "","source_type":"packages.xml"}
            elif lowered.endswith("data/system/packages.list"):
                for line in path.read_text(encoding="utf-8",errors="replace").splitlines()[:max_rows]:
                    parts=line.split()
                    if len(parts)>=4:
                        package_rows.setdefault(parts[0],{"source_file":relative,"package":parts[0],"uid":parts[1],"debuggable":parts[2],"data_directory":parts[3],"seinfo":parts[4] if len(parts)>4 else "","source_type":"packages.list"})
            elif path.name.lower() in {"base.apk","split_config.arm64_v8a.apk","split_config.en.apk"} and "/app/" in lowered:
                parts=relative.split("/")
                package_hint=""
                for part in reversed(parts[:-1]):
                    cleaned=re.sub(r"^~~[^/]*", "", part)
                    cleaned=re.sub(r"-[A-Za-z0-9_-]{6,}$", "", cleaned)
                    cleaned=re.sub(r"-\d+$", "", cleaned)
                    if cleaned and cleaned not in {"app","data"}:
                        package_hint=cleaned
                        break
                apk_rows.append({"source_file":relative,"package":package_hint or path.parent.name,"apk_file":relative,"size_bytes":path.stat().st_size,"source_type":"apk-path-inference"})
        except Exception:
            continue
    for row in list(package_rows.values())[:max_rows]:
        row.update({"record_type":"android_installed_package","manual_next_step":"Installed Android package inventory is attribution context, not proof of current use. Correlate package data directory, APK hash/signature, user ID/profile, installation timestamps and application databases before attributing artifacts."})
        rows.append(row)
    for row in apk_rows[:max(0,max_rows-len(rows))]:
        row.update({"record_type":"android_installed_apk","manual_next_step":"APK path inference is heuristic because Android uses randomized install directories. Validate the actual package/version/signer by parsing base.apk or packages.xml before attribution."})
        rows.append(row)
    return rows[:max_rows]


def scan_android_multiuser_context(files: list[Path], root_path: Path, max_rows: int = 200) -> list[dict[str, Any]]:
    rows=[]
    seen=set()
    patterns=[
        re.compile(r"(?:^|/)data/user(?:_de)?/(\d+)(?:/|$)"),
        re.compile(r"(?:^|/)storage/emulated/(\d+)(?:/|$)"),
        re.compile(r"(?:^|/)misc/profiles/cur/(\d+)(?:/|$)"),
        re.compile(r"(?:^|/)system/users/(\d+)\.xml$"),
    ]
    package_hits=set()
    for path in files[:200000]:
        try:
            relative=path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
        except Exception:
            relative=str(path)
        lowered=relative.lower()
        for package,label in (("com.samsung.knox.securefolder","samsung-secure-folder-package"),("com.miui.securitycore","miui-security-core"),("com.huawei.hidisk","huawei-private-space-component")):
            if package in lowered:
                package_hits.add((package,label))
        for pattern in patterns:
            match=pattern.search(relative)
            if not match:
                continue
            user_id=int(match.group(1))
            key=(user_id,"secure" if "com.samsung.knox.securefolder" in lowered else "path")
            if key in seen or len(rows)>=max_rows:
                continue
            seen.add(key)
            if user_id==0:
                profile="primary-owner"
                confidence="high"
            elif user_id==150 or "com.samsung.knox.securefolder" in lowered:
                profile="possible-samsung-secure-folder"
                confidence="heuristic"
            elif user_id==999:
                profile="possible-xiaomi-second-space"
                confidence="heuristic"
            elif user_id>=10:
                profile="secondary-user-work-profile-or-oem-private-space"
                confidence="generic-android-multiuser"
            else:
                profile="non-owner-android-user"
                confidence="generic-android-multiuser"
            rows.append({"record_type":"android_multiuser_context","file":relative,"android_user_id":user_id,"profile_interpretation":profile,"confidence":confidence,"secure_folder_package_present":"com.samsung.knox.securefolder" in lowered,"manual_next_step":"Android multi-user/profile context is inferred from path user IDs, not decrypted container content. Correlate /system/users/<id>.xml, package names, creation times and per-user artifacts before attributing data to Secure Folder, Second Space, work profile or another user."})
            break
    for package,label in sorted(package_hits)[:max_rows-len(rows)]:
        rows.append({"record_type":"android_oem_security_component","package":package,"component_interpretation":label,"manual_next_step":"OEM security/private-profile component detected by package path. Presence does not prove private data is accessible; inspect associated user IDs, encrypted artifact inventory and per-user databases before attribution."})
    return rows


def scan_encrypted_mobile_artifacts(files: list[Path], root_path: Path, max_rows: int = 500) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    interesting_names = {"data.xml", "dataupi.xml", "dataerupee.xml", "keystore", "keychain", "master_key", "masterkey"}
    compressed_magic = (b"PK\x03\x04", b"\x1f\x8b", b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"\xfd7zXZ\x00", b"\x28\xb5\x2f\xfd")
    for path in files:
        if len(rows) >= max_rows:
            break
        try:
            size = path.stat().st_size
            if size < 24 or size > 100 * 1024 * 1024:
                continue
            relative = path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
            lowered = relative.lower()
            name = path.name.lower()
            suffix = path.suffix.lower()
            interesting = (
                name in interesting_names
                or suffix in {".enc", ".keystore", ".key", ".crypt", ".crypto"}
                or (suffix == ".backup" and "signal" in lowered)
                or "keystore" in lowered
                or "encrypted" in lowered
                or ("shared_prefs" in lowered and suffix == ".xml")
            )
            if not interesting or suffix in {".db", ".sqlite", ".sqlite3", ".db3", ".sqlitedb", ".storedata"}:
                continue
            with path.open("rb") as handle:
                sample = handle.read(min(size, 8192))
            if sample.startswith(compressed_magic):
                continue
            entropy_value = byte_entropy(sample)
            xml_plaintext = sample.lstrip().startswith((b"<", b"<?xml"))
            explicit = name in interesting_names or suffix in {".enc", ".keystore", ".key", ".crypt", ".crypto"} or "keystore" in lowered or "encrypted" in lowered or (suffix == ".backup" and "signal" in lowered)
            if not explicit and xml_plaintext:
                continue
            if entropy_value < 7.0 and not explicit:
                continue
            if suffix == ".backup" and "signal" in lowered:
                protection = "signal-encrypted-android-backup"
            elif "keystore" in lowered or suffix in {".keystore", ".key"}:
                protection = "android-keystore-or-key-material"
            elif "shared_prefs" in lowered:
                protection = "possible-tee-bound-encrypted-shared-preferences"
            elif entropy_value >= 7.45:
                protection = "high-entropy-encrypted-or-compressed-application-data"
            else:
                protection = "explicitly-named-encrypted-artifact"
            rows.append({
                "record_type": "mobile_encrypted_artifact_inventory",
                "file": relative,
                "size_bytes": size,
                "sample_entropy": round(entropy_value, 4),
                "protection_class": protection,
                "backup_format": "signal-android-backup" if suffix == ".backup" and "signal" in lowered else "",
                "plaintext_xml": xml_plaintext,
                "manual_next_step": "Encrypted/protected mobile artifact inventoried without claiming decryption. Determine the app-specific KEK/TEE/keystore wrapping chain from acquisition context, paired device state or application reversing before attempting decryption; compressed/high-entropy files are not proof of encryption.",
            })
        except OSError:
            continue
    return rows



def signal_backup_passphrase_candidates(files: list[Path], root_path: Path, max_candidates: int = 5) -> list[tuple[str, str]]:
    """Collect explicitly supplied/nearby 30-digit Signal backup passphrases.

    Passphrases are returned only in memory. Rows record the source label, never
    the secret value or a brute-forceable digest.
    """
    candidates: list[tuple[str, str]] = []
    env_values = os.environ.get("MACDFIR_SIGNAL_BACKUP_PASSPHRASES", "")
    for index, value in enumerate(re.split(r"[\n,;]+", env_values)):
        cleaned = re.sub(r"[^0-9]", "", value)
        if len(cleaned) == 30:
            candidates.append((f"environment[{index}]", cleaned))
    interesting = ("signal", "backup", "passphrase", "password", "readme", "notes", "note", "secret", "clue")
    for path in files:
        try:
            relative = path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
        except Exception:
            relative = path.name
        lowered = relative.lower()
        if path.stat().st_size > 1024 * 1024 or not any(token in lowered for token in interesting):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")[:200000]
        except Exception:
            continue
        for match in re.finditer(r"(?<![0-9])(?:[0-9]{5}[ -]?){6}(?![0-9])", text):
            cleaned = re.sub(r"[^0-9]", "", match.group(0))
            if len(cleaned) == 30:
                candidates.append((relative, cleaned))
                break
    unique=[];seen=set()
    for source,value in candidates:
        if value not in seen:
            seen.add(value);unique.append((source,value))
        if len(unique)>=max_candidates:break
    return unique


def scan_signal_backups(files: list[Path], root_path: Path, output_dir: Path, max_backups: int = 10) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    backups=[]
    for path in files:
        try:
            relative = path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
        except Exception:
            relative = path.name
        lowered = relative.lower().replace("\\", "/")
        if path.suffix.lower() == ".backup" and ("signal" in lowered or "/org.thoughtcrime.securesms/" in lowered):
            backups.append((path, relative))
    if not backups:
        return rows
    candidates = signal_backup_passphrase_candidates(files, root_path)
    for path, relative in backups[:max_backups]:
        row: dict[str, Any] = {
            "record_type": "signal_android_encrypted_backup",
            "file": relative,
            "size_bytes": path.stat().st_size,
            "backup_sha256": hashlib.sha256(path.read_bytes()).hexdigest() if path.stat().st_size < 512 * 1024 * 1024 else "",
            "passphrase_candidates_tested": len(candidates),
            "manual_next_step": "Signal Android encrypted backup. If no passphrase candidate succeeds, supply the 30-digit backup passphrase through MACDFIR_SIGNAL_BACKUP_PASSPHRASES or manually use the documented backup format; plaintext output must remain controlled evidence.",
        }
        for index, (source, passphrase) in enumerate(candidates):
            target = output_dir / "signal_decrypted" / re.sub(r"[^A-Za-z0-9_.-]+", "_", relative)[:80]
            try:
                metadata = decrypt_signal_backup(path, passphrase, target)
            except Exception as exc:
                message = str(exc)
                if "MAC mismatch" not in message:
                    row["last_decrypt_error"] = message[:300]
                continue
            row.update({
                "decrypted": True,
                "passphrase_source": source,
                "passphrase_candidate_index": index,
                "decrypted_output_dir": str(target),
                **{key: value for key, value in metadata.items() if key != "backup_sha256"},
                "manual_next_step": "Signal backup decrypted and MAC-authenticated. Open database.sqlite directly, correlate attachment rowIds with attachment tables, and review preferences/key_value JSON. Plaintext remains only in the controlled output directory; passphrase is not recorded.",
            })
            break
        rows.append(row)
    return rows



def keychain_text(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "ignore").rstrip("\x00")
    return str(value) if value is not None else ""


def grdb_keychain_specs(files: list[Path], root_path: Path) -> dict[str, list[dict[str, Any]]]:
    """Load 48-byte GRDB SQLCipher key specs from supported exported keychains."""
    specs={"signal":[], "session":[]}
    wanted={
        "signal":("org.whispersystems.signal","GRDBDatabaseCipherKeySpec"),
        "session":("com.loki-project.loki-messenger","GRDBDatabaseCipherKeySpec"),
    }
    for path in files:
        if path.name not in ("backup_keychain_v2.plist","keychain-backup.plist"):
            continue
        for entry in plaintext_keychain_entries(path):
            secret=entry.get("v_Data")
            if isinstance(secret,str):secret=secret.encode("utf-8")
            if not isinstance(secret,(bytes,bytearray)) or len(bytes(secret)) != 48:continue
            access=keychain_text(entry.get("agrp"));account=keychain_text(entry.get("acct"))
            for app,(access_needle,account_needle) in wanted.items():
                if access_needle.lower() in access.lower() and account_needle.lower() in account.lower():
                    copied={"key":bytes(secret)[:32],"salt":bytes(secret)[32:48],"source_keychain":path.name,"account":account,"access_group":access}
                    if not any(existing["key"]==copied["key"] and existing["salt"]==copied["salt"] for existing in specs[app]):specs[app].append(copied)
    return specs


def export_sqlite_table_jsonl(db_path: Path, output_dir: Path, table_patterns: tuple[str, ...], max_tables: int = 12, max_rows: int = 1000) -> dict[str, Any]:
    exports={}
    try:
        conn=sqlite3.connect(f"file:{db_path}?mode=ro",uri=True)
        conn.row_factory=sqlite3.Row
        names=[row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
        selected=[]
        for name in names:
            lowered=name.lower()
            if any(pattern in lowered for pattern in table_patterns):selected.append(name)
        for name in selected[:max_tables]:
            target=output_dir/(re.sub(r"[^A-Za-z0-9_.-]+","_",name)+".jsonl")
            count=0
            with target.open("w",encoding="utf-8") as handle:
                for row in conn.execute(f'SELECT * FROM "{name.replace(chr(34), chr(34)*2)}" LIMIT ?',(max_rows,)):
                    item=dict(row)
                    def clean(value:Any)->Any:
                        if isinstance(value,(bytes,bytearray)):
                            raw=bytes(value)
                            try:return raw.decode("utf-8")
                            except Exception:return {"bytes_length":len(raw),"hex_preview":raw[:64].hex(),"sha256":hashlib.sha256(raw).hexdigest()}
                        return value
                    handle.write(json.dumps({k:clean(v) for k,v in item.items()},ensure_ascii=False)+"\n");count+=1
            exports[name]={"path":str(target),"rows_exported":count}
        conn.close()
    except Exception as exc:
        exports["error"]=str(exc)[:300]
    return exports


def scan_ios_secure_messaging_databases(files: list[Path], root_path: Path, output_dir: Path, max_databases: int = 10) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]]=[]
    candidates=[]
    for path in files:
        try:relative=path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
        except Exception:relative=path.name
        lowered=relative.lower().replace("\\","/")
        if lowered.endswith(("-wal","-shm","-journal")):continue
        if path.name=="signal.sqlite":app="signal"
        elif path.name.lower()=="session.sqlite":app="session"
        else:continue
        candidates.append((path,relative,app))
    if not candidates:return rows
    specs=grdb_keychain_specs(files,root_path)
    secure_dir=output_dir/"ios_secure_messaging"
    for path,relative,app in candidates[:max_databases]:
        row={"record_type":f"ios_{app}_sqlcipher_database","file":relative,"app":app,"size_bytes":path.stat().st_size,"keychain_key_candidates":len(specs.get(app,[])),"manual_next_step":"GRDB SQLCipher database requires the 48-byte key spec exported from the iOS keychain. If no exported keychain is available, manually obtain GRDBDatabaseCipherKeySpec; plaintext output must stay controlled."}
        for index,spec in enumerate(specs.get(app,[])):
            target=secure_dir/(re.sub(r"[^A-Za-z0-9_.-]+","_",relative)[:100]+".sqlite")
            try:
                pages,verified=decrypt_sqlcipher_db(str(path),spec["key"],str(target),kdf_iterations=1,hmac_algorithm="sha512",kdf_algorithm="sha512",raw_key=True,external_salt=spec["salt"],plaintext_header_size=32)
                valid,table_count,sqlite_error=sqlite_output_valid(target)
                if not pages or not verified or not valid:continue
                table_export_dir=secure_dir/(re.sub(r"[^A-Za-z0-9_.-]+","_",relative)[:100]+"_tables")
                table_export_dir.mkdir(parents=True,exist_ok=True)
                patterns=("interaction","thread","profile","recipient","contact") if app=="session" else ("interaction","thread","recipient","contact")
                exports=export_sqlite_table_jsonl(target,table_export_dir,patterns)
                row.update({"decrypted":True,"pages":pages,"hmac_verified_pages":verified,"table_count":table_count,"decrypted_database":str(target),"keychain_source":spec["source_keychain"],"keychain_candidate_index":index,"table_exports":exports,"manual_next_step":"Encrypted GRDB SQLCipher database authenticated and decrypted using the exported keychain key spec. Review the decrypted SQLite and per-table JSONL exports in the controlled output directory; key material is not recorded. Validate timestamps and app-specific enum semantics before attribution."})
                break
            except Exception as exc:
                row["last_decrypt_error"]=str(exc)[:300]
        rows.append(row)
    return rows



def itunes_backup_password_candidates(files: list[Path], root_path: Path, max_candidates: int = 5) -> list[tuple[str, str]]:
    """Collect explicitly supplied iTunes backup passwords without persisting them."""
    candidates=[]
    for index,value in enumerate(re.split(r"[\n,;]+",os.environ.get("MACDFIR_ITUNES_BACKUP_PASSWORDS",""))):
        value=value.strip()
        if value:candidates.append((f"environment[{index}]",value))
    interesting=("itunes","backup","password","passphrase","readme","notes","note","clue")
    for path in files:
        try:relative=path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
        except Exception:relative=path.name
        lowered=relative.lower()
        if path.stat().st_size>256*1024 or not any(token in lowered for token in interesting):continue
        try:text=path.read_text(encoding="utf-8",errors="ignore")[:100000]
        except Exception:continue
        for line in text.splitlines():
            if any(token in line.lower() for token in ("itunes","backup","password","passphrase")):
                value=line.split("=",1)[-1].split(":",1)[-1].strip().strip('"\'')
                if value and len(value)<=256 and not value.lower().startswith(("password","passphrase")):candidates.append((relative,value))
                if len(candidates)>=max_candidates:break
    # Acquisition tools and public fixtures commonly document tiny demonstration
    # passwords. These are cryptographically verified and bounded; they are not a brute-force attack.
    for value in ("1234","12345","123456","password","Password"):
        candidates.append(("common_acquisition_default",value))
    unique=[];seen=set()
    for source,value in candidates:
        if value not in seen:seen.add(value);unique.append((source,value))
        if len(unique)>=max_candidates:break
    return unique



def parse_itunes_file_metadata(blob: bytes) -> dict[str, Any]:
    """Parse the compact NSKeyedArchiver metadata stored in Manifest.db Files.file."""
    data=plistlib.loads(blob)
    objects=data.get("$objects",[]);top=data.get("$top",{});root_index=top.get("root")
    root_index=getattr(root_index,"data",root_index)
    record=objects[root_index] if isinstance(root_index,int) and root_index < len(objects) else {}
    if not isinstance(record,dict):return {}
    result={"size":int(record.get("Size") or 0),"protection_class":int(record.get("ProtectionClass") or 0)}
    uid=record.get("EncryptionKey")
    if uid is not None:
        index=getattr(uid,"data",uid)
        if isinstance(index,int) and index < len(objects):
            value=objects[index]
            if isinstance(value,(bytes,bytearray)):
                raw=bytes(value)
                # Real backups often wrap key material in an NS.data dictionary;
                # compact public fixtures can store class+wrapped-key directly.
                if len(raw)>=44 and int.from_bytes(raw[:4],"little") in range(1,12) and len(raw[4:])==40:
                    result["encryption_key_class"]=int.from_bytes(raw[:4],"little");result["wrapped_key"]=raw[4:]
                elif len(raw)>=40:result["wrapped_key"]=raw[-40:]
            elif isinstance(value,dict):
                nested=value.get("NS.data",b"")
                if isinstance(nested,(bytes,bytearray)) and len(nested)>=44:
                    result["encryption_key_class"]=int.from_bytes(nested[:4],"little");result["wrapped_key"]=nested[4:44]
    return result


def sqlite_exact_length(data: bytes) -> int:
    if not data.startswith(b"SQLite format 3\x00") or len(data)<100:return len(data)
    page_size=int.from_bytes(data[16:18],"big")
    if page_size==1:page_size=65536
    page_count=int.from_bytes(data[28:32],"big")
    if page_size in {512,1024,2048,4096,8192,16384,32768,65536} and page_count>0:
        exact=page_size*page_count
        if 0<exact<=len(data):return exact
    return len(data)


def decrypt_aes_cbc_zero_iv(data: bytes,key: bytes,expected_size: int = 0) -> bytes:
    from Crypto.Cipher import AES  # type: ignore
    if len(data)%16:raise ValueError("ciphertext length is not AES-block aligned")
    plain=AES.new(key,AES.MODE_CBC,iv=b"\x00"*16).decrypt(data)
    if expected_size and 0<expected_size<=len(plain):return plain[:expected_size]
    # Apple documentation describes CBC padding, while some acquisition-tool
    # fixtures use exact-length blocks or zero fill. Validate rather than trusting padding.
    pad=plain[-1] if plain else 0
    if 1<=pad<=16 and len(plain)>=pad and plain[-pad:]==bytes([pad])*pad:return plain[:-pad]
    return plain.rstrip(b"\x00") if len(plain.rstrip(b"\x00"))>=max(32,expected_size) else plain


def scan_itunes_encrypted_backup_files(files: list[Path], root_path: Path, output_dir: Path, db_rows: list[dict[str, Any]] | None = None, record_rows: list[dict[str, Any]] | None = None, carved_rows: list[dict[str, Any]] | None = None, max_files: int = 500) -> list[dict[str, Any]]:
    """Decrypt password-protected iTunes/Finder backup files into a controlled workspace."""
    rows=[]
    manifests=[]
    for path in files:
        if path.name!="Manifest.plist":continue
        try:relative=path.parent.name if root_path.is_file() else path.parent.relative_to(root_path).as_posix()
        except Exception:relative=path.parent.name
        manifests.append((path.parent,relative,path))
    if not manifests:return rows
    candidates=itunes_backup_password_candidates(files,root_path,max_candidates=12)
    for backup_root,relative,manifest_plist_path in manifests[:5]:
        row={"record_type":"itunes_encrypted_backup","backup_root":relative,"encrypted_files":0,"decrypted_files":0,"manual_next_step":"Use reconstructed domain/relative-path output as an iOS filesystem-like intermediate evidence tree. Original encrypted blob hashes and decrypted SHA256 values are preserved per file."}
        try:
            manifest_plist=plistlib.loads(manifest_plist_path.read_bytes())
            if not manifest_plist.get("IsEncrypted") or not manifest_plist.get("BackupKeyBag") or not manifest_plist.get("ManifestKey"):
                row["status"]="not_encrypted_or_missing_keybag";rows.append(row);continue
            manifest_db=backup_root/"Manifest.db"
            if not manifest_db.exists():row["status"]="manifest_db_missing";rows.append(row);continue
            keybag=BackupKeybag(bytes(manifest_plist["BackupKeyBag"]));unlocked=None
            for source,password in candidates:
                if keybag.unlock(password):unlocked=(source,password);break
            if not unlocked:
                row.update({"status":"password_required","password_candidates_tried":len(candidates),"manual_next_step":"Supply the backup password through MACDFIR_ITUNES_BACKUP_PASSWORDS or a password clue file. MacDFIR tries only bounded explicit/default candidates and never writes the password to artifacts."});rows.append(row);continue
            from Crypto.Cipher import AES  # type: ignore
            manifest_key_blob=bytes(manifest_plist["ManifestKey"]);manifest_class=int.from_bytes(manifest_key_blob[:4],"little");class_info=keybag.class_keys.get(manifest_class)
            if not class_info or "Unwrapped" not in class_info:raise ValueError(f"protection class {manifest_class} key unavailable")
            manifest_key=AES.new(class_info["Unwrapped"],AES.MODE_KW).unseal(manifest_key_blob[4:])
            manifest_plain=decrypt_aes_cbc_zero_iv(manifest_db.read_bytes(),manifest_key)
            exact=sqlite_exact_length(manifest_plain);manifest_plain=manifest_plain[:exact]
            backup_out=output_dir/"itunes_encrypted_backup"/re.sub(r"[^A-Za-z0-9_.-]+","_",relative or "backup")[:80];backup_out.mkdir(parents=True,exist_ok=True)
            decrypted_manifest=backup_out/"Manifest.decrypted.sqlite";decrypted_manifest.write_bytes(manifest_plain)
            valid,table_count,sqlite_error=sqlite_output_valid(decrypted_manifest)
            if not valid:raise ValueError(f"decrypted Manifest.db failed SQLite validation: {sqlite_error}")
            row.update({"status":"authenticated_decrypted","password_source":unlocked[0],"decrypted_manifest":str(decrypted_manifest),"manifest_sha256":hashlib.sha256(manifest_plain).hexdigest(),"manifest_tables":table_count})
            conn=sqlite3.connect(f"file:{decrypted_manifest}?mode=ro",uri=True)
            try:
                file_rows=list(conn.execute("select fileID,domain,relativePath,file,flags from Files order by domain,relativePath limit ?",(max_files*2,)))
            finally:conn.close()
            file_rows=file_rows[:max_files];row["manifest_file_entries"]=len(file_rows)
            reconstructed=backup_out/"reconstructed";file_records=[]
            for file_id,domain,relative_path,blob,flags in file_rows:
                if flags!=1:continue
                row["encrypted_files"]+=1
                try:
                    metadata=parse_itunes_file_metadata(blob)
                    wrapped=metadata.get("wrapped_key");protection=metadata.get("encryption_key_class") or metadata.get("protection_class")
                    if not wrapped or protection not in keybag.class_keys:continue
                    source=backup_root/str(file_id)[:2]/str(file_id)
                    if not source.exists():
                        file_records.append({"relative_path":relative_path,"domain":domain,"file_id":file_id,"status":"encrypted_blob_missing"});continue
                    file_key=AES.new(keybag.class_keys[protection]["Unwrapped"],AES.MODE_KW).unseal(wrapped)
                    expected=int(metadata.get("size") or 0)
                    plain=decrypt_aes_cbc_zero_iv(source.read_bytes(),file_key,expected)
                    safe_parts=[re.sub(r"[^A-Za-z0-9_.+@() -]+","_",part)[:100] for part in str(relative_path).split("/") if part not in {"",".",".."}]
                    target=reconstructed/str(domain)/Path(*safe_parts) if safe_parts else reconstructed/str(domain)/"unnamed"
                    target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(plain)
                    item={"relative_path":relative_path,"domain":domain,"file_id":file_id,"status":"decrypted","output_path":str(target),"encrypted_sha256":hashlib.sha256(source.read_bytes()).hexdigest(),"output_sha256":hashlib.sha256(plain).hexdigest(),"output_bytes":len(plain),"expected_size":expected,"protection_class":protection}
                    file_records.append(item);row["decrypted_files"]+=1
                    # Let the surrounding mobile scan treat reconstructed decrypted files
                    # like ordinary evidence so SMS/Contacts/Photos/Notes/app parsers fire.
                    if target not in files:files.append(target)
                except Exception as exc:
                    file_records.append({"relative_path":relative_path,"domain":domain,"file_id":file_id,"status":"decrypt_failed","error":str(exc)[:240]})
            inventory=backup_out/"decrypted_files.jsonl";inventory.write_text("\n".join(json.dumps(item,ensure_ascii=False) for item in file_records)+("\n" if file_records else ""),encoding="utf-8")
            row["file_inventory"]=str(inventory);row["reconstructed_root"]=str(reconstructed)
        except Exception as exc:
            row.update({"status":"decryption_failed","error":str(exc)[:300]})
        rows.append(row)
    return rows


def scan_itunes_keychain(files: list[Path], root_path: Path, output_dir: Path, max_keychains: int = 5) -> list[dict[str, Any]]:
    rows=[]
    manifests=[];keychains=[]
    for path in files:
        try:relative=path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
        except Exception:relative=path.name
        lowered=relative.lower().replace("\\","/")
        if path.name=="Manifest.plist":manifests.append((path,relative))
        elif path.name=="keychain-backup.plist":keychains.append((path,relative))
    if not manifests or not keychains:return rows
    passwords=itunes_backup_password_candidates(files,root_path)
    keybags=[]
    for manifest_path,manifest_relative in manifests[:3]:
        try:manifest=plistlib.loads(manifest_path.read_bytes())
        except Exception:continue
        blob=manifest.get("BackupKeyBag") if isinstance(manifest,dict) else None
        if not isinstance(blob,(bytes,bytearray)):continue
        for password_index,(source,password) in enumerate(passwords):
            keybag=BackupKeybag(bytes(blob))
            if keybag.unlock(password):
                keybags.append((keybag,manifest_relative,source,password_index));break
    for keychain_path,keychain_relative in keychains[:max_keychains]:
        try:parsed=plistlib.loads(keychain_path.read_bytes())
        except Exception:
            rows.append({"record_type":"itunes_keychain_backup","file":keychain_relative,"decrypted":False,"manual_next_step":"keychain-backup.plist is not readable plist. If this is still an encrypted iTunes backup file, decrypt the backup file layer first; this scanner expects the already decrypted keychain plist and separately unlocks v_Data entries with BackupKeyBag."});continue
        row={"record_type":"itunes_keychain_backup","file":keychain_relative,"password_candidates_tested":len(passwords),"unlocked_keybags":len(keybags),"manual_next_step":"iTunes backup keychain entries need the backup password to unwrap BackupKeyBag class keys. Supply MACDFIR_ITUNES_BACKUP_PASSWORDS or a nearby explicit password note; plaintext credentials remain controlled."}
        for keybag,manifest_relative,password_source,password_index in keybags:
            entries,meta=decrypt_itunes_keychain_entries(parsed,keybag)
            if not entries:continue
            target_dir=output_dir/"itunes_keychain";target_dir.mkdir(parents=True,exist_ok=True)
            target=target_dir/(re.sub(r"[^A-Za-z0-9_.-]+","_",keychain_relative)[:90]+".json")
            def clean(value:Any)->Any:
                if isinstance(value,(bytes,bytearray)):
                    try:return bytes(value).decode("utf-8")
                    except Exception:return {"base16":bytes(value).hex()}
                if isinstance(value,dict):return {str(k):clean(v) for k,v in value.items()}
                if isinstance(value,list):return [clean(v) for v in value]
                return value
            target.write_text(json.dumps([{str(k):clean(v) for k,v in entry.items()} for entry in entries],ensure_ascii=False,indent=2),encoding="utf-8")
            row.update({"decrypted":True,**meta,"manifest":manifest_relative,"password_source":password_source,"password_candidate_index":password_index,"decrypted_entries_export":str(target),"decrypted_item_preview":[secret_redacted_fields({k:v for k,v in entry.items() if not str(k).startswith('_')}) for entry in entries[:20]],"manual_next_step":"BackupKeyBag unlocked with the supplied backup-password candidate and item keys authenticated. Review the controlled decrypted entries JSON for plaintext credentials; rows/previews redact secret values and passwords/key material are not recorded."})
            break
        rows.append(row)
    return rows



def read_android_signal_keys(files: list[Path]) -> list[dict[str, Any]]:
    """Read Signal keys explicitly captured in Secrets/secrets.json files."""
    keys=[]
    for path in files:
        if path.name != "secrets.json":
            continue
        try:data=json.loads(path.read_text(encoding="utf-8",errors="ignore"))
        except Exception:continue
        if not isinstance(data,list):continue
        for entry in data:
            if not isinstance(entry,dict) or entry.get("app") != "org.thoughtcrime.securesms":continue
            database_key="";attachment_key=b""
            for item in entry.get("script_output",[]):
                payload=item.get("payload") if isinstance(item,dict) else None
                if not isinstance(payload,dict):continue
                database_key=database_key or str(payload.get("sqlite db key") or "")
                attachment=payload.get("signal attachment key")
                if isinstance(attachment,dict) and attachment.get("modernKey"):
                    try:attachment_key=base64.b64decode(str(attachment["modernKey"])+"==")
                    except Exception:pass
            if database_key or attachment_key:
                copied={"user_id":str(entry.get("user_id") or ""),"database_key":database_key,"attachment_key":attachment_key,"source_secrets":path.name}
                if not any(existing["database_key"]==database_key and existing["attachment_key"]==attachment_key for existing in keys):keys.append(copied)
    return keys


def signal_attachment_decrypt(modern_key: bytes, data_random: bytes, blob: bytes) -> bytes:
    import hmac
    from Crypto.Cipher import AES
    from Crypto.Util import Counter
    key=hmac.new(modern_key,data_random,hashlib.sha256).digest()
    return AES.new(key,AES.MODE_CTR,counter=Counter.new(128,initial_value=0)).decrypt(blob)


def sniff_media_format(data: bytes, recorded_type: str = "") -> tuple[str, str]:
    for magic,extension,mime in ((b"\xff\xd8\xff","jpg","image/jpeg"),(b"\x89PNG\r\n\x1a\n","png","image/png"),(b"GIF8","gif","image/gif"),(b"OggS","ogg","audio/ogg"),(b"%PDF","pdf","application/pdf"),(b"\x1aE\xdf\xa3","webm","video/webm"),(b"ID3","mp3","audio/mpeg")):
        if data.startswith(magic):return extension,mime
    if data.startswith(b"PK\x03\x04"):
        if "word" in recorded_type:return "docx","application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        if "sheet" in recorded_type or "excel" in recorded_type:return "xlsx","application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        return "zip","application/zip"
    if data.startswith((b"ftyp",b"\x00\x00\x00")) and b"ftyp" in data[:16]:return "mp4","video/mp4"
    return "bin",recorded_type or "application/octet-stream"


def decrypt_android_signal_attachments(db_path: Path, files: list[Path], root_path: Path, output_dir: Path, modern_key: bytes, max_attachments: int = 500) -> dict[str, Any]:
    result={"decrypted_attachments":0,"failed_attachments":0,"exports":[],"unreferenced_files":0}
    if not modern_key:return result
    try:
        conn=sqlite3.connect(f"file:{db_path}?mode=ro",uri=True);conn.row_factory=sqlite3.Row
        table=""
        for candidate in ("attachment","part"):
            try:columns={row[1] for row in conn.execute(f"PRAGMA table_info({candidate})")}
            except Exception:columns=set()
            if columns:table=candidate;break
        if not table:conn.close();return result
        def col(*names):
            for name in names:
                if name in columns:return name
            return ""
        idcol=col("_id","id");msgcol=col("message_id","mid");filecol=col("data_file","_data");randomcol=col("data_random");typecol=col("content_type","ct");namecol=col("file_name");thumbfile=col("thumbnail_file");thumbrandom=col("thumbnail_random")
        if not filecol or not randomcol:conn.close();return result
        names=[name for name in (idcol,msgcol,filecol,randomcol,typecol,namecol,thumbfile,thumbrandom) if name]
        query=f'SELECT {",".join(names)} FROM {table} LIMIT ?'
        referenced=set()
        for row in conn.execute(query,(max_attachments,)):
            item=dict(row)
            blobs=[]
            if item.get(filecol) and item.get(randomcol):blobs.append((item.get(filecol),item.get(randomcol),False,item.get(namecol) or ""))
            if thumbfile and thumbrandom and item.get(thumbfile) and item.get(thumbrandom):blobs.append((item.get(thumbfile),item.get(thumbrandom),True,""))
            for stored_name,random_value,is_thumbnail,recorded_name in blobs:
                if isinstance(random_value,str):
                    try:random_value=base64.b64decode(random_value+"==")
                    except Exception:random_value=random_value.encode()
                if not isinstance(random_value,(bytes,bytearray)):continue
                basename=Path(str(stored_name)).name;referenced.add(basename)
                source=None
                for candidate in files:
                    if candidate.name==basename and "app_parts" in candidate.as_posix():source=candidate;break
                if source is None:continue
                try:
                    plaintext=signal_attachment_decrypt(modern_key,bytes(random_value),source.read_bytes())
                    extension,mime=sniff_media_format(plaintext,str(item.get(typecol) or ""))
                    filename=recorded_name or f"signal_{'thumbnail' if is_thumbnail else 'attachment'}_{item.get(idcol) or len(result['exports'])}.{extension}"
                    safe=re.sub(r"[^A-Za-z0-9_.-]+","_",filename)[:120]
                    target=output_dir/safe;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(plaintext)
                    result["exports"].append({"path":str(target),"source_file":str(source),"attachment_id":item.get(idcol),"message_id":item.get(msgcol),"thumbnail":is_thumbnail,"mime":mime,"size_bytes":len(plaintext),"sha256":hashlib.sha256(plaintext).hexdigest()})
                    if not is_thumbnail:result["decrypted_attachments"]+=1
                except Exception:result["failed_attachments"]+=1
        for path in files:
            if "app_parts" in path.as_posix() and path.name not in referenced:result["unreferenced_files"]+=1
        conn.close()
    except Exception as exc:
        result["error"]=str(exc)[:300]
    return result


def scan_android_signal_databases(files: list[Path], root_path: Path, output_dir: Path, max_databases: int = 10) -> list[dict[str, Any]]:
    rows=[]
    candidates=[]
    for path in files:
        try:relative=path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
        except Exception:relative=path.name
        lowered=relative.lower().replace("\\","/")
        if lowered.endswith(("-wal","-shm","-journal")):continue
        if path.name in ("signal.db","signal-key-value.db") and "org.thoughtcrime.securesms" in lowered:
            candidates.append((path,relative))
    if not candidates:return rows
    keys=read_android_signal_keys(files)
    secure_dir=output_dir/"android_signal"
    for path,relative in candidates[:max_databases]:
        row={"record_type":"android_signal_sqlcipher_database","file":relative,"size_bytes":path.stat().st_size,"key_candidates":len(keys),"manual_next_step":"Signal Android SQLCipher database requires the random sqlite db key captured in Secrets/secrets.json. Without that extraction artifact, locate the AndroidKeystore/secret capture manually; plaintext output must remain controlled."}
        for index,keyset in enumerate(keys):
            if not keyset.get("database_key"):continue
            target=secure_dir/(re.sub(r"[^A-Za-z0-9_.-]+","_",relative)[:110]+".sqlite")
            try:
                pages,verified=decrypt_sqlcipher_db(str(path),str(keyset["database_key"]),str(target),page_size=4096,kdf_iterations=1,hmac_algorithm="sha1",kdf_algorithm="sha1")
                valid,table_count,sqlite_error=sqlite_output_valid(target)
                if not pages or not verified or not valid:continue
                table_dir=secure_dir/(re.sub(r"[^A-Za-z0-9_.-]+","_",relative)[:100]+"_tables");table_dir.mkdir(parents=True,exist_ok=True)
                exports=export_sqlite_table_jsonl(target,table_dir,("message","recipient","thread","call","attachment","part","key_value"))
                attachment_result={}
                if path.name=="signal.db":
                    attachment_dir=secure_dir/(re.sub(r"[^A-Za-z0-9_.-]+","_",relative)[:90]+"_attachments")
                    attachment_result=decrypt_android_signal_attachments(target,files,root_path,attachment_dir,keyset.get("attachment_key") or b"")
                row.update({"decrypted":True,"pages":pages,"hmac_verified_pages":verified,"table_count":table_count,"decrypted_database":str(target),"key_source":keyset["source_secrets"],"key_candidate_index":index,"android_user_id":keyset.get("user_id",""),"table_exports":exports,"attachment_analysis":attachment_result,"manual_next_step":"Signal Android SQLCipher database authenticated and decrypted with the captured sqlite db key. Review decrypted SQLite/table JSONL and any authenticated decrypted attachments in controlled output. Keys are not recorded; validate type enums, timestamps, deleted rows and attachment linkage before attribution."})
                break
            except Exception as exc:row["last_decrypt_error"]=str(exc)[:300]
        rows.append(row)
    return rows




def controlled_itunes_keychain_entries(output_dir: Path) -> list[dict[str, Any]]:
    """Load controlled plaintext keychain exports produced earlier in this scan."""
    entries=[]
    export_dir=output_dir/"itunes_keychain"
    if not export_dir.exists():return entries
    for path in sorted(export_dir.glob("*.json"))[:20]:
        try:data=json.loads(path.read_text(encoding="utf-8"))
        except Exception:continue
        if not isinstance(data,list):continue
        for item in data:
            if not isinstance(item,dict):continue
            copied=dict(item)
            value=copied.get("v_Data")
            if isinstance(value,dict) and isinstance(value.get("base16"),str):
                try:copied["v_Data"]=bytes.fromhex(value["base16"])
                except ValueError:pass
            elif isinstance(value,str):
                copied["v_Data"]=value.encode("utf-8")
            copied["_controlled_export"]=path.name
            entries.append(copied)
    return entries


def plaintext_header_sqlcipher_metadata(path: Path) -> dict[str, Any]:
    """Detect SQLCipher files that keep a 32-byte plaintext SQLite header."""
    try:
        if not path.is_file() or path.stat().st_size < 4096 or path.suffix.lower() in {".jpg",".jpeg",".png",".mp4",".zip"}:return {}
        sample=path.read_bytes()[:4096]
    except OSError:return {}
    if not sample.startswith(b"SQLite format 3\x00"):return {}
    page_size=int.from_bytes(sample[16:18],"big")
    if page_size==1:page_size=65536
    reserved=sample[20] if len(sample)>20 else 0
    if page_size not in {512,1024,2048,4096,8192,16384,32768,65536} or reserved < 16:return {}
    encrypted_region=sample[32:min(len(sample),page_size-reserved if page_size<=len(sample) else len(sample))]
    value=byte_entropy(encrypted_region)
    if value < 7.2:return {}
    return {"plaintext_header_sqlcipher":True,"page_size":page_size,"reserved_bytes_per_page":reserved,"encrypted_region_entropy":round(value,4),"detection":"SQLite magic plus valid page header but high-entropy encrypted page body/reserved bytes"}


def all_grdb_length_keychain_specs(files: list[Path], output_dir: Path | None = None) -> list[dict[str, Any]]:
    specs=[]
    plaintext_sources=[]
    for path in files:
        if path.name in ("backup_keychain_v2.plist","keychain-backup.plist"):plaintext_sources.extend(plaintext_keychain_entries(path))
    if output_dir is not None:plaintext_sources.extend(controlled_itunes_keychain_entries(output_dir))
    for entry in plaintext_sources:
            secret=entry.get("v_Data")
            if isinstance(secret,str):secret=secret.encode("utf-8")
            if isinstance(secret,(bytes,bytearray)) and len(bytes(secret))==48:
                copied={"key":bytes(secret)[:32],"salt":bytes(secret)[32:48],"source_keychain":entry.get("_controlled_export","keychain-backup"),"account":keychain_text(entry.get("acct")),"access_group":keychain_text(entry.get("agrp")),"service":keychain_text(entry.get("svce"))}
                if not any(existing["key"]==copied["key"] and existing["salt"]==copied["salt"] for existing in specs):specs.append(copied)
    return specs



def page_aes_ofb_metadata(path: Path) -> dict[str, Any]:
    """Detect Apple Find My-style page-level AES-OFB SQLite containers."""
    try:
        if not path.is_file() or path.stat().st_size < 1024 or path.stat().st_size > 300*1024*1024:return {}
        header=path.read_bytes()[:512]
        size=path.stat().st_size
    except OSError:return {}
    page_size=int.from_bytes(header[16:18],"big") if len(header)>=24 else 0
    if page_size==1:page_size=65536
    if page_size not in {512,1024,2048,4096,8192,16384,32768,65536}:return {}
    reserved=header[20]
    if reserved!=12 or size%page_size:return {}
    # First 16 bytes are ciphertext and bytes 16:24 are the clear SQLite header.
    if header.startswith(b"SQLite format 3\x00"):return {}
    body=header[:16]+header[24:min(len(header),256)]
    value=byte_entropy(body)
    lowered=path.as_posix().lower()
    hinted=any(token in lowered for token in ("searchpartyd","findmylocated","findmybeaconingd"))
    if value<7.0 and not hinted:return {}
    return {"page_aes_ofb_container":True,"page_size":page_size,"reserved_bytes_per_page":reserved,"encrypted_region_entropy":round(value,4),"findmy_path_hint":hinted,"detection":"clear SQLite page-size/reserved-byte header with 12 reserved bytes and high-entropy page bodies"}


def aes256_ofb_xor_page(key: bytes,page_number: int,nonce: bytes,data: bytes) -> bytes:
    from Crypto.Cipher import AES  # type: ignore
    cipher=AES.new(key,AES.MODE_ECB)
    block=page_number.to_bytes(4,"little")+nonce
    output=bytearray()
    for pos in range(0,len(data),16):
        block=cipher.encrypt(block)
        chunk=data[pos:pos+16]
        output.extend(a^b for a,b in zip(chunk,block))
    return bytes(output)


def decrypt_findmy_page_aes_ofb(path: Path,key: bytes,output: Path) -> tuple[int,str]:
    data=path.read_bytes();page_size=int.from_bytes(data[16:18],"big")
    if page_size==1:page_size=65536
    if len(data)%page_size or data[20]!=12:raise ValueError("invalid Find My page-AES-OFB container geometry")
    plain=bytearray();pages=len(data)//page_size
    for index in range(pages):
        page=data[index*page_size:(index+1)*page_size]
        body,nonce=page[:-12],page[-12:]
        decoded=bytearray(aes256_ofb_xor_page(key,index+1,nonce,body))+nonce
        if index==0:decoded[16:24]=page[16:24]
        plain.extend(decoded)
    if not plain.startswith(b"SQLite format 3\x00"):raise ValueError("page 1 did not decrypt to SQLite magic")
    output.parent.mkdir(parents=True,exist_ok=True);output.write_bytes(bytes(plain))
    return pages,hashlib.sha256(plain).hexdigest()



def parse_android_keystore_json(path: Path) -> list[dict[str, Any]]:
    """Parse acquisition-tool Android Keystore JSON dumps into in-memory secrets."""
    try:
        if path.stat().st_size > 100*1024*1024:return []
        data=json.loads(path.read_text(encoding="utf-8",errors="replace"))
    except Exception:return []
    if not isinstance(data,dict):return []
    secrets=[]
    for package,items in data.items():
        if not isinstance(items,list):continue
        for item in items:
            if not isinstance(item,dict):continue
            hex_value=str(item.get("decrypted_data") or "")
            try:secret=bytes.fromhex(hex_value)
            except ValueError:continue
            if not secret:continue
            secrets.append({"key":secret,"access_group":str(package),"account":str(item.get("key_name") or ""),"service":str(item.get("result_type") or ""),"description":str(item.get("description") or ""),"key_sha256":hashlib.sha256(secret).hexdigest(),"key_bytes":len(secret)})
    return secrets


def android_keystore_json_secrets(files: list[Path]) -> list[dict[str, Any]]:
    secrets=[]
    for path in files:
        if path.stat().st_size > 100*1024*1024:continue
        lowered=path.name.lower()
        if path.suffix.lower() not in {".json",""} and "keystore" not in lowered:continue
        try:head=path.read_bytes()[:4096]
        except OSError:continue
        if b"decrypted_data" not in head or b"result_type" not in head:continue
        found=parse_android_keystore_json(path)
        for item in found:item["keystore_dump"]=path.name
        secrets.extend(found)
    return secrets


def high_entropy_database_metadata(path: Path) -> dict[str, Any]:
    try:
        if not path.is_file() or path.stat().st_size < 4096 or path.stat().st_size > 500*1024*1024:return {}
        sample=path.read_bytes()[:4096]
    except OSError:return {}
    if sample.startswith(b"SQLite format 3\x00"):return {}
    value=byte_entropy(sample)
    if value<7.45:return {}
    return {"first_page_entropy":round(value,4),"size_bytes":path.stat().st_size}



def realm_key_candidates(files: list[Path], output_dir: Path) -> list[dict[str, Any]]:
    candidates=[]
    def add(key: bytes,source: str,metadata: dict[str,Any] | None = None):
        if len(key)!=64:return
        item={"key":key,"source":source,**(metadata or {})}
        if not any(existing["key"]==key for existing in candidates):candidates.append(item)
    for entry in controlled_itunes_keychain_entries(output_dir):
        value=entry.get("v_Data")
        if isinstance(value,str):value=value.encode()
        if isinstance(value,(bytes,bytearray)):add(bytes(value),f"ios-keychain:{entry.get('_controlled_export','plaintext')}",{"account":keychain_text(entry.get("acct")),"access_group":keychain_text(entry.get("agrp")),"service":keychain_text(entry.get("svce"))})
    for item in android_keystore_json_secrets(files):add(item["key"],f"android-keystore:{item.get('keystore_dump','')}",{"account":item.get("account",""),"access_group":item.get("access_group",""),"service":item.get("service","")})
    for path in files:
        lowered=path.name.lower()
        try:
            if path.stat().st_size==64 and any(token in lowered for token in ("realm","key","secret")):add(path.read_bytes(),f"raw-file:{path.name}")
            elif path.stat().st_size<=4096 and any(token in lowered for token in ("realm","key","secret")):
                text=path.read_text(encoding="utf-8",errors="ignore").strip()
                compact=re.sub(r"[^0-9a-fA-F]","",text)
                if len(compact)==128:add(bytes.fromhex(compact),f"hex-file:{path.name}")
        except Exception:pass
    return candidates



def iter_json_objects(value: Any):
    if isinstance(value,dict):
        yield value
        for child in value.values():yield from iter_json_objects(child)
    elif isinstance(value,list):
        for child in value:yield from iter_json_objects(child)


def qqnt_config_key_candidates(files: list[Path], target_salt: bytes, target_name: str, max_files: int = 200) -> list[dict[str, Any]]:
    candidates=[];seen=set();salt_hex=target_salt.hex().lower()
    def add_hex(text: str,source: str):
        compact=text.strip().lower().removeprefix("0x")
        if not re.fullmatch(r"[0-9a-f]{64}",compact):return
        key=bytes.fromhex(compact)
        if key in seen:return
        seen.add(key);candidates.append({"key":key,"source":source,"key_sha256":hashlib.sha256(key).hexdigest()})
    for path in files:
        try:
            if path.stat().st_size>2*1024*1024 or len(candidates)>=30:continue
            lowered=path.name.lower()
            if path.suffix.lower()==".json":
                data=json.loads(path.read_text(encoding="utf-8",errors="ignore"))
                for obj in iter_json_objects(data):
                    key=obj.get("key") or obj.get("db_key") or obj.get("sqlcipher_key")
                    salt=str(obj.get("salt") or "").lower()
                    if isinstance(key,str) and (not salt or salt==salt_hex):add_hex(key,f"json-config:{path.name}")
            if any(token in lowered for token in ("config","key","secret","qqnt","nt_msg","profile_info")):
                text=path.read_text(encoding="utf-8",errors="ignore")[:200000]
                for match in re.finditer(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])",text):add_hex(match.group(0),f"text-config:{path.name}")
        except Exception:continue
    return candidates


def memory_file_key_candidates(files: list[Path], target_salt: bytes, max_files: int = 4, max_bytes: int = 4*1024*1024*1024) -> list[dict[str, Any]]:
    """Find QQ NT x'<64-hex key><32-hex salt>' memory artifacts in dumps.

    The needle arrangement is public QQ NT forensic knowledge: SQLCipher raw
    key and salt survive as one ASCII SQL blob in process memory. The target
    salt makes the search evidence-specific and page-HMAC verification later
    prevents false positives.
    """
    salt_ascii=target_salt.hex().lower().encode("ascii")
    candidates=[];seen=set()
    memory_like=[]
    for path in files:
        try:size=path.stat().st_size
        except OSError:continue
        lowered=path.name.lower()
        if size<len(salt_ascii)+68 or size>max_bytes:continue
        if path.suffix.lower() in {".dmp",".dump",".raw",".mem",".img",".bin"} or any(token in lowered for token in ("memory","ram","process","qq","dump")):memory_like.append(path)
    for path in memory_like[:max_files]:
        if len(candidates)>=20:break
        overlap=160;carry=b"";base=0
        try:
            with path.open("rb") as handle:
                while len(candidates)<20:
                    chunk=handle.read(8*1024*1024)
                    if not chunk:break
                    data=carry+chunk;start=0
                    while True:
                        index=data.lower().find(salt_ascii,start)
                        if index<0:break
                        key_start=index-64
                        if key_start>=66 and data[key_start-2:key_start]==b"x'":
                            key_hex=data[key_start:index]
                            if re.fullmatch(rb"[0-9a-fA-F]{64}",key_hex):
                                key=bytes.fromhex(key_hex.decode("ascii"))
                                if key not in seen:
                                    seen.add(key);candidates.append({"key":key,"salt":target_salt,"source":f"memory-pattern:{path.name}","memory_offset":base+key_start,"key_sha256":hashlib.sha256(key).hexdigest()})
                        start=index+1
                    carry=data[-overlap:];base+=len(chunk)
        except OSError:continue
    return candidates



def extract_wechat4_db_keys(files: list[Path],max_files:int=200) -> list[dict[str,Any]]:
    candidates=[];seen=set()
    def add_hex(text:str,source:str,salt_text:str=""):
        compact=text.strip().lower().removeprefix("0x")
        salt=None
        if re.fullmatch(r"[0-9a-f]{96}",compact):
            salt=bytes.fromhex(compact[64:96]);compact=compact[:64]
        elif re.fullmatch(r"[0-9a-f]{64}",compact) and re.fullmatch(r"[0-9a-fA-F]{32}",salt_text.strip()):
            salt=bytes.fromhex(salt_text.strip().lower())
        if not re.fullmatch(r"[0-9a-f]{64}",compact):return
        key=bytes.fromhex(compact)
        if key in seen:return
        seen.add(key);candidates.append({"key":key,"salt":salt,"source":source,"key_sha256":hashlib.sha256(key).hexdigest()})
    for path in files:
        try:
            if len(candidates)>=30 or path.stat().st_size>2*1024*1024:continue
            lowered=path.name.lower()
            if path.suffix.lower()==".json":
                raw_text=path.read_text(encoding="utf-8",errors="ignore")
                for match in re.finditer(r'(?is)"wechat"[^\n]{0,2000}?"key"\s*:\s*"([0-9a-fA-F]{64})"',raw_text):add_hex(match.group(1),f"json-config:{path.name}")
                data=json.loads(raw_text)
                for obj in iter_json_objects(data):
                    for field in ("key","db_key","passphrase"):
                        value=obj.get(field)
                        if isinstance(value,str) and any(token in str(obj).lower() or token in lowered for token in ("wechat","xwechat")):add_hex(value,f"json-config:{path.name}",str(obj.get("salt") or ""))
            if any(token in lowered for token in ("config","key","secret","wechat","xwechat")):
                text=path.read_text(encoding="utf-8",errors="ignore")[:200000]
                # Prefer explicitly labelled values, then fall back to any
                # standalone 32-byte hex string in a clearly key-related file.
                labelled=re.findall(r"(?i)(?:wechat|xwechat|db[_-]?key|passphrase)[^0-9a-f]{0,80}([0-9a-f]{64})",text)
                values=labelled or re.findall(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])",text)
                for value in values[:10]:add_hex(value,f"text-config:{path.name}")
        except Exception:continue
    return candidates



def wcdb_blob_text(value: Any, zstd_cache: dict[bytes, str] | None = None) -> tuple[str, str]:
    """Decode WCDB text, optionally using the system zstd CLI when present."""
    if value is None:return "","empty"
    if isinstance(value,str):return value,"plain-text"
    if not isinstance(value,(bytes,bytearray)):return str(value),"scalar"
    raw=bytes(value)
    if not raw:return "","empty"
    if raw.startswith(b"\x28\xb5\x2f\xfd"):
        if zstd_cache is not None and raw in zstd_cache:return zstd_cache[raw],"zstd-cached"
        try:
            import ctypes,ctypes.util
            libname=ctypes.util.find_library("zstd")
            if libname:
                lib=ctypes.CDLL(libname);lib.ZSTD_getFrameContentSize.restype=ctypes.c_ulonglong
                size=int(lib.ZSTD_getFrameContentSize(raw,len(raw)))
                if 0<size<256*1024*1024:
                    output=ctypes.create_string_buffer(size);written=int(lib.ZSTD_decompress(output,size,raw,len(raw)))
                    if written==size:
                        text=output.raw.decode("utf-8","replace")
                        if zstd_cache is not None:zstd_cache[raw]=text
                        return text,"zstd-libzstd"
        except Exception:pass
        try:
            import subprocess
            proc=subprocess.run(["zstd","-q","-d","-c"],input=raw,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=5,check=False)
            if proc.returncode==0 and proc.stdout:
                text=proc.stdout.decode("utf-8","replace")
                if zstd_cache is not None:zstd_cache[raw]=text
                return text,"zstd-cli"
        except Exception:pass
        # Some WCDB rows reuse the container prefix but store plain UTF-8 after
        # a short binary header rather than a valid zstd frame. Recover that
        # conservative intermediate text instead of dropping the message.
        for offset in range(0,min(16,len(raw))):
            chunk=raw[offset:]
            if b"\x01\x00" in chunk:chunk=chunk.split(b"\x01\x00",1)[0]
            try:candidate=chunk.decode("utf-8")
            except UnicodeDecodeError:continue
            candidate=re.sub(r"[\x00-\x09\x0b\x0c\x0e-\x1f\x7f]+","",candidate).strip()
            if len(candidate)>=2 and sum(char.isprintable() or char in "\r\n\t" for char in candidate)/len(candidate)>0.9:
                return candidate,f"wcdb-container-text-offset-{offset}"
        return "",f"zstd-compressed-{len(raw)}-bytes-manual-decode-required"
    return raw.decode("utf-8","replace"),"plain-bytes"


def parse_wechat4_xml_content(text: str,msg_type: int) -> tuple[str,str]:
    labels={1:"text",3:"image",34:"voice",43:"video",47:"emoji",48:"location",49:"share/card",50:"call",10000:"system",10002:"recall"}
    default=labels.get(msg_type,f"type-{msg_type}")
    if not text.strip().startswith("<"):return default,text
    try:
        import xml.etree.ElementTree as ET
        root=ET.fromstring(text);app=root if root.tag=="appmsg" else root.find("appmsg")
        if app is None:return default,text
        subtype=int(app.findtext("type") or msg_type) if str(app.findtext("type") or "").isdigit() else msg_type
        title=(app.findtext("title") or "").strip();description=(app.findtext("des") or "").strip()
        if subtype==2001 or "微信红包" in title:return "red-packet",f"[微信红包] {title or description}"
        if subtype==2000 or "转账" in title:return "transfer",f"[微信转账] {title or description}"
        if subtype==57:
            refer=app.find("refermsg");ref=""
            if refer is not None:ref=f"引用 {(refer.findtext('displayname') or '').strip()}: {(refer.findtext('content') or '').strip()}"
            return "reply",f"{title} {ref}".strip()
        parts=" - ".join(part for part in (title,description) if part)
        return f"share-{subtype}",parts or text
    except Exception:return default,text




def parse_wechat4_xml_detail(text: str) -> dict[str, Any]:
    if not text.strip().startswith("<"):return {}
    try:
        import xml.etree.ElementTree as ET
        root=ET.fromstring(text)
    except Exception:return {}
    app=root if root.tag=="appmsg" else root.find("appmsg")
    detail:dict[str,Any]={}
    if app is not None:
        for tag,key in (("title","title"),("des","description"),("url","url"),("type","xml_subtype")):
            value=(app.findtext(tag) or "").strip()
            if value:detail[key]=value
        attach=app.find("appattach")
        if attach is not None:
            attachment={}
            for tag,key in (("totallen","size_bytes"),("fileext","extension"),("md5","md5"),("datatitle","filename"),("datasize","data_size"),("fullmd5","fullmd5")):
                value=(attach.findtext(tag) or "").strip()
                if value:
                    try:value=int(value) if tag in {"totallen","datasize"} else value
                    except ValueError:pass
                    attachment[key]=value
            if attachment:detail["attachment"]=attachment
        pay=app.find("wcpayinfo")
        if pay is not None:
            payment={}
            for tag in ("feedesc","pay_memo","paysubtype","receiver_username","payer_username","sendertitle","receivertitle","invalidtime"):
                value=(pay.findtext(tag) or "").strip()
                if value:payment[tag]=value
            if payment:detail["payment"]=payment
        refer=app.find("refermsg")
        if refer is not None:
            reference={}
            for tag in ("displayname","chatusr","content","svrid","createtime","type"):
                value=(refer.findtext(tag) or "").strip()
                if value:reference[tag]=value[:2000]
            if reference:detail["reference"]=reference
    for child_name in ("img","voicemsg","videomsg","emoji"):
        element=root.find(child_name)
        if element is None and root.tag==child_name:element=root
        if element is not None:
            media={key:value for key,value in element.attrib.items() if key in {"md5","voicemd5","length","voicelength","playlength","len","cdnthumbwidth","cdnthumbheight"}}
            if media:detail["media"]=media
            break
    return detail


def standardize_wechat_silk(data: bytes) -> tuple[bytes,dict[str,Any]]:
    if data.startswith(b"\x02#!SILK_V3"):rest=data[len(b"\x02#!SILK_V3"):]
    elif data.startswith(b"#!SILK_V3"):rest=data[len(b"#!SILK_V3"):]
    else:rest=data
    frames=[];offset=0
    while offset+2<=len(rest):
        size=int.from_bytes(rest[offset:offset+2],"little");offset+=2
        if size==0:break
        if offset+size>len(rest):break
        frames.append(rest[offset:offset+size]);offset+=size
    if not frames:raise ValueError("no SILK frames parsed")
    output=bytearray(b"#!SILK_V3")
    for frame in frames:output.extend(len(frame).to_bytes(2,"little")+frame)
    output.extend(b"\xff\xff")
    return bytes(output),{"frames":len(frames),"duration_ms":len(frames)*20,"payload_bytes":sum(len(frame) for frame in frames)}




def silk_decoder_binary() -> Path|None:
    candidates=[]
    try:
        from .toolchain import toolchain_root
        candidates.append(toolchain_root()/"binaries"/"silk-decoder"/"decoder")
    except Exception:pass
    candidates.append(Path.home()/".macdfir"/"toolchain"/"binaries"/"silk-decoder"/"decoder")
    for path in candidates:
        if path.exists():return path
    return None


def decode_standard_silk_to_wav(standard_path: Path,wav_path: Path) -> dict[str,Any]:
    decoder=silk_decoder_binary()
    if decoder is None:return {"wav_error":"silk-decoder toolchain not installed"}
    import subprocess,tempfile,wave
    with tempfile.TemporaryDirectory() as tmp:
        pcm_path=Path(tmp)/"out.pcm"
        proc=subprocess.run([str(decoder),str(standard_path),str(pcm_path),"-quiet"],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=20,check=False)
        if proc.returncode!=0 or not pcm_path.exists():return {"wav_error":proc.stdout.decode("utf-8","replace")[-300:] or "decoder produced no PCM"}
        pcm=pcm_path.read_bytes()
        wav_path.parent.mkdir(parents=True,exist_ok=True)
        with wave.open(str(wav_path),"wb") as handle:
            handle.setnchannels(1);handle.setsampwidth(2);handle.setframerate(24000);handle.writeframes(pcm)
        return {"wav_file":str(wav_path),"wav_sha256":hashlib.sha256(wav_path.read_bytes()).hexdigest(),"pcm_sha256":hashlib.sha256(pcm).hexdigest(),"pcm_bytes":len(pcm),"decoder":"silk-v3-decoder","sample_rate_hz":24000}


def extract_wechat4_voice_rows(conn: sqlite3.Connection, safe: str, semantic_dir: Path, max_rows: int = 500) -> dict[str, Any]:
    result={"voice_rows":0,"voice_export":"","silk_files":[]}
    try:
        names={row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "VoiceInfo" not in names:return result
        columns={row[1] for row in conn.execute('PRAGMA table_info("VoiceInfo")')}
        if "voice_data" not in columns:return result
        select_cols=[name for name in ("local_id","create_time","chat_name_id","voice_data") if name in columns]
        export=semantic_dir/(safe+".voice.jsonl");voice_dir=semantic_dir/"voice";voice_dir.mkdir(parents=True,exist_ok=True)
        count=0
        with export.open("w",encoding="utf-8") as handle:
            for row in conn.execute(f'SELECT {",".join(select_cols)} FROM VoiceInfo LIMIT ?',(max_rows,)):
                values=dict(zip(select_cols,row));blob=values.pop("voice_data",None)
                item=dict(values);item["raw_sha256"]=hashlib.sha256(bytes(blob)).hexdigest() if isinstance(blob,(bytes,bytearray)) else "";item["raw_bytes"]=len(blob) if isinstance(blob,(bytes,bytearray)) else 0
                if isinstance(blob,(bytes,bytearray)):
                    try:
                        standard,meta=standardize_wechat_silk(bytes(blob))
                        name=f"{safe}.voice.{count:04d}.silk";target=voice_dir/name;target.write_bytes(standard)
                        item.update(meta);item["standard_silk"]=str(target);result["silk_files"].append(str(target))
                        wav_meta=decode_standard_silk_to_wav(target,voice_dir/(name+".wav"));item.update(wav_meta)
                        if wav_meta.get("wav_file"):result.setdefault("wav_files",[]).append(wav_meta["wav_file"])
                    except Exception as exc:item["silk_error"]=str(exc)[:120]
                handle.write(json.dumps(item,ensure_ascii=False)+"\n");count+=1
        result.update({"voice_rows":count,"voice_export":str(export)})
    except Exception as exc:result["error"]=str(exc)[:200]
    return result


def extract_wechat4_semantic_rows(db_path: Path, relative: str, output_dir: Path, max_rows_per_table: int = 2000) -> dict[str, Any]:
    result={"contacts_export":"","message_exports":{},"message_rows":0,"contact_rows":0}
    try:
        conn=sqlite3.connect(f"file:{db_path}?mode=ro",uri=True);conn.row_factory=sqlite3.Row
        names=[row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        semantic_dir=output_dir/"wechat4_semantic";semantic_dir.mkdir(parents=True,exist_ok=True)
        safe=re.sub(r"[^A-Za-z0-9_.-]+","_",relative)[:90]
        if "contact" in names:
            export=semantic_dir/(safe+".contacts.jsonl");count=0
            contact_columns=[row[1] for row in conn.execute('PRAGMA table_info("contact")')]
            select=[name for name in ("username","remark","nick_name","alias","sex","region","signature","big_head_url","small_head_url") if name in contact_columns]
            if "username" not in select and contact_columns:select=contact_columns[:8]
            with export.open("w",encoding="utf-8") as handle:
                for row in conn.execute('SELECT '+','.join('"'+name+'"' for name in select)+' FROM contact LIMIT 5000'):
                    item=dict(row);item["display_name"]=item.get("remark") or item.get("nick_name") or item.get("alias") or item.get("username")
                    if str(item.get("username","")).endswith("@chatroom"):item["entity_type"]="chatroom"
                    handle.write(json.dumps(item,ensure_ascii=False)+"\n");count+=1
            result["contacts_export"]=str(export);result["contact_rows"]=count
        contact_md5_map={}
        contacts_path=result.get("contacts_export","")
        if contacts_path:
            try:
                for line in Path(contacts_path).read_text(encoding="utf-8").splitlines():
                    try:contact=json.loads(line)
                    except Exception:continue
                    username=str(contact.get("username") or "").lower()
                    if username:contact_md5_map[hashlib.md5(username.encode()).hexdigest()]={"username":contact.get("username",""),"display_name":contact.get("display_name","")}
            except Exception:pass
        if "chatroom_member" in names:
            try:
                columns={row[1] for row in conn.execute('PRAGMA table_info("chatroom_member")')}
                select=[name for name in ("room_id","member_id","display_name") if name in columns]
                if select:
                    export=semantic_dir/(safe+".chatroom_members.jsonl");count=0
                    with export.open("w",encoding="utf-8") as handle:
                        for row in conn.execute('SELECT '+','.join(select)+' FROM chatroom_member LIMIT 10000'):
                            handle.write(json.dumps(dict(zip(select,row)),ensure_ascii=False)+"\n");count+=1
                    result["chatroom_member_rows"]=count;result["chatroom_members_export"]=str(export)
            except Exception as exc:result["chatroom_member_error"]=str(exc)[:160]
        id_to_sender={}
        if "Name2Id" in names:
            try:
                for row in conn.execute('SELECT rowid,user_name FROM Name2Id'):id_to_sender[row[0]]=row[1]
            except Exception:pass
        zstd_cache={}
        for table in [name for name in names if name.startswith("Msg_")][:20]:
            columns={row[1] for row in conn.execute(f'PRAGMA table_info("{table}")')}
            required={"local_id","local_type","real_sender_id","create_time","message_content"}
            if not required.issubset(columns):continue
            export=semantic_dir/(safe+"."+table+".jsonl");count=0
            with export.open("w",encoding="utf-8") as handle:
                optional=[name for name in ("packed_info_data","compress_content","source","sort_seq") if name in columns]
                query=f'SELECT local_id,server_id,local_type,real_sender_id,create_time,message_content{","+",".join(optional) if optional else ""} FROM "{table}" LIMIT ?'
                for row in conn.execute(query,(max_rows_per_table,)):
                    raw=row["message_content"];text,encoding=wcdb_blob_text(raw,zstd_cache)
                    packed_blob=row["packed_info_data"] if "packed_info_data" in row.keys() else None
                    compress_blob=row["compress_content"] if "compress_content" in row.keys() else None
                    if not text and isinstance(compress_blob,(bytes,bytearray)):
                        compressed_text,compressed_encoding=wcdb_blob_text(bytes(compress_blob),zstd_cache)
                        if compressed_text:text,encoding=compressed_text,"compress_content:"+compressed_encoding
                    raw_type=int(row["local_type"] or 0);base_type=raw_type&0xffffffff;app_subtype=raw_type>>32
                    label,parsed=parse_wechat4_xml_content(text,base_type)
                    if base_type==49 and app_subtype:label=f"app-{app_subtype}"
                    ts=int(row["create_time"] or 0)
                    group_sender="";room_match=re.match(r"^([A-Za-z0-9_.+\-@]{1,128}):\r?\n",parsed or "")
                    if room_match:
                        group_sender=room_match.group(1);parsed=parsed[room_match.end():]
                    media_md5s=sorted({part.lower() for match in re.findall(r"(?i)(?:md5|voicemd5|fullmd5)=[\"']([0-9a-f]{32})[\"']|<fullmd5>([0-9a-f]{32})</fullmd5>",text) for part in ((match,) if isinstance(match,str) else match) if part})
                    for aux in (packed_blob,compress_blob):
                        if isinstance(aux,(bytes,bytearray)):
                            found=re.search(rb"(?i)([0-9a-f]{32})",bytes(aux))
                            if found and found.group(1).decode().lower() not in media_md5s:media_md5s.append(found.group(1).decode().lower());media_md5s.sort()
                    structured_detail=parse_wechat4_xml_detail(text)
                    item={"table":table,"local_id":row["local_id"],"server_id":row["server_id"],"timestamp":ts,"timestamp_utc":datetime.fromtimestamp(ts,timezone.utc).isoformat() if ts else "","sender_wxid":id_to_sender.get(row["real_sender_id"],"") or group_sender,"group_sender_wxid":group_sender,"sort_seq":row["sort_seq"] if "sort_seq" in row.keys() else "","source":row["source"] if "source" in row.keys() else "","conversation_username":contact_md5_map.get(table[4:] if table.startswith("Msg_") else "",{}).get("username",""),"conversation_display_name":contact_md5_map.get(table[4:] if table.startswith("Msg_") else "",{}).get("display_name",""),"type":raw_type,"base_type":base_type,"app_subtype":app_subtype,"type_label":label,"content":parsed,"content_encoding":encoding,"media_md5s":media_md5s,"structured_detail":structured_detail,"has_packed_info":isinstance(packed_blob,(bytes,bytearray)),"packed_info_sha256":hashlib.sha256(bytes(packed_blob)).hexdigest() if isinstance(packed_blob,(bytes,bytearray)) else "","has_compress_content":isinstance(compress_blob,(bytes,bytearray)),"compress_content_sha256":hashlib.sha256(bytes(compress_blob)).hexdigest() if isinstance(compress_blob,(bytes,bytearray)) else "","packed_info_hex_preview":bytes(packed_blob[:256]).hex() if isinstance(packed_blob,(bytes,bytearray)) else "","compress_content_hex_preview":bytes(compress_blob[:256]).hex() if isinstance(compress_blob,(bytes,bytearray)) else ""}
                    if text.strip().startswith("<"):item["decoded_xml"]=text[:20000]
                    elif encoding.startswith("zstd") or text!=parsed:item["decoded_text"]=text[:20000]
                    if isinstance(raw,(bytes,bytearray)):item["raw_sha256"]=hashlib.sha256(bytes(raw)).hexdigest();item["raw_bytes"]=len(raw);item["raw_hex_preview"]=bytes(raw[:256]).hex()
                    handle.write(json.dumps(item,ensure_ascii=False)+"\n");count+=1
            result["message_exports"][table]={"path":str(export),"rows_exported":count};result["message_rows"]+=count
        result["voice_analysis"]=extract_wechat4_voice_rows(conn,safe,semantic_dir)
        conn.close()
    except Exception as exc:result["error"]=str(exc)[:300]
    return result



WECHAT_CONFIG_CIPHER_MASK=bytes.fromhex("d2c7442458020000004889442450488b450048844c2448488944254048584c24")


def wechat_obfuscated_memory_key_candidates(files: list[Path], target_salt: bytes, max_files: int = 4, max_bytes: int = 4*1024*1024*1024) -> list[dict[str, Any]]:
    """Recover modern WeChat Config.Cipher blobs from offline memory-like artifacts.

    Current WCDB builds XOR the contiguous key blob with a repeating public mask.
    The object pointers are not needed for dead-memory analysis: every plausible
    blob start is decoded from phase zero and the per-database HMAC remains the
    final authenticator.
    """
    candidates=[];seen=set();first=ord("x")^WECHAT_CONFIG_CIPHER_MASK[0];salt_hex=target_salt.hex().lower()
    memory_like=[]
    for path in files:
        try:size=path.stat().st_size
        except OSError:continue
        lowered=path.name.lower()
        if size<128 or size>max_bytes:continue
        if path.suffix.lower() in {".dmp",".dump",".raw",".mem",".img",".bin"} or any(token in lowered for token in ("memory","ram","process","wechat","weixin","dump")):memory_like.append(path)
    for path in memory_like[:max_files]:
        if len(candidates)>=30:break
        try:data=path.read_bytes()
        except OSError:continue
        start=0
        while len(candidates)<30:
            index=data.find(bytes([first]),start)
            if index<0:break
            start=index+1
            window=data[index:index+1024]
            if len(window)<70:continue
            decoded=bytes(value^WECHAT_CONFIG_CIPHER_MASK[pos%len(WECHAT_CONFIG_CIPHER_MASK)] for pos,value in enumerate(window))
            match=re.match(rb"[xX]'([0-9a-fA-F]{64,192})'",decoded)
            if not match:continue
            run=match.group(1).decode("ascii","ignore").lower()
            for offset in range(0,max(1,len(run)-63),32):
                piece=run[offset:offset+96]
                if len(piece)<64:continue
                try:key=bytes.fromhex(piece[:64])
                except ValueError:continue
                salt=bytes.fromhex(piece[64:96]) if len(piece)>=96 and re.fullmatch(r"[0-9a-f]{32}",piece[64:96]) else None
                if salt and salt!=target_salt:continue
                if len(set(key))<10 or key in seen:continue
                seen.add(key);candidates.append({"key":key,"salt":salt or target_salt,"source":f"wechat-config-cipher-memory:{path.name}","memory_offset":index,"key_sha256":hashlib.sha256(key).hexdigest()})
                break
    return candidates


def scan_wechat4_sqlcipher_databases(files: list[Path], root_path: Path, output_dir: Path, max_databases: int = 20) -> list[dict[str, Any]]:
    rows=[];targets=[]
    for path in files:
        try:relative=path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
        except Exception:relative=path.name
        lowered=relative.lower().replace("\\","/")
        if lowered.endswith(("-wal","-shm","-journal")) or path.suffix.lower() not in {".db",".sqlite",".sqlite3"}:continue
        if not ("db_storage" in lowered or "xwechat_files" in lowered):continue
        try:
            head=path.read_bytes()[:4096]
            if len(head)<4096 or head.startswith(b"SQLite format 3\x00"):continue
            if byte_entropy(head)<7.45:continue
        except OSError:continue
        targets.append((path,relative))
    if not targets:return rows
    all_keys=extract_wechat4_db_keys(files)
    secure_dir=output_dir/"wechat4_sqlcipher"
    for path,relative in targets[:max_databases]:
        try:
            with path.open("rb") as handle:salt=handle.read(16)
        except OSError:salt=b""
        keys=[item for item in all_keys if not item.get("salt") or item.get("salt")==salt]
        keys.extend(memory_file_key_candidates(files,salt) if salt else [])
        keys.extend(wechat_obfuscated_memory_key_candidates(files,salt) if salt else [])
        row={"record_type":"wechat4_sqlcipher_database","file":relative,"size_bytes":path.stat().st_size,"key_candidates":len(keys),"salt_sha256":hashlib.sha256(salt).hexdigest() if salt else "","sqlcipher_profile":"SQLCipher4 standard, account passphrase or per-database raw key, HMAC-SHA512, reserve80, page4096","manual_next_step":"WeChat 4.x uses either an account passphrase expanded per-database with PBKDF2-HMAC-SHA512 256000 or a directly recovered per-database raw key. Supply config/key exports or memory containing x'<64hex-key><32hex-salt>'; first-page HMAC cryptographically selects the correct interpretation."}
        verified=[]
        for index,item in enumerate(keys[:30]):
            for raw_mode in (False,True):
                ok,message=probe_sqlcipher_first_page(path,item["key"],page_size=4096,kdf_iterations=256000,hmac_algorithm="sha512",kdf_algorithm="sha512",raw_key=raw_mode)
                if ok:verified.append((index,item,raw_mode,message));break
        if verified:
            index,item,raw_mode,message=verified[0]
            target=secure_dir/(re.sub(r"[^A-Za-z0-9_.-]+","_",relative)[:110]+".sqlite")
            try:
                pages,pages_verified=decrypt_sqlcipher_db(str(path),item["key"],str(target),page_size=4096,kdf_iterations=256000,hmac_algorithm="sha512",kdf_algorithm="sha512",raw_key=raw_mode)
                valid,table_count,sqlite_error=sqlite_output_valid(target)
                if valid:
                    table_dir=secure_dir/(re.sub(r"[^A-Za-z0-9_.-]+","_",relative)[:100]+"_tables");table_dir.mkdir(parents=True,exist_ok=True)
                    exports=export_sqlite_table_jsonl(target,table_dir,("",),max_tables=20,max_rows=2000)
                    semantic=extract_wechat4_semantic_rows(target,relative,output_dir)
                    row.update({"decrypted":True,"pages":pages,"hmac_verified_pages":pages_verified,"table_count":table_count,"decrypted_database":str(target),"decrypted_sha256":hashlib.sha256(target.read_bytes()).hexdigest(),"key_source":item.get("source",""),"key_sha256":item.get("key_sha256",""),"key_candidate_index":index,"key_mode":"raw-per-database-key" if raw_mode else "account-passphrase-pbkdf2","table_exports":exports,"semantic_analysis":semantic,"manual_next_step":"WeChat 4.x database authenticated by page HMAC and decrypted with the shared passphrase or per-database raw key. Review controlled SQLite/table JSONL and semantic contact/message JSONL; media and uncommon protobuf payloads still require manual correlation. Passphrase bytes are not recorded."})
                else:row["last_decrypt_error"]=sqlite_error or "decrypted output is not structurally valid SQLite"
            except Exception as exc:row["last_decrypt_error"]=str(exc)[:300]
        rows.append(row)
    return rows



def protobuf_varint(data: bytes,offset: int) -> tuple[int,int]:
    value=0;shift=0
    while offset<len(data) and shift<70:
        byte=data[offset];offset+=1;value|=(byte&0x7f)<<shift
        if not byte&0x80:return value,offset
        shift+=7
    return value,offset


def protobuf_fields(data: bytes) -> list[tuple[int,int,Any]]:
    fields=[];offset=0
    while offset<len(data):
        tag_wire,offset=protobuf_varint(data,offset);tag=tag_wire>>3;wire=tag_wire&7
        if wire==0:value,offset=protobuf_varint(data,offset)
        elif wire==1:value=data[offset:offset+8];offset+=8
        elif wire==2:
            size,offset=protobuf_varint(data,offset);value=data[offset:offset+size];offset=min(len(data),offset+size)
        elif wire==5:value=data[offset:offset+4];offset+=4
        else:break
        fields.append((tag,wire,value))
    return fields


def parse_qqnt_message_blob(blob: bytes) -> dict[str,Any]:
    elements=[]
    for tag,wire,value in protobuf_fields(blob):
        if tag!=40800 or wire!=2:continue
        item={}
        for subtag,subwire,subvalue in protobuf_fields(value):
            if subtag==45002 and subwire==0:item["element_type"]=subvalue
            elif subtag==45101 and subwire==2:item["text"]=bytes(subvalue).decode("utf-8","replace")
            elif subtag==45402 and subwire==2:item["filename"]=bytes(subvalue).decode("utf-8","replace")
            elif subtag==45403 and subwire==0:item["filesize"]=subvalue
            elif subtag==45815 and subwire==2:item["summary"]=bytes(subvalue).decode("utf-8","replace")
            elif subtag==45302 and subwire==0:item["face_index"]=subvalue
        if "text" in item:item["type"]="text";display=item["text"]
        elif item.get("element_type")==2 or str(item.get("filename","")).lower().endswith((".jpg",".png",".gif",".webp")):item["type"]="image";display=item.get("summary") or f"[图片:{item.get('filename','')}]"
        elif item.get("element_type")==6 or "face_index" in item:item["type"]="face";display=f"[表情{item.get('face_index','')}]"
        elif item.get("element_type")==3 or item.get("filename"):item["type"]="file";display=f"[文件:{item.get('filename','')}]"
        elif item.get("summary"):item["type"]="other";display=f"[{item['summary']}]"
        else:continue
        item["display"]=display;elements.append(item)
    return {"elements":elements,"display_text":"".join(str(item.get("display","")) for item in elements),"text_only":"".join(str(item.get("text","")) for item in elements if item.get("type")=="text")}


def extract_qqnt_semantic_rows(db_path: Path,relative: str,output_dir: Path,max_rows:int=5000) -> dict[str,Any]:
    result={"message_rows":0,"contact_rows":0,"message_export":"","contact_export":""}
    try:
        conn=sqlite3.connect(f"file:{db_path}?mode=ro",uri=True);conn.row_factory=sqlite3.Row
        names={row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        semantic_dir=output_dir/"qqnt_semantic";semantic_dir.mkdir(parents=True,exist_ok=True);safe=re.sub(r"[^A-Za-z0-9_.-]+","_",relative)[:90]
        if "profile_info_v6" in names:
            export=semantic_dir/(safe+".contacts.jsonl");count=0
            with export.open("w",encoding="utf-8") as handle:
                try:
                    for row in conn.execute('SELECT "1002" uin,"1000" uid,"20002" nick,"20009" remark,"1001" qid FROM profile_info_v6 WHERE "1002" IS NOT NULL LIMIT ?',(max_rows,)):
                        item=dict(row);item["display_name"]=item.get("remark") or item.get("nick") or str(item.get("uin") or "")
                        handle.write(json.dumps(item,ensure_ascii=False)+"\n");count+=1
                except Exception:pass
            result.update({"contact_rows":count,"contact_export":str(export)})
        message_tables=[]
        for table in sorted(names):
            try:
                cols={row[1] for row in conn.execute(f'PRAGMA table_info("{table}")')}
                if {"40001","40050","40013","40800"}.issubset(cols):message_tables.append(table)
            except Exception:pass
        message_exports={};total_messages=0
        for table in message_tables[:20]:
            export=semantic_dir/(safe+"."+table+".messages.jsonl");count=0
            with export.open("w",encoding="utf-8") as handle:
                try:
                    optional=[name for name in ("40030","40033","40011") if name in {row[1] for row in conn.execute(f'PRAGMA table_info("{table}")')}]
                    select='"40001" msg_id,"40050" msg_time,"40013" direction'+(" ," if False else "")+("," if optional else "")+",".join(f'"{name}" '+{"40030":"peer_uin","40033":"sender_uin","40011":"msg_type"}[name] for name in optional)+',"40800" blob'
                    for row in conn.execute(f'SELECT {select} FROM "{table}" LIMIT ?',(max_rows,)):
                        blob=row["blob"];parsed=parse_qqnt_message_blob(bytes(blob) if isinstance(blob,(bytes,bytearray)) else b"")
                        ts=int(row["msg_time"] or 0)
                        item={k:row[k] for k in row.keys() if k!="blob"};item.update({"source_table":table,"timestamp_utc":datetime.fromtimestamp(ts,timezone.utc).isoformat() if ts else "","is_self":row["direction"] in (1,2),"is_system":row["direction"]==3,"display_text":parsed["display_text"],"text_only":parsed["text_only"],"elements":parsed["elements"],"raw_sha256":hashlib.sha256(bytes(blob)).hexdigest() if isinstance(blob,(bytes,bytearray)) else "","raw_hex_preview":bytes(blob[:512]).hex() if isinstance(blob,(bytes,bytearray)) else ""})
                        handle.write(json.dumps(item,ensure_ascii=False)+"\n");count+=1
                except Exception as exc:result.setdefault("message_errors",{})[table]=str(exc)[:200]
            message_exports[table]={"path":str(export),"rows_exported":count};total_messages+=count
        if message_tables:
            first_table="c2c_msg_table" if "c2c_msg_table" in message_exports else message_tables[0]
            result.update({"message_rows":total_messages,"message_export":message_exports.get(first_table,{}).get("path",""),"message_exports":message_exports,"message_tables":message_tables})
        conn.close()
    except Exception as exc:result["error"]=str(exc)[:300]
    return result


def scan_qqnt_sqlcipher_databases(files: list[Path], root_path: Path, output_dir: Path, max_databases: int = 10) -> list[dict[str, Any]]:
    rows=[]
    candidates=[]
    for path in files:
        try:relative=path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
        except Exception:relative=path.name
        lowered=relative.lower().replace("\\","/")
        if lowered.endswith(("-wal","-shm","-journal")):continue
        if path.suffix.lower() not in {".db",".sqlite",".sqlite3"}:continue
        try:
            if path.stat().st_size<1024+4096:continue
            with path.open("rb") as handle:handle.seek(1024);page1=handle.read(4096)
        except OSError:continue
        if len(page1)<4096 or page1.startswith(b"SQLite format 3\x00"):continue
        contextual=("nt_db" in lowered or "nt_qq" in lowered or "tencent files" in lowered or path.name in {"nt_msg.db","profile_info.db"})
        if not contextual:continue
        candidates.append((path,relative,page1[:16]))
    secure_dir=output_dir/"qqnt_sqlcipher"
    for path,relative,salt in candidates[:max_databases]:
        row={"record_type":"qqnt_sqlcipher_database","file":relative,"size_bytes":path.stat().st_size,"private_header_bytes":1024,"salt_sha256":hashlib.sha256(salt).hexdigest(),"sqlcipher_profile":"raw 32-byte key, SQLCipher v4 page format, PBKDF2-HMAC-SHA512 fast KDF, HMAC-SHA1, reserve48, page4096","manual_next_step":"QQ NT uses per-database raw AES keys recovered from live process memory or a prior extraction config. No key is derivable from the user's QQ password; inspect memory for x'<64hex-key><32hex-salt>' or supply exported keys."}
        keys=qqnt_config_key_candidates(files,salt,path.name)
        keys.extend(memory_file_key_candidates(files,salt))
        row["key_candidates"]=len(keys)
        verified=[]
        for index,item in enumerate(keys[:30]):
            ok,message=probe_sqlcipher_first_page(path,item["key"],input_offset=1024,page_size=4096,kdf_iterations=1,hmac_algorithm="sha1",kdf_algorithm="sha512",raw_key=True)
            if ok:verified.append((index,item,message))
        if verified:
            index,item,message=verified[0]
            target=secure_dir/(re.sub(r"[^A-Za-z0-9_.-]+","_",relative)[:110]+".sqlite")
            try:
                pages,pages_verified=decrypt_sqlcipher_db(str(path),item["key"],str(target),page_size=4096,input_offset=1024,kdf_iterations=1,hmac_algorithm="sha1",kdf_algorithm="sha512",raw_key=True)
                valid,table_count,sqlite_error=sqlite_output_valid(target)
                if valid:
                    table_dir=secure_dir/(re.sub(r"[^A-Za-z0-9_.-]+","_",relative)[:100]+"_tables");table_dir.mkdir(parents=True,exist_ok=True)
                    exports=export_sqlite_table_jsonl(target,table_dir,("",),max_tables=20,max_rows=2000)
                    semantic=extract_qqnt_semantic_rows(target,relative,output_dir)
                    row.update({"decrypted":True,"pages":pages,"hmac_verified_pages":pages_verified,"table_count":table_count,"decrypted_database":str(target),"decrypted_sha256":hashlib.sha256(target.read_bytes()).hexdigest(),"key_source":item.get("source",""),"key_sha256":item.get("key_sha256",""),"key_memory_offset":item.get("memory_offset"),"key_candidate_index":index,"table_exports":exports,"semantic_analysis":semantic,"manual_next_step":"QQ NT database authenticated by page HMAC and decrypted with the raw per-database key. Review controlled SQLite/table JSONL and semantic contact/message JSONL; uncommon protobuf element types still require manual schema validation. Key bytes are not recorded."})
                else:row["last_decrypt_error"]=sqlite_error or "decrypted output is not structurally valid SQLite"
            except Exception as exc:row["last_decrypt_error"]=str(exc)[:300]
        rows.append(row)
    return rows


def scan_realm_databases(files: list[Path], root_path: Path, output_dir: Path, max_files: int = 30) -> list[dict[str, Any]]:
    rows=[];encrypted=[]
    for path in files:
        try:relative=path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
        except Exception:relative=path.name
        lowered=relative.lower()
        if path.suffix.lower()!=".realm" and "realm" not in lowered:continue
        try:head=path.read_bytes()[:4096]
        except OSError:continue
        if is_plaintext_realm(head):rows.extend(scan_realm_file(path,relative,output_dir))
        elif path.stat().st_size>=8192:encrypted.append((path,relative))
    keys=realm_key_candidates(files,output_dir) if encrypted else []
    for path,relative in encrypted[:max_files]:rows.extend(scan_encrypted_realm_file(path,relative,keys,output_dir))
    return rows


def scan_samsung_sqlcipher_databases(files: list[Path], root_path: Path, output_dir: Path, max_databases: int = 20) -> list[dict[str, Any]]:
    """Decrypt validated Samsung SQLCipher databases using Android Keystore JSON dumps."""
    profiles=[
        ("com.samsung.android.dqagent","dqagent",("dqagent","dqastore.db")),
        ("com.samsung.android.networkdiagnostic","networkdiagnostic",("networkdiagnostic","networkdiagnostic_database_secure")),
        ("com.samsung.android.rubin.app","rubin",("rubin.app","/databases/")),
        ("com.samsung.android.location","slocation",("slocation.db",)),
    ]
    secrets=android_keystore_json_secrets(files)
    rows=[];secure_dir=output_dir/"samsung_sqlcipher"
    for path in files:
        try:relative=path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
        except Exception:relative=path.name
        lowered=relative.lower().replace("\\","/")
        matched=None
        for package,name,needles in profiles:
            if any(needle.lower() in lowered for needle in needles):matched=(package,name);break
        if not matched:continue
        metadata=high_entropy_database_metadata(path)
        if not metadata:continue
        package,profile_name=matched
        matching=[item for item in secrets if item["access_group"]==package]
        row={"record_type":"android_samsung_sqlcipher_database","file":relative,"profile":profile_name,"expected_package":package,**metadata,"key_candidates":len(matching),"manual_next_step":"Samsung SQLCipher database keyed by Android Keystore data blob. decrypted_data bytes are used directly as PBKDF2 passphrase bytes (not decoded as text); first-page HMAC verification selects the correct blob."}
        for index,secret in enumerate(matching[:20]):
            target=secure_dir/(re.sub(r"[^A-Za-z0-9_.-]+","_",relative)[:110]+".sqlite")
            try:
                pages,verified=decrypt_sqlcipher_db(str(path),secret["key"],str(target),page_size=4096,kdf_iterations=4000,hmac_algorithm="sha1",kdf_algorithm="sha1")
                if not pages or verified<1:continue
                valid,table_count,sqlite_error=sqlite_output_valid(target)
                if not valid:continue
                table_dir=secure_dir/(re.sub(r"[^A-Za-z0-9_.-]+","_",relative)[:100]+"_tables");table_dir.mkdir(parents=True,exist_ok=True)
                exports=export_sqlite_table_jsonl(target,table_dir,("event","log","location","network","diagnostic","analytics","setting","z"),max_tables=20)
                row.update({"decrypted":True,"pages":pages,"hmac_verified_pages":verified,"table_count":table_count,"decrypted_database":str(target),"keystore_dump":secret.get("keystore_dump",""),"keychain_account":secret.get("account",""),"keychain_service":secret.get("service",""),"key_description":secret.get("description",""),"key_sha256":secret.get("key_sha256",""),"key_bytes":secret.get("key_bytes",0),"key_candidate_index":index,"table_exports":exports,"manual_next_step":"Samsung SQLCipher database authenticated by first-page HMAC and structurally validated. Review controlled SQLite/table exports; key material remains redacted to hash/length and keystore metadata."})
                break
            except Exception as exc:row["last_decrypt_error"]=str(exc)[:240]
        rows.append(row)
        if len(rows)>=max_databases:break
    return rows


def scan_findmy_encrypted_databases(files: list[Path], root_path: Path, output_dir: Path, max_databases: int = 20) -> list[dict[str, Any]]:
    rows=[];candidates=[]
    for path in files:
        metadata=page_aes_ofb_metadata(path)
        if not metadata:continue
        try:relative=path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
        except Exception:relative=path.name
        candidates.append((path,relative,metadata))
    if not candidates:return rows
    key_entries=[]
    plaintext_sources=[]
    for path in files:
        if path.name in {"backup_keychain_v2.plist","keychain-backup.plist"}:plaintext_sources.extend(plaintext_keychain_entries(path))
    plaintext_sources.extend(controlled_itunes_keychain_entries(output_dir))
    for entry in plaintext_sources:
        secret=entry.get("v_Data")
        if isinstance(secret,str):secret=secret.encode()
        if isinstance(secret,(bytes,bytearray)) and len(bytes(secret))==32:
            key_entries.append({"key":bytes(secret),"source_keychain":entry.get("_controlled_export","keychain-backup"),"account":keychain_text(entry.get("acct")),"service":keychain_text(entry.get("svce")),"access_group":keychain_text(entry.get("agrp"))})
    secure_dir=output_dir/"findmy_page_ofb"
    for path,relative,metadata in candidates[:max_databases]:
        lowered=relative.lower()
        expected_group=""
        if "searchpartyd" in lowered:expected_group="com.apple.icloud.searchpartyd"
        elif "findmylocated" in lowered:expected_group="com.apple.findmy.findmylocated"
        elif "findmybeaconingd" in lowered:expected_group="com.apple.findmy.findmybeaconingd"
        matching=[entry for entry in key_entries if expected_group and entry["access_group"]==expected_group]
        if not matching and expected_group:matching=[entry for entry in key_entries if expected_group in entry["access_group"] or expected_group in entry["service"]]
        if not matching:matching=key_entries
        row={"record_type":"ios_findmy_page_aes_ofb_database","file":relative,"size_bytes":path.stat().st_size,**metadata,"expected_access_group":expected_group,"key_candidates":len(matching),"manual_next_step":"Apple Find My daemon databases encrypt each page with AES-256-OFB; the 12-byte nonce is in reserved bytes and the raw 32-byte key lives in the daemon keychain access group. Recover keychain item then validate page-1 SQLite magic before attributing rows."}
        errors=[]
        for index,entry in enumerate(matching[:20]):
            target=secure_dir/(re.sub(r"[^A-Za-z0-9_.-]+","_",relative)[:110]+".sqlite")
            try:
                pages,sha=decrypt_findmy_page_aes_ofb(path,entry["key"],target)
                valid,table_count,sqlite_error=sqlite_output_valid(target)
                if not valid:raise ValueError(f"SQLite validation failed: {sqlite_error}")
                table_dir=secure_dir/(re.sub(r"[^A-Za-z0-9_.-]+","_",relative)[:100]+"_tables");table_dir.mkdir(parents=True,exist_ok=True)
                exports=export_sqlite_table_jsonl(target,table_dir,("observation","location","device","item","beacon","owner","z"),max_tables=20)
                row.update({"decrypted":True,"pages":pages,"output_sha256":sha,"decrypted_database":str(target),"table_count":table_count,"keychain_source":entry["source_keychain"],"keychain_account":entry["account"],"keychain_service":entry["service"],"keychain_access_group":entry["access_group"],"keychain_candidate_index":index,"table_exports":exports,"manual_next_step":"Find My page-level AES-OFB database decrypted and structurally validated. Because pages are not authenticated, SQLite validity and app-specific table semantics must be reviewed manually before attribution."})
                break
            except Exception as exc:
                errors.append(str(exc)[:120])
        if not row.get("decrypted") and errors:row["last_decrypt_error"]=errors[0]
        rows.append(row)
    return rows


def scan_plaintext_header_sqlcipher_databases(files: list[Path], root_path: Path, output_dir: Path, max_databases: int = 20) -> list[dict[str, Any]]:
    rows=[];candidates=[]
    for path in files:
        metadata=plaintext_header_sqlcipher_metadata(path)
        if not metadata:continue
        try:relative=path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
        except Exception:relative=path.name
        candidates.append((path,relative,metadata))
    if not candidates:return rows
    specs=all_grdb_length_keychain_specs(files, output_dir)
    secure_dir=output_dir/"plaintext_header_sqlcipher"
    for path,relative,metadata in candidates[:max_databases]:
        row={"record_type":"plaintext_header_sqlcipher_database","file":relative,"size_bytes":path.stat().st_size,**metadata,"key_candidates":len(specs),"manual_next_step":"SQLCipher database keeps a 32-byte plaintext SQLite header and stores its salt externally, a pattern used by GRDB-based iOS apps. Recover the app-specific 48-byte key spec from the keychain/secrets artifact; do not mistake the readable magic for a valid plaintext SQLite database."}
        for index,spec in enumerate(specs[:20]):
            target=secure_dir/(re.sub(r"[^A-Za-z0-9_.-]+","_",relative)[:110]+".sqlite")
            try:
                pages,verified=decrypt_sqlcipher_db(str(path),spec["key"],str(target),kdf_iterations=1,hmac_algorithm="sha512",kdf_algorithm="sha512",raw_key=True,external_salt=spec["salt"],plaintext_header_size=32)
                valid,table_count,sqlite_error=sqlite_output_valid(target)
                if not pages or not verified or not valid:continue
                table_dir=secure_dir/(re.sub(r"[^A-Za-z0-9_.-]+","_",relative)[:100]+"_tables");table_dir.mkdir(parents=True,exist_ok=True)
                exports=export_sqlite_table_jsonl(target,table_dir,("message","user","peer","chat","thread","contact","t"),max_tables=20)
                row.update({"decrypted":True,"pages":pages,"hmac_verified_pages":verified,"table_count":table_count,"decrypted_database":str(target),"keychain_source":spec["source_keychain"],"keychain_account":spec["account"],"keychain_access_group":spec["access_group"],"keychain_candidate_index":index,"table_exports":exports,"manual_next_step":"Plaintext-header SQLCipher database authenticated and decrypted with a 48-byte keychain key spec. Review controlled SQLite/table exports; because the key was selected generically, validate app ownership before attribution."})
                break
            except Exception as exc:row["last_decrypt_error"]=str(exc)[:300]
        rows.append(row)
    return rows




def scan_wechat4_file_video_files(files: list[Path], root_path: Path, output_dir: Path, max_files: int = 300, max_bytes: int = 200*1024*1024) -> list[dict[str, Any]]:
    """Export unencrypted WeChat 4.x file/video attachment caches."""
    rows=[];root_is_file=root_path.is_file();export_root=output_dir/"wechat4_attachments";count=0
    for path in files:
        if count>=max_files:break
        try:relative=path.name if root_is_file else path.relative_to(root_path).as_posix()
        except Exception:relative=path.name
        normalized=relative.replace("\\","/").lower()
        is_file="/msg/file/" in "/"+normalized
        is_video=("/msg/video/" in "/"+normalized and path.suffix.lower() in {".mp4",".mov",".m4v"})
        if not is_file and not is_video:continue
        try:size=path.stat().st_size
        except OSError:continue
        if size<=0 or size>max_bytes:continue
        count+=1
        row={"record_type":"wechat4_file_attachment" if is_file else "wechat4_video_attachment","source_file":relative,"size_bytes":size,"manual_next_step":"Unencrypted WeChat attachment cache copied as intermediate evidence. Correlate original filename/size/MD5 with app-message XML and semantic message rows before attribution."}
        try:
            data=path.read_bytes();export_root.mkdir(parents=True,exist_ok=True)
            safe=re.sub(r"[^A-Za-z0-9_.-]+","_",relative)[-140:]
            target=export_root/(hashlib.sha256(data).hexdigest()[:16]+"_"+safe)
            target.write_bytes(data)
            row.update({"exported_path":str(target),"sha256":hashlib.sha256(data).hexdigest(),"md5":hashlib.md5(data).hexdigest(),"original_filename":path.name})
        except OSError as exc:row["export_error"]=str(exc)[:160]
        rows.append(row)
    return rows


def correlate_wechat4_media(specialized_rows: list[dict[str, Any]], output_dir: Path, max_messages: int = 100000) -> dict[str, Any]:
    """Correlate decrypted WeChat message MD5 references with decoded .dat files."""
    media_by_md5: dict[str,list[dict[str,Any]]]={}
    for row in specialized_rows:
        if row.get("record_type")=="wechat4_dat_media":
            stem=Path(str(row.get("source_file",""))).stem.lower()
            for suffix in ("_h","_t"):
                if stem.endswith(suffix):stem=stem[:-len(suffix)]
            if re.fullmatch(r"[0-9a-f]{32}",stem):media_by_md5.setdefault(stem,[]).append(row)
        elif row.get("record_type")=="wechat_voice_file":
            stem=Path(str(row.get("source_file",""))).stem.lower()
            if re.fullmatch(r"[0-9a-f]{32}",stem):
                row=dict(row);row["decoded_path"]=row.get("wav_file") or row.get("standard_silk_export") or row.get("exported_path","");row["decoded_sha256"]=row.get("wav_sha256") or row.get("sha256","");row["decoded_type"]="voice"
                media_by_md5.setdefault(stem,[]).append(row)
        elif row.get("record_type") in {"wechat4_file_attachment","wechat4_video_attachment"} and re.fullmatch(r"[0-9a-f]{32}",str(row.get("md5","")).lower()):
            row=dict(row);row["decoded_path"]=row.get("exported_path","");row["decoded_sha256"]=row.get("sha256","");row["decoded_type"]=Path(str(row.get("original_filename",""))).suffix.lstrip(".") or "file"
            media_by_md5.setdefault(str(row.get("md5")).lower(),[]).append(row)
    matches=[];unmatched_media=set(media_by_md5);referenced=set();scanned=0
    for dbrow in specialized_rows:
        if dbrow.get("record_type")!="wechat4_sqlcipher_database":continue
        semantic=dbrow.get("semantic_analysis") or {}
        for table,export in (semantic.get("message_exports") or {}).items():
            path=Path(str(export.get("path","")))
            if not path.exists():continue
            try:handle=path.open("r",encoding="utf-8",errors="replace")
            except OSError:continue
            with handle:
                for line_number,line in enumerate(handle,1):
                    if scanned>=max_messages:break
                    try:item=json.loads(line)
                    except Exception:continue
                    scanned+=1
                    md5s=item.get("media_md5s") or []
                    if isinstance(md5s,str):md5s=[md5s]
                    for md5 in md5s:
                        md5=str(md5).lower();referenced.add(md5)
                        for media in media_by_md5.get(md5,[]):
                            matches.append({"md5":md5,"message_table":table,"message_export":str(path),"message_export_line":line_number,"local_id":item.get("local_id"),"server_id":item.get("server_id"),"timestamp_utc":item.get("timestamp_utc"),"sender_wxid":item.get("sender_wxid"),"group_sender_wxid":item.get("group_sender_wxid"),"message_type":item.get("type_label"),"media_source":media.get("source_file"),"decoded_media":media.get("decoded_path",""),"decoded_sha256":media.get("decoded_sha256",""),"decoded_type":media.get("decoded_type","")})
                            unmatched_media.discard(md5)
    result={"message_rows_scanned":scanned,"media_md5_indexed":len(media_by_md5),"referenced_md5_count":len(referenced),"matches":len(matches),"unmatched_media_count":len(unmatched_media)}
    if matches or media_by_md5:
        outdir=output_dir/"wechat4_media_correlation";outdir.mkdir(parents=True,exist_ok=True)
        json_path=outdir/"correlation.json";json_path.write_text(json.dumps({"summary":result,"matches":matches[:20000]},ensure_ascii=False,indent=2),encoding="utf-8")
        lines=["# WeChat 4.x media/message correlation","",f"- matches: `{len(matches)}`",f"- message rows scanned: `{scanned}`",f"- media files indexed by MD5: `{len(media_by_md5)}`","", "Each match links a semantic message row to a decrypted media object; open the JSONL line and media file side by side for manual verification.",""]
        for item in matches[:100]:lines.append(f"- `{item.get('timestamp_utc')}` `{item.get('sender_wxid') or item.get('group_sender_wxid')}` md5 `{item.get('md5')}` message `{item.get('message_export')}:{item.get('message_export_line')}` media `{item.get('decoded_media')}`")
        md_path=outdir/"correlation.md";md_path.write_text("\n".join(lines)+"\n",encoding="utf-8")
        result.update({"json":str(json_path),"markdown":str(md_path)})
        for match in matches[:20000]:
            for media in media_by_md5.get(match["md5"],[]):media.setdefault("correlated_messages",[]).append({key:match[key] for key in ("message_table","message_export","message_export_line","local_id","server_id","timestamp_utc","sender_wxid")})
    return result


def scan_mobile_root(root_path: Path, output_dir: Path) -> dict[str, Any]:
    root_path = root_path.expanduser().resolve()
    files = [root_path] if root_path.is_file() else sorted(path for path in root_path.rglob("*") if path.is_file())
    db_rows: list[dict[str, Any]] = []
    record_rows: list[dict[str, Any]] = []
    carved_rows: list[dict[str, Any]] = []
    specialized_rows: list[dict[str, Any]] = []
    errors = []
    scanned = 0
    embedded_media_db_count = 0
    keyed_archive_files_scanned = 0
    carve_deadline = time.monotonic() + CARVE_TIME_BUDGET_SECONDS
    specialized_rows.extend(scan_encrypted_mobile_artifacts(files, root_path))
    try:
        specialized_rows.extend(scan_signal_backups(files, root_path, output_dir))
    except Exception as exc:
        errors.append({"database": str(root_path), "error": f"Signal backup scan failed: {str(exc)[:300]}"})
    try:
        specialized_rows.extend(scan_ios_secure_messaging_databases(files, root_path, output_dir))
    except Exception as exc:
        errors.append({"database": str(root_path), "error": f"iOS secure messaging scan failed: {str(exc)[:300]}"})
    try:
        specialized_rows.extend(scan_itunes_encrypted_backup_files(files, root_path, output_dir, db_rows, record_rows, carved_rows))
    except Exception as exc:
        errors.append({"database": str(root_path), "error": f"iTunes encrypted backup scan failed: {str(exc)[:300]}"})
    try:
        specialized_rows.extend(scan_itunes_keychain(files, root_path, output_dir))
    except Exception as exc:
        errors.append({"database": str(root_path), "error": f"iTunes keychain scan failed: {str(exc)[:300]}"})
    try:
        specialized_rows.extend(scan_android_signal_databases(files, root_path, output_dir))
    except Exception as exc:
        errors.append({"database": str(root_path), "error": f"Android Signal scan failed: {str(exc)[:300]}"})
    try:
        specialized_rows.extend(scan_plaintext_header_sqlcipher_databases(files, root_path, output_dir))
    except Exception as exc:
        errors.append({"database": str(root_path), "error": f"Plaintext-header SQLCipher scan failed: {str(exc)[:300]}"})
    try:
        specialized_rows.extend(scan_findmy_encrypted_databases(files, root_path, output_dir))
    except Exception as exc:
        errors.append({"database": str(root_path), "error": f"Find My encrypted database scan failed: {str(exc)[:300]}"})
    try:
        specialized_rows.extend(scan_samsung_sqlcipher_databases(files, root_path, output_dir))
    except Exception as exc:
        errors.append({"database": str(root_path), "error": f"Samsung SQLCipher scan failed: {str(exc)[:300]}"})
    try:
        specialized_rows.extend(scan_realm_databases(files, root_path, output_dir))
    except Exception as exc:
        errors.append({"database": str(root_path), "error": f"Realm scan failed: {str(exc)[:300]}"})
    try:
        specialized_rows.extend(scan_qqnt_sqlcipher_databases(files, root_path, output_dir))
    except Exception as exc:
        errors.append({"database": str(root_path), "error": f"QQ NT SQLCipher scan failed: {str(exc)[:300]}"})
    try:
        specialized_rows.extend(scan_wechat4_sqlcipher_databases(files, root_path, output_dir))
    except Exception as exc:
        errors.append({"database": str(root_path), "error": f"WeChat 4 SQLCipher scan failed: {str(exc)[:300]}"})
    specialized_rows.extend(scan_android_multiuser_context(files, root_path))
    specialized_rows.extend(scan_android_user_xml(files, root_path))
    specialized_rows.extend(scan_android_package_inventory(files, root_path))
    for path in files:
        if scanned >= MAX_DBS:
            break
        try:
            size = path.stat().st_size
            if keyed_archive_files_scanned < 300 and size <= 50 * 1024 * 1024:
                keyed_archive_files_scanned += 1
                relative_probe = path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
                specialized_rows.extend(scan_keyed_archive_file(path, relative_probe))
            sqlcipher_probable, sqlcipher_metadata = is_probable_sqlcipher(path)
            if sqlcipher_probable:
                relative_probe = path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
                specialized_rows.append({
                    "record_type": "sqlcipher_encrypted_database",
                    "database": relative_probe,
                    "requires_key": True,
                    "decryption_support": "passphrase/raw-key decryption supported; provide the application SQLCipher key or key spec to decrypt",
                    **sqlcipher_metadata,
                })
                continue
            if size > MAX_DB_BYTES or not is_sqlite_file(path):
                continue
        except OSError:
            continue
        scanned += 1
        relative = path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
        try:
            scan_sqlite_database(path, relative, db_rows, record_rows, carved_rows, carve_deadline=carve_deadline)
            if embedded_media_db_count < 80 and size <= 200 * 1024 * 1024:
                embedded_media_db_count += 1
                embedded_rows, embedded_error = extract_sqlite_embedded_media(path, output_dir, relative, max_tables=30, max_rows_per_table=150)
                specialized_rows.extend(embedded_rows)
                if embedded_error and not embedded_rows:
                    errors.append({"database": relative, "error": f"embedded media extraction incomplete: {embedded_error}"[:500]})
            if path.name.endswith("-dmv2.db") or "com.atebits.tweetie.databases" in relative:
                specialized_rows.extend(parse_x_dmv2_database(path, relative))
            if "location" in relative.lower() or path.name.lower() in {"cache_encrypteda.db", "consolidated.db", "cache_encrypted.db"}:
                specialized_rows.extend(parse_ios_location_database(path, relative))
            if path.name.lower() in {"knowledgec.db", "knowledgec"} or "knowledgec" in relative.lower():
                specialized_rows.extend(parse_ios_knowledgec_database(path, relative))
            if path.name.lower() in {"datausage.sqlite", "netusage.sqlite", "datausage.db", "netusage.db"}:
                specialized_rows.extend(parse_ios_datausage_database(path, relative))
            if path.name.lower() in {"interactionc.db", "interactionc.sqlite"} or "interactionc" in relative.lower():
                specialized_rows.extend(parse_ios_interactionc_database(path, relative))
            if path.name.lower() in {"calendar.sqlitedb", "calendar.db", "calendar.sqlite"} and "providers.calendar" not in relative.lower():
                specialized_rows.extend(parse_ios_calendar_database(path, relative))
            if path.name.lower() in {"applicationstate.db", "applicationstate.sqlite"} or "applicationstate" in relative.lower():
                specialized_rows.extend(parse_ios_application_state_database(path, relative))
            if path.name.lower() in {"accounts3.sqlite", "accounts3.db", "accounts.sqlite"} or "accounts3" in relative.lower():
                specialized_rows.extend(parse_ios_accounts_database(path, relative))
            if path.name.lower() in {"com.apple.wifi.plist", "wifi.plist"} or "com.apple.wifi" in relative.lower():
                specialized_rows.extend(parse_ios_wifi_plist(path, relative))
            if path.name.lower() in {"com.apple.bluetooth.plist", "bluetooth.plist"} or "bluetooth" in relative.lower():
                specialized_rows.extend(parse_ios_bluetooth_plist(path, relative))
            if path.name.lower() in {"data_ark.plist", "com.apple.mobile.lockdown.plist", "activation_record.plist", "pairing_record.plist"}:
                specialized_rows.extend(parse_ios_device_plist(path, relative))
            if path.name.lower() in {"reminders.sqlite", "reminders.db"} or "reminders" in relative.lower():
                specialized_rows.extend(parse_ios_reminders_database(path, relative))
            if "historylog" in path.name.lower() or "securefolder" in relative.lower() or "secure_folder" in relative.lower():
                specialized_rows.extend(parse_samsung_secure_folder_historylog(path, relative))
            if path.name.lower() in {"history.db", "bookmarks.plist", "downloads.plist", "extensions.plist", "lastsession.plist", "topsites.plist", "cache.db", "cookies.binarycookies"}:
                try:
                    specialized_rows.extend(scan_safari_root(path, output_dir=output_dir))
                except Exception:
                    pass
            if path.name.lower() in {"bookmarks.db", "safari_bookmarks.db"}:
                specialized_rows.extend(parse_ios_safari_bookmarks(path, relative))
            if path.name.lower() in {"photos.sqlite", "photos.db"}:
                specialized_rows.extend(parse_ios_photos_database(path, relative))
            if path.name.lower() in {"notes.sqlite", "notes.db"} or "notes" in relative.lower() and "notes" in path.name.lower():
                specialized_rows.extend(parse_ios_notes_database(path, relative, output_dir))
            if path.name.lower() in {"sms.db", "callhistory.storedata", "call_history.db", "addressbook.sqlitedb"}:
                specialized_rows.extend(parse_ios_telephony_database(path, relative))
            if path.name.lower() == "manifest.db":
                specialized_rows.extend(parse_ios_backup_manifest(path, relative))
            if path.name.lower() == "cache4.db" or "org.telegram.messenger" in relative.lower() or "telegram" in relative.lower():
                telegram_rows = parse_telegram_cache_database(path, relative, output_dir)
                if telegram_rows:
                    specialized_rows.extend(telegram_rows)
            if "whatsapp" in relative.lower() or "msgstore" in path.name.lower():
                whatsapp_rows = parse_whatsapp_sqlite_database(path, relative)
                if whatsapp_rows:
                    specialized_rows.extend(whatsapp_rows)
            if path.name.lower().startswith("mailstore.") or "com.google.android.gm" in relative.lower() or "gmail" in relative.lower():
                specialized_rows.extend(parse_android_gmail_database(path, relative))
            if path.name.lower() in {"alarms.db", "deskclock.db"} or "deskclock" in relative.lower():
                specialized_rows.extend(parse_android_deskclock(path, relative))
            if path.name.lower() == "bugle_db" or "com.android.messaging" in relative.lower():
                specialized_rows.extend(parse_google_messages_bugle(path, relative))
            if "notification" in path.name.lower() or "notification" in relative.lower():
                specialized_rows.extend(parse_android_notification_database(path, relative))
            if path.name.lower() in {"calendar.db", "calendarprovider.db", "timelydata.db"} or "calendar" in relative.lower():
                specialized_rows.extend(parse_android_calendar_database(path, relative))
            if path.name.lower() in {"emailprovider.db", "emailproviderbody.db", "mailprovider.db"}:
                specialized_rows.extend(parse_android_email_provider(path, relative))
            if path.name.lower() in {"accounts.db", "accounts_ce.db", "accounts_de.db"} or "accounts" in path.name.lower():
                specialized_rows.extend(parse_android_accounts_database(path, relative))
            telephony_rows = parse_android_telephony_database(path, relative, output_dir)
            if telephony_rows:
                specialized_rows.extend(telephony_rows)
            browser_rows = parse_mobile_browser_database(path, relative)
            if browser_rows:
                specialized_rows.extend(browser_rows)
            popular_rows = parse_popular_app_database(path, relative)
            if popular_rows:
                specialized_rows.extend(popular_rows)
            document_rows = scan_mobile_document_references(path, relative)
            if document_rows:
                specialized_rows.extend(document_rows)
            media_rows = parse_android_media_store(path, relative)
            if media_rows:
                specialized_rows.extend(media_rows)
            lower_relative = relative.lower().replace("\\", "/")
            if any(token in lower_relative for token in ["wechat", "weixin", "tencent.mm", "micromsg", "enmicromsg", "mm.sqlite", "msg0.db", "msg.db"]):
                wechat_rows = parse_wechat_sqlite_database(path, relative)
                if wechat_rows:
                    specialized_rows.extend(wechat_rows)
            if is_qq_database(path, relative):
                qq_rows = parse_qq_sqlite_database(path, relative, output_dir)
                if qq_rows:
                    specialized_rows.extend(qq_rows)
        except Exception as exc:
            errors.append({"database": relative, "error": str(exc)[:500]})
    for path in files:
        if not path.is_file():
            continue
        lower_name = path.name.lower()
        if lower_name in {"build.prop", "default.prop", "vendor.prop"} or lower_name.endswith("/build.prop"):
            relative = path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
            try:
                specialized_rows.extend(parse_android_property_file(path, relative))
            except Exception as exc:
                errors.append({"database": relative, "error": f"android property parse failed: {exc}"[:500]})
        if lower_name == "packages.xml":
            relative = path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
            try:
                specialized_rows.extend(parse_android_packages_xml(path, relative))
            except Exception as exc:
                errors.append({"database": relative, "error": f"android packages.xml parse failed: {exc}"[:500]})
        relative = path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
        if lower_name == "logins.json":
            specialized_rows.extend(parse_firefox_logins_json(path, relative))
        connectivity_rows = parse_android_connectivity_file(path, relative)
        if connectivity_rows:
            specialized_rows.extend(connectivity_rows)
        popular_event_rows = parse_json_event_lines(path, relative)
        if popular_event_rows:
            specialized_rows.extend(popular_event_rows)
        usage_rows = parse_android_usage_file(path, relative)
        if usage_rows:
            specialized_rows.extend(usage_rows)
        if lower_name in {"keychain-backup.plist", "keychain_backup.plist"} or "keychain-backup" in lower_name:
            specialized_rows.extend(parse_ios_keychain_backup(path, relative, output_dir=output_dir))
        if "org.whispersystems.signal" in lower_name and lower_name.endswith(".log"):
            relative = path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
            try:
                specialized_rows.extend(parse_signal_log_file(path, relative))
            except Exception as exc:
                errors.append({"database": relative, "error": f"signal log parse failed: {exc}"[:500]})
    try:
        phonepe_rows, phonepe_meta = run_phonepe_deep_parse(root_path, output_dir)
        specialized_rows.extend(phonepe_rows)
    except Exception as exc:
        phonepe_meta={"error":str(exc)[:500]}
        errors.append({"database":str(root_path),"error":f"PhonePe deep parse failed: {str(exc)[:300]}"})
    try:
        biome_rows, biome_meta = scan_biome_files(files, root_path, output_dir)
        specialized_rows.extend(biome_rows)
    except Exception as exc:
        biome_meta={"error":str(exc)[:500]}
        errors.append({"database":str(root_path),"error":f"Biome scan failed: {str(exc)[:300]}"})
    try:
        chinese_app_rows, chinese_app_meta = scan_chinese_mobile_apps(files, root_path)
        specialized_rows.extend(chinese_app_rows)
    except Exception as exc:
        chinese_app_meta={"error":str(exc)[:500]}
        errors.append({"database":str(root_path),"error":f"Chinese app scan failed: {str(exc)[:300]}"})
    try:
        paytm_rows, paytm_meta = scan_paytm_root(root_path)
        specialized_rows.extend(paytm_rows)
    except Exception as exc:
        paytm_meta={"error":str(exc)[:500]}
        errors.append({"database":str(root_path),"error":f"Paytm parse failed: {str(exc)[:300]}"})
    try:
        media_cache_rows, media_cache_meta = run_mobile_media_cache_recovery(root_path, output_dir, files)
        specialized_rows.extend(media_cache_rows)
    except Exception as exc:
        media_cache_meta={"error":str(exc)[:500]}
        errors.append({"database":str(root_path),"error":f"mobile media cache recovery failed: {str(exc)[:300]}"})
    specialized_rows.extend(scan_ios_restrictions_material(output_dir))
    specialized_rows.extend(scan_ios_diagnostic_files(files, root_path))
    specialized_rows.extend(scan_ios_hang_logs(files, root_path, output_dir))
    specialized_rows.extend(parse_session_extension_cache(files, root_path))
    specialized_rows.extend(parse_hawk2_files(files, root_path))
    specialized_rows.extend(scan_amarok_hidden_files(files, root_path, output_dir))
    specialized_rows.extend(scan_vault_media_files(files, root_path, output_dir))
    specialized_rows.extend(scan_wechat_voice_files(files, root_path, output_dir))
    specialized_rows.extend(scan_mobile_opus_files(files, root_path, output_dir))
    specialized_rows.extend(scan_wechat_dat_files(files, root_path, output_dir))
    specialized_rows.extend(scan_wechat_unencrypted_media(files, root_path, output_dir))
    specialized_rows.extend(scan_wechat4_dat_files(files, root_path, output_dir))
    specialized_rows.extend(scan_wechat4_file_video_files(files, root_path, output_dir))
    specialized_rows.extend(scan_shared_prefs_files(files, root_path))
    specialized_rows.extend(scan_qq_media_files(files, root_path, output_dir))
    specialized_rows.extend(scan_popular_sqlcipher_recovery(files, root_path, output_dir))
    specialized_rows.extend(scan_douyin_aweme_ids(files, root_path))
    specialized_rows.extend(scan_android_lock_files(files, root_path))
    specialized_rows.extend(scan_android_bugreports(files, root_path, output_dir))
    specialized_rows.extend(scan_safari_root(root_path, output_dir=output_dir))
    specialized_rows.extend(scan_chromium_bookmarks(root_path))
    if scan_browser_extensions is not None:
        try:
            specialized_rows.extend(scan_browser_extensions(root_path, output_dir))
        except Exception as exc:
            errors.append({"database": str(root_path), "error": f"mobile browser extension scan failed: {exc}"[:500]})
    if scan_browser_caches is not None:
        try:
            specialized_rows.extend(scan_browser_caches(root_path, output_dir))
        except Exception as exc:
            errors.append({"database": str(root_path), "error": f"mobile browser cache scan failed: {exc}"[:500]})
    for mmkv_path in iter_mmkv_candidates(files, root_path):
        try:
            relative_mmkv = mmkv_path.name if root_path.is_file() else mmkv_path.relative_to(root_path).as_posix()
        except Exception:
            relative_mmkv = mmkv_path.name
        mmkv_rows, mmkv_meta = parse_mmkv_file(mmkv_path, relative_mmkv)
        specialized_rows.extend(mmkv_rows)
        if mmkv_meta.get("parse_error") and not mmkv_meta.get("entries"):
            errors.append({"database": relative_mmkv, "error": f"mmkv parse incomplete: {mmkv_meta.get('parse_error')}"[:500]})
    wechat_material = extract_wechat_key_material(files, root_path)
    specialized_rows.extend({key:value for key,value in dict(candidate).items() if not key.startswith("_derived_key")} for candidate in (wechat_material.get("candidates") or []))
    specialized_rows.extend(decrypt_wechat_databases(files, root_path, output_dir, wechat_material.get("candidates") or [], db_rows, record_rows, carved_rows))
    specialized_rows.extend(decrypt_whatsapp_crypt_databases(files, root_path, output_dir, db_rows, record_rows, carved_rows))
    whatsapp_media_correlation=correlate_whatsapp_media(specialized_rows,output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    write_jsonl(output_dir / "mobile_db_tables.jsonl", db_rows)
    write_jsonl(output_dir / "mobile_app_records.jsonl", record_rows)
    write_jsonl(output_dir / "mobile_carved_text.jsonl", carved_rows)
    ios_manifest_rows = [row for row in specialized_rows if row.get("record_type") == "ios_backup_manifest_file"]
    ios_backup_exports = export_ios_backup_file_map(ios_manifest_rows, output_dir) if ios_manifest_rows else {}
    specialized_rows.extend(parse_mobile_analytics_events(carved_rows))
    specialized_rows.extend(correlate_x_signal_transitions(specialized_rows))
    classic_wechat_media_correlation=correlate_classic_wechat_media(specialized_rows,output_dir)
    modern_im_index=build_modern_im_conversation_index(specialized_rows,output_dir)
    wechat4_media_correlation=correlate_wechat4_media(specialized_rows,output_dir)
    write_jsonl(output_dir / "mobile_app_specialized.jsonl", specialized_rows)
    handoff = write_mobile_analyst_handoff(output_dir, root_path, files, db_rows, record_rows, carved_rows, specialized_rows)
    summary = {"status": "completed", "databases": scanned, "tables": len(db_rows), "semantic_records": len(record_rows), "carved_text": len(carved_rows), "specialized_records": len(specialized_rows), "errors": len(errors), "wechat_key_candidates": len(wechat_material.get("candidates") or []), "wechat_scanned_files": wechat_material.get("scanned_files", 0), "analyst_handoff": handoff, "ios_backup_file_map": ios_backup_exports.get("csv", ""), "ios_backup_handoff": ios_backup_exports.get("handoff", ""), "biome": biome_meta, "chinese_apps": chinese_app_meta, "phonepe_deep_parse": phonepe_meta, "paytm_parse": paytm_meta, "mobile_media_cache": media_cache_meta, "embedded_media_databases_scanned": embedded_media_db_count, "keyed_archive_files_scanned": keyed_archive_files_scanned, "wechat4_media_correlation": wechat4_media_correlation,"modern_im_index": modern_im_index,"classic_wechat_media_correlation": classic_wechat_media_correlation,"whatsapp_media_correlation": whatsapp_media_correlation}
    (output_dir / "summary.json").write_text(json.dumps({**summary, "error_rows": errors[:100]}, ensure_ascii=False, indent=2), encoding="utf-8")
    return summary


def run_mobile_app_scan(case_path: str, evidence_id: int, timeout: int = 1200) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    evidence_path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "mobile:app_scan", evidence_id)
    output_dir = Path(case_path).expanduser().resolve() / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=20, message="扫描移动应用 SQLite/业务表")
    try:
        summary = scan_mobile_root(evidence_path, output_dir)
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="移动应用扫描失败", error=str(exc)[-2000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-2000:]}
    artifacts = []
    total_rows = 0
    for filename, artifact_type, name in [("mobile_db_tables.jsonl", "mobile_db_tables", "Mobile Database Tables"), ("mobile_app_records.jsonl", "mobile_app_records", "Mobile App Records"), ("mobile_carved_text.jsonl", "mobile_carved_text", "Mobile Carved Compressed Text"), ("mobile_app_specialized.jsonl", "mobile_app_specialized", "Mobile App Specialized Records")]:
        table_path = output_dir / filename
        with table_path.open("r", encoding="utf-8", errors="replace") as handle:
            row_count = sum(1 for line in handle if line.strip())
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (case_id, evidence_id, job_id, artifact_type, "mobile-app-scan", name, row_count, str(table_path), utc_now(), json.dumps({"source_table": str(table_path)}, ensure_ascii=False)),
        )
        artifacts.append({"artifact_id": int(cur.lastrowid), "name": name, "row_count": row_count})
        total_rows += row_count
    conn.commit()
    result = {"output_dir": str(output_dir), "summary": summary, "artifact_count": len(artifacts), "total_rows": total_rows, "artifacts": artifacts}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{summary.get('databases', 0)} 个数据库，{summary.get('semantic_records', 0)} 行语义记录", result=result)
    audit(conn, "mobile.app_scan", {"job_id": job_id, "databases": summary.get("databases", 0), "rows": total_rows})
    return {"job_id": job_id, "status": "completed", **result}

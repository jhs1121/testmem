from __future__ import annotations

import sqlite3
import hashlib
import re
import urllib.parse
from pathlib import Path
from typing import Any


def readonly(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect("file:" + urllib.parse.quote(str(path), safe="/") + "?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def iso_ms(value: Any) -> str:
    from datetime import datetime, timezone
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


def columns(conn: sqlite3.Connection, table: str) -> list[str]:
    try:
        return [str(row[1]) for row in conn.execute(f'PRAGMA table_info("{table}")')]
    except Exception:
        return []


def parse_mmssms_database(path: Path, source: str, output_dir: Path | None = None, max_rows: int = 10000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        conn = readonly(path)
    except Exception:
        return rows
    try:
        tables = {str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "sms" in tables:
            cols = columns(conn, "sms")
            select = ",".join(f'"{column}"' for column in cols)
            for item in conn.execute(f"SELECT {select} FROM sms ORDER BY date LIMIT ?", (max_rows,)):
                row = dict(item)
                sms_type = row.get("type")
                rows.append({
                    "record_type": "android_sms_message",
                    "database": source,
                    "row_id": row.get("_id"),
                    "thread_id": row.get("thread_id"),
                    "address": row.get("address") or "",
                    "person": row.get("person") or "",
                    "timestamp": row.get("date"),
                    "timestamp_utc": iso_ms(row.get("date")),
                    "sent_timestamp_utc": iso_ms(row.get("date_sent")),
                    "direction": {1: "incoming", 2: "outgoing", 3: "draft", 4: "outbox", 5: "failed", 6: "queued"}.get(sms_type, str(sms_type or "")),
                    "read": bool(row.get("read")),
                    "status": row.get("status"),
                    "subject": row.get("subject") or "",
                    "body": row.get("body") or "",
                    "service_center": row.get("service_center") or "",
                    "creator": row.get("creator") or "",
                    "raw_subset": {key: row.get(key) for key in ["_id", "thread_id", "address", "person", "date", "date_sent", "type", "read", "status", "subject", "body", "service_center", "creator", "sub_id"] if key in row},
                    "manual_next_step": "Android SMS provider row. Validate direction/type, date versus date_sent and thread recipient mapping; deleted messages may still appear in SQLite freelist/WAL carving rather than this live table.",
                })
        mms_addresses: dict[int, list[dict[str, Any]]] = {}
        if "addr" in tables:
            try:
                addr_cols = columns(conn, "addr")
                addr_select = ",".join(f'"{column}"' for column in addr_cols)
                for item in conn.execute(f"SELECT {addr_select} FROM addr LIMIT ?", (max_rows,)):
                    row = dict(item)
                    msg_id = int(row.get("msg_id") or row.get("pdu_id") or 0)
                    mms_addresses.setdefault(msg_id, []).append(row)
            except Exception:
                pass
        if "part" in tables and "pdu" in tables:
            try:
                part_cols = columns(conn, "part")
                part_select = ",".join(f'"{column}"' for column in part_cols)
                export_root = (output_dir or path.parent) / "android_mms_parts"
                for item in conn.execute(f"SELECT {part_select} FROM part LIMIT ?", (max_rows,)):
                    row = dict(item)
                    blob = row.get("data") or row.get("_data") or b""
                    if isinstance(blob, memoryview):
                        blob = blob.tobytes()
                    if not isinstance(blob, (bytes, bytearray)):
                        blob = b""
                    blob = bytes(blob)
                    text_value = str(row.get("text") or "")
                    if blob and output_dir is not None:
                        export_root.mkdir(parents=True, exist_ok=True)
                        safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", str(row.get("name") or row.get("filename") or row.get("ct") or "part"))[:100]
                        target = export_root / f"mms_{row.get('mid')}_{row.get('_id')}_{safe_name}"
                        target.write_bytes(blob)
                        export_path = str(target)
                    else:
                        export_path = ""
                    rows.append({
                        "record_type": "android_mms_part",
                        "database": source,
                        "message_id": row.get("mid"),
                        "part_id": row.get("_id"),
                        "sequence": row.get("seq"),
                        "content_type": row.get("ct") or "",
                        "name": row.get("name") or row.get("filename") or "",
                        "text": text_value[:4000],
                        "bytes": len(blob),
                        "sha256": hashlib.sha256(blob).hexdigest() if blob else "",
                        "export_path": export_path,
                        "raw_subset": {key: row.get(key) for key in list(row.keys())[:30] if key != "data"},
                        "manual_next_step": "MMS part row. Binary parts are exported with hash/name/content type for manual review; smil/text parts often describe ordering and captions, while binary image/video/audio parts require external validation.",
                    })
            except Exception:
                pass
        if "pdu" in tables:
            cols = columns(conn, "pdu")
            select = ",".join(f'"{column}"' for column in cols)
            for item in conn.execute(f"SELECT {select} FROM pdu ORDER BY date LIMIT ?", (max_rows,)):
                row = dict(item)
                rows.append({
                    "record_type": "android_mms_pdu",
                    "database": source,
                    "row_id": row.get("_id"),
                    "thread_id": row.get("thread_id"),
                    "timestamp": row.get("date"),
                    "timestamp_utc": iso_ms(row.get("date") * 1000 if isinstance(row.get("date"), int) and row.get("date") < 10_000_000_000 else row.get("date")),
                    "message_type": row.get("m_type") or row.get("msg_box") or "",
                    "subject": row.get("sub") or "",
                    "content_type": row.get("ct_t") or "",
                    "raw_subset": {key: row.get(key) for key in list(row.keys())[:40]},
                    "sender": next((str(addr.get("address") or "") for addr in mms_addresses.get(int(row.get("_id") or 0), []) if int(addr.get("type") or 0) == 137), ""),
                    "recipients": [str(addr.get("address") or "") for addr in mms_addresses.get(int(row.get("_id") or 0), []) if int(addr.get("type") or 0) in {151, 129, 130}],
                    "address_rows": mms_addresses.get(int(row.get("_id") or 0), [])[:20],
                    "manual_next_step": "MMS PDU metadata row. sender/recipients are reconstructed from addr rows when present; use row_id/thread_id as join keys and inspect exported android_mms_part artifacts for media/manual validation.",
                })
    except Exception:
        return rows
    finally:
        conn.close()
    return rows


def parse_contacts_database(path: Path, source: str, max_rows: int = 10000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        conn = readonly(path)
    except Exception:
        return rows
    try:
        tables = {str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        mimetypes: dict[int, str] = {}
        if "mimetypes" in tables:
            try:
                mimetypes = {int(row["_id"]): str(row["mimetype"]) for row in conn.execute("SELECT _id,mimetype FROM mimetypes")}
            except Exception:
                pass
        if {"raw_contacts", "data"} <= tables:
            data_cols = columns(conn, "data")
            raw_cols = columns(conn, "raw_contacts")
            wanted_data = [column for column in ["_id", "raw_contact_id", "mimetype_id", "data1", "data2", "data3", "data4", "data5", "data15"] if column in data_cols]
            wanted_raw = [column for column in ["display_name", "deleted", "contact_id", "account_id", "times_contacted", "last_time_contacted", "starred"] if column in raw_cols]
            data_select = ",".join(("d._id AS data_id" if column == "_id" else f"d.{column}") for column in wanted_data)
            raw_select = ",".join(f"r.{column}" for column in wanted_raw)
            query = f"SELECT {data_select},{raw_select} FROM data d LEFT JOIN raw_contacts r ON r._id=d.raw_contact_id LIMIT ?"
            for item in conn.execute(query, (max_rows,)):
                row = dict(item)
                mimetype = mimetypes.get(int(row.get("mimetype_id") or 0), str(row.get("mimetype_id") or ""))
                kind = "other"
                if "phone" in mimetype:
                    kind = "phone"
                elif "email" in mimetype:
                    kind = "email"
                elif "name" in mimetype:
                    kind = "name"
                elif "im" in mimetype or "chat" in mimetype:
                    kind = "instant-message"
                rows.append({
                    "record_type": "android_contact_data",
                    "database": source,
                    "data_id": row.get("data_id"),
                    "raw_contact_id": row.get("raw_contact_id"),
                    "contact_id": row.get("contact_id"),
                    "kind": kind,
                    "mimetype": mimetype,
                    "display_name": row.get("display_name") or "",
                    "value": row.get("data1") or "",
                    "data2": row.get("data2") or "",
                    "data3": row.get("data3") or "",
                    "deleted": bool(row.get("deleted")),
                    "starred": bool(row.get("starred")),
                    "times_contacted": row.get("times_contacted"),
                    "last_time_contacted_utc": iso_ms(row.get("last_time_contacted")),
                    "raw_subset": {key: row.get(key) for key in row.keys()},
                    "manual_next_step": "Android ContactsProvider data row joined to raw_contacts. data1 meaning depends on mimetype; validate deleted flag and account ownership before treating rows as active contacts.",
                })
        if "calls" in tables:
            cols = columns(conn, "calls")
            select = ",".join(f'"{column}"' for column in cols)
            for item in conn.execute(f"SELECT {select} FROM calls ORDER BY date LIMIT ?", (max_rows,)):
                row = dict(item)
                rows.append({
                    "record_type": "android_call_log",
                    "database": source,
                    "row_id": row.get("_id"),
                    "number": row.get("number") or row.get("formatted_number") or "",
                    "name": row.get("name") or "",
                    "timestamp": row.get("date"),
                    "timestamp_utc": iso_ms(row.get("date")),
                    "duration_seconds": row.get("duration"),
                    "call_type": {1: "incoming", 2: "outgoing", 3: "missed", 4: "voicemail", 5: "rejected", 6: "blocked"}.get(row.get("type"), str(row.get("type") or "")),
                    "presentation": row.get("presentation"),
                    "is_read": bool(row.get("is_read")),
                    "geocoded_location": row.get("geocoded_location") or "",
                    "raw_subset": {key: row.get(key) for key in ["_id", "number", "formatted_number", "name", "date", "duration", "type", "presentation", "is_read", "geocoded_location", "subscription_id"] if key in row},
                    "manual_next_step": "Android call log row. Validate missed/rejected/incoming type codes and duration independently; call log retention can be short and deletion may require SQLite carving.",
                })
    except Exception:
        return rows
    finally:
        conn.close()
    return rows


def parse_android_downloads_database(path: Path, source: str, max_rows: int = 10000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        conn = readonly(path)
    except Exception:
        return rows
    try:
        tables = {str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "downloads" not in tables:
            return rows
        cols = columns(conn, "downloads")
        select = ",".join(f'"{column}"' for column in cols)
        order = "lastmod" if "lastmod" in cols else "_id"
        for item in conn.execute(f"SELECT {select} FROM downloads ORDER BY {order} LIMIT ?", (max_rows,)):
            row = dict(item)
            rows.append({
                "record_type": "android_download",
                "database": source,
                "row_id": row.get("_id"),
                "url": row.get("uri") or row.get("url") or "",
                "title": row.get("title") or row.get("filename") or row.get("notificationTitle") or "",
                "description": row.get("description") or row.get("notificationDescription") or "",
                "local_uri": row.get("local_uri") or row.get("mediaprovider_uri") or row.get("localUri") or "",
                "media_type": row.get("media_type") or row.get("mimetype") or "",
                "status": row.get("status") if row.get("status") is not None else row.get("enabled"),
                "bytes_so_far": row.get("current_bytes"),
                "total_bytes": row.get("total_bytes") if row.get("total_bytes") is not None else row.get("sizeBytes"),
                "sha1": row.get("sha1") or "",
                "last_modified_utc": iso_ms(row.get("lastmod")),
                "deleted": bool(row.get("deleted")),
                "destination": row.get("destination"),
                "notification_package": row.get("notificationpackage") or row.get("notificationextras") or "",
                "raw_subset": {key: row.get(key) for key in list(row.keys())[:40]},
                "manual_next_step": "Android DownloadProvider/GMS download row. Column names vary by provider: validate status/enabled, destination/local_uri and byte counts; sha1 is preserved when available and deleted rows may persist in SQLite carving.",
            })
    except Exception:
        return rows
    finally:
        conn.close()
    return rows


def parse_android_telephony_database(path: Path, source: str, output_dir: Path | None = None) -> list[dict[str, Any]]:
    name = path.name.lower()
    if name in {"mmssms.db", "sms.db", "mms.db"} or "telephony" in source.lower():
        return parse_mmssms_database(path, source, output_dir)
    if name in {"downloads.db", "download.db"} or "downloads" in source.lower():
        return parse_android_downloads_database(path, source)
    if name in {"contacts2.db", "contacts.db", "calllog.db"} or "contacts" in source.lower():
        return parse_contacts_database(path, source)
    return []

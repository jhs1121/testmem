from __future__ import annotations

import sqlite3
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
    if number > 10_000_000_000:
        number /= 1000
    try:
        return datetime.fromtimestamp(number, tz=timezone.utc).isoformat()
    except (OSError, OverflowError, ValueError):
        return ""


def table_columns(conn: sqlite3.Connection, table: str) -> list[str]:
    try:
        return [str(row[1]) for row in conn.execute(f'PRAGMA table_info("{table}")')]
    except Exception:
        return []


def pick(row: dict[str, Any], *names: str) -> Any:
    lowered = {str(key).lower(): key for key in row}
    for name in names:
        key = lowered.get(name.lower())
        if key is not None and row.get(key) not in {None, ""}:
            return row.get(key)
    return ""


def parse_android_email_provider(path: Path, source: str, max_rows: int = 10000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        conn = readonly(path)
    except Exception:
        return rows
    try:
        tables = {str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        table_lookup = {table.lower(): table for table in tables}
        account_table = table_lookup.get("account") or table_lookup.get("accounts")
        if account_table:
            cols = table_columns(conn, account_table)
            select = ",".join(f'"{column}"' for column in cols)
            for item in conn.execute(f"SELECT {select} FROM \"{account_table}\" LIMIT ?", (max_rows,)):
                row = dict(item)
                rows.append({
                    "record_type": "android_email_account",
                    "database": source,
                    "row_id": pick(row, "_id", "id"),
                    "email_address": pick(row, "emailAddress", "email", "name", "accountName"),
                    "display_name": pick(row, "displayName", "senderName", "name"),
                    "account_uuid": pick(row, "uuid", "accountUuid"),
                    "sync_enabled": pick(row, "syncEnabled", "sync_enabled"),
                    "raw_subset": {key: row.get(key) for key in list(row.keys())[:40]},
                    "manual_next_step": "Legacy Android EmailProvider account row. Schema varies by Android/OEM generation; validate account id against Message.accountKey before attribution.",
                })
        message_table = table_lookup.get("message") or table_lookup.get("messages")
        if message_table:
            cols = table_columns(conn, message_table)
            select = ",".join(f'"{column}"' for column in cols)
            order_column = "timeStamp" if "timeStamp" in cols else "timestamp" if "timestamp" in cols else "_id"
            for item in conn.execute(f"SELECT {select} FROM \"{message_table}\" ORDER BY \"{order_column}\" LIMIT ?", (max_rows,)):
                row = dict(item)
                rows.append({
                    "record_type": "android_email_message",
                    "database": source,
                    "row_id": pick(row, "_id", "id"),
                    "account_key": pick(row, "accountKey", "account_key", "account"),
                    "mailbox_key": pick(row, "mailboxKey", "mailbox_key"),
                    "timestamp": pick(row, "timeStamp", "timestamp", "date"),
                    "timestamp_utc": iso_ms(pick(row, "timeStamp", "timestamp", "date")),
                    "subject": pick(row, "subject", "title"),
                    "sender": pick(row, "fromList", "from_list", "sender", "from"),
                    "recipients": pick(row, "toList", "to_list", "recipients", "to"),
                    "cc": pick(row, "ccList", "cc_list", "cc"),
                    "snippet": pick(row, "snippet", "preview"),
                    "flag_read": pick(row, "flagRead", "read"),
                    "flag_attachment": pick(row, "flagAttachment", "has_attachment"),
                    "server_id": pick(row, "serverId", "server_id"),
                    "raw_subset": {key: row.get(key) for key in list(row.keys())[:50]},
                    "manual_next_step": "Legacy Android EmailProvider message row. Body content often lives in EmailProviderBody.db keyed by messageKey/_id; use row_id/account_key/mailbox_key for manual join validation.",
                })
        body_table = table_lookup.get("body") or table_lookup.get("bodies")
        if body_table:
            cols = table_columns(conn, body_table)
            select = ",".join(f'"{column}"' for column in cols)
            for item in conn.execute(f"SELECT {select} FROM \"{body_table}\" LIMIT ?", (max_rows,)):
                row = dict(item)
                rows.append({
                    "record_type": "android_email_body",
                    "database": source,
                    "row_id": pick(row, "_id", "id"),
                    "message_key": pick(row, "messageKey", "message_key", "message_id"),
                    "text_content": pick(row, "textContent", "text_content", "text", "body")[:12000] if isinstance(pick(row, "textContent", "text_content", "text", "body"), str) else str(pick(row, "textContent", "text_content", "text", "body") or "")[:12000],
                    "html_length": len(str(pick(row, "htmlContent", "html_content", "html") or "")),
                    "raw_subset": {key: (str(row.get(key))[:500] if isinstance(row.get(key), str) else row.get(key)) for key in list(row.keys())[:40]},
                    "manual_next_step": "Email body row exported with messageKey for manual join to EmailProvider message rows. HTML body is length-inventoried rather than flattened when large; inspect source database for exact markup.",
                })
        attachment_table = table_lookup.get("attachment") or table_lookup.get("attachments")
        if attachment_table:
            cols = table_columns(conn, attachment_table)
            select = ",".join(f'"{column}"' for column in cols)
            for item in conn.execute(f"SELECT {select} FROM \"{attachment_table}\" LIMIT ?", (max_rows,)):
                row = dict(item)
                rows.append({
                    "record_type": "android_email_attachment",
                    "database": source,
                    "row_id": pick(row, "_id", "id"),
                    "message_key": pick(row, "messageKey", "message_key", "message_id"),
                    "file_name": pick(row, "fileName", "filename", "name"),
                    "mime_type": pick(row, "mimeType", "contentType", "type"),
                    "size_bytes": pick(row, "size", "sizeBytes"),
                    "content_uri": pick(row, "contentUri", "content_uri", "location"),
                    "raw_subset": {key: row.get(key) for key in list(row.keys())[:40]},
                    "manual_next_step": "Email attachment metadata. Use contentUri/message_key/file hash in the original evidence to recover bytes; do not assume the attachment file still exists.",
                })
    except Exception:
        return rows
    finally:
        conn.close()
    return rows

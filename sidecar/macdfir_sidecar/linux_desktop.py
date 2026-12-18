from __future__ import annotations

import json
import re
import sqlite3
from email import policy
from email.parser import BytesParser
from pathlib import Path
from typing import Any

from .mobile_apps import scan_sqlite_database

DESKTOP_SUFFIXES = {".db", ".sqlite", ".sqlite3", ".eml", ".yaml", ".yml", ".json", ".ini", ".conf"}
AI_KEYWORDS = ("apikey", "api_key", "api-key", "provider", "model", "openrouter", "openai", "deepseek", "minimax", "sk-")
PROXY_KEYWORDS = ("mixed-port", "socks-port", "port", "proxies", "proxy-groups", "external-controller")


def is_desktop_linux_candidate(relative: str) -> bool:
    lowered = ("/" + relative.strip("/")).lower()
    suffix = Path(lowered).suffix
    if suffix not in DESKTOP_SUFFIXES:
        return False
    return any(token in lowered for token in ["/home/", "/root/.", "/.config/", "/.local/share/", "/.deepinwine/", "/foxmail", "/clash", "/deepin", "/uos"])


def parse_email_file(path: Path, source: str) -> list[dict[str, Any]]:
    try:
        message = BytesParser(policy=policy.default).parsebytes(path.read_bytes())
    except Exception as exc:
        return [{"record_type": "linux_email_parse_error", "source_file": source, "error": str(exc)[:300]}]
    subject = str(message.get("Subject", ""))
    return [{
        "record_type": "linux_email_message",
        "source_file": source,
        "from": str(message.get("From", "")),
        "to": str(message.get("To", "")),
        "cc": str(message.get("Cc", "")),
        "subject": subject,
        "date": str(message.get("Date", "")),
        "message_id": str(message.get("Message-ID", "")),
        "attachments": [part.get_filename() for part in message.iter_attachments()],
        "phishing_hint": any(token in subject.lower() for token in ["phish", "钓鱼", "verify", "urgent", "紧急", "账户"]),
        "manual_next_step": "EML headers are parsed directly. Open/export the original message for body/attachment analysis; correlate sender and date with browser/download artifacts.",
    }]


def parse_proxy_config(path: Path, source: str) -> list[dict[str, Any]]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")[:2 * 1024 * 1024]
    except Exception:
        return []
    lowered_path = source.lower()
    if not any(token in lowered_path for token in ["clash", "v2ray", "sing-box", "verge", "proxy"]):
        return []
    rows = []
    for line_number, line in enumerate(text.splitlines(), 1):
        match = re.match(r"^\s*(mixed-port|socks-port|port|external-controller)\s*[:=]\s*['\"]?([^'\"\s#]+)", line, re.I)
        if match:
            key, value = match.groups()
            rows.append({
                "record_type": "linux_proxy_config",
                "source_file": source,
                "line_number": line_number,
                "key": key.lower(),
                "value": value,
                "raw": line.strip()[:500],
                "manual_next_step": "Proxy listener directive recovered. For Clash/Clash Verge, mixed-port serves HTTP+SOCKS; validate process/runtime state separately because config presence does not prove it was running.",
            })
    return rows


def sqlite_semantic_rows(path: Path, source: str, max_rows: int = 100) -> list[dict[str, Any]]:
    db_rows: list[dict[str, Any]] = []
    record_rows: list[dict[str, Any]] = []
    try:
        scan_sqlite_database(path, source, db_rows, record_rows, carved_rows=None, max_rows=max_rows)
    except Exception as exc:
        return [{"record_type": "linux_desktop_sqlite_error", "source_file": source, "error": str(exc)[:300]}]
    rows: list[dict[str, Any]] = []
    for table in db_rows[:200]:
        rows.append({
            "record_type": "linux_desktop_sqlite_table",
            "source_file": source,
            "table": table.get("table"),
            "row_count": table.get("row_count"),
            "columns": table.get("columns"),
            "category": table.get("category"),
            "manual_next_step": "SQLite schema/columns recovered from a Linux desktop application database. Inspect row records and search key/value tables before concluding that an API key or account value is absent.",
        })
    if not record_rows:
        try:
            conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
            conn.row_factory = sqlite3.Row
            try:
                for table in db_rows[:100]:
                    name = str(table.get("table") or "")
                    if not name or int(table.get("row_count") or 0) > 1000:
                        continue
                    quoted = '"' + name.replace('"', '""') + '"'
                    for row_index, item in enumerate(conn.execute(f"SELECT * FROM {quoted} LIMIT 100"), 1):
                        values = {key: item[key] for key in item.keys()}
                        record_rows.append({"database": source, "table": name, "row_index": row_index, "category": table.get("category", "application_record"), "interesting_values": values, "decoded_blobs": {}, "row": values})
            finally:
                conn.close()
        except Exception:
            pass
    ai_hits = []
    for record in record_rows[:1000]:
        interesting = record.get("interesting_values") if isinstance(record.get("interesting_values"), dict) else {}
        row = record.get("row") if isinstance(record.get("row"), dict) else {}
        combined = {**row, **interesting}
        text = json.dumps(combined, ensure_ascii=False, default=str)[:10000]
        lowered = text.lower()
        is_ai = any(keyword in lowered for keyword in AI_KEYWORDS) or any(keyword in source.lower() for keyword in ["deepin-ai", "uos-ai", "ai-plugin"])
        output = {
            "record_type": "linux_desktop_sqlite_record",
            "source_file": source,
            "table": record.get("table"),
            "row_index": record.get("row_index"),
            "category": record.get("category"),
            "interesting_values": interesting,
            "decoded_blobs": record.get("decoded_blobs"),
            "ai_config_hint": is_ai,
            "manual_next_step": "Application SQLite row. Review full row JSON in the artifact table; apiKey/provider/model values may use nested key/value tables or blobs and should be validated against application version.",
        }
        if is_ai:
            ai_hits.append(output)
        rows.append(output)
    if ai_hits:
        rows.insert(0, {
            "record_type": "linux_ai_config_summary",
            "source_file": source,
            "ai_related_rows": len(ai_hits),
            "manual_next_step": "AI-related desktop database rows found. Distinguish provider/type (OpenRouter/OpenAI/DeepSeek) from concrete model id; extract apiKey only from the controlled case workspace and do not expose it in reports unnecessarily.",
        })
    return rows[:1200]


def parse_desktop_file(path: Path, source: str) -> list[dict[str, Any]]:
    suffix = path.suffix.lower()
    if suffix in {".db", ".sqlite", ".sqlite3"}:
        return sqlite_semantic_rows(path, source)
    if suffix == ".eml":
        return parse_email_file(path, source)
    return parse_proxy_config(path, source)

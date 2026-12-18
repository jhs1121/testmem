from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .ios_telephony import readonly


def mixed_time(value: Any) -> str:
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
    except (OverflowError, OSError, ValueError):
        return ""


def parse_android_notification_database(path: Path, source: str, max_rows: int = 20000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        conn = readonly(path)
    except Exception:
        return rows
    try:
        table_names = [str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        for table in table_names:
            if table.startswith("sqlite_"):
                continue
            cols = {str(row[1]).lower(): str(row[1]) for row in conn.execute(f'PRAGMA table_info("{table}")')}
            if not cols:
                continue
            interesting = [name for name in ["package","package_name","pkg","app_name","title","text","content","message","posttime","post_time","posted_time","time","timestamp","when","key","tag","channel_id","notification_id","user_id","deleted","seen"] if name in cols]
            if not any(name in cols for name in ["package","package_name","pkg"]) or not any(name in cols for name in ["title","text","content","message","posttime","post_time","posted_time","time","timestamp","when"]):
                continue
            selected = [cols[name] for name in interesting]
            try:
                for rec in conn.execute("SELECT " + ",".join(chr(34)+col+chr(34) for col in selected) + f' FROM "{table}" LIMIT ?', (max_rows,)):
                    item = {str(k).lower(): v for k, v in dict(rec).items()}
                    package = item.get("package") or item.get("package_name") or item.get("pkg") or ""
                    title = item.get("title") or ""
                    text = item.get("text") or item.get("content") or item.get("message") or ""
                    timestamp = item.get("posttime") or item.get("post_time") or item.get("posted_time") or item.get("timestamp") or item.get("time") or item.get("when")
                    rows.append({
                        "record_type": "android_notification_event",
                        "database": source,
                        "table": table,
                        "package": package,
                        "app_name": item.get("app_name") or "",
                        "title": str(title)[:2000],
                        "text": str(text)[:4000],
                        "timestamp_utc": mixed_time(timestamp),
                        "raw_timestamp": timestamp,
                        "key": item.get("key") or "",
                        "tag": item.get("tag") or "",
                        "channel_id": item.get("channel_id") or "",
                        "notification_id": item.get("notification_id") or "",
                        "user_id": item.get("user_id") or "",
                        "deleted": item.get("deleted") or "",
                        "seen": item.get("seen") or "",
                        "answer_candidate": str(text or title)[:4000],
                        "manual_next_step": "Android notification database row. Table/column names and epoch units vary by Android/vendor implementation; raw_timestamp and table name are preserved and title/text must be validated against notification policy/access captures before attribution.",
                    })
            except Exception:
                continue
    except Exception:
        return rows
    finally:
        conn.close()
    return rows

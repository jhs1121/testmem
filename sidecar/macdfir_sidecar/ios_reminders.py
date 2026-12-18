from __future__ import annotations

from pathlib import Path
from typing import Any

from .ios_telephony import apple_time, readonly


def parse_ios_reminders_database(path: Path, source: str, max_rows: int = 10000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        conn = readonly(path)
    except Exception:
        return rows
    try:
        tables = {str(row[0]).lower(): str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        table = tables.get("zremcdreminder") or tables.get("reminders") or tables.get("reminder")
        if not table:
            return rows
        def cols(table_name: str) -> dict[str, str]:
            return {str(row[1]).lower(): str(row[1]) for row in conn.execute(f'PRAGMA table_info("{table_name}")')}
        reminder_cols = cols(table)
        list_titles: dict[Any, str] = {}
        list_table = tables.get("zremcdlist") or tables.get("lists") or tables.get("list")
        if list_table:
            list_cols = cols(list_table)
            id_col = list_cols.get("z_pk") or list_cols.get("rowid") or list_cols.get("id")
            title_col = list_cols.get("ztitle") or list_cols.get("title") or list_cols.get("name")
            if id_col and title_col:
                try:
                    for ident,title in conn.execute(f'SELECT "{id_col}","{title_col}" FROM "{list_table}"'):
                        list_titles[ident]=str(title or "")
                except Exception:pass
        wanted=["z_pk","rowid","id","ztitle","title","znotes","notes","zduedate","duedate","zcompletiondate","completiondate","zcreationdate","creationdate","zcompleted","completed","zlist","list_id","zpriority","priority","zalladay","all_day"]
        selected=[reminder_cols[name] for name in wanted if name in reminder_cols]
        if not selected:return rows
        for rec in conn.execute("SELECT "+",".join(chr(34)+col+chr(34) for col in selected)+f' FROM "{table}" LIMIT ?',(max_rows,)):
            item={str(k).lower():v for k,v in dict(rec).items()}
            list_id=item.get("zlist") or item.get("list_id")
            title=item.get("ztitle") or item.get("title") or ""
            notes=item.get("znotes") or item.get("notes") or ""
            rows.append({
                "record_type":"ios_reminder",
                "database":source,
                "table":table,
                "reminder_id":item.get("z_pk") or item.get("rowid") or item.get("id"),
                "title":str(title)[:2000],
                "notes":str(notes)[:4000],
                "due_time_utc":apple_time(item.get("zduedate") or item.get("duedate")),
                "completion_time_utc":apple_time(item.get("zcompletiondate") or item.get("completiondate")),
                "creation_time_utc":apple_time(item.get("zcreationdate") or item.get("creationdate")),
                "completed":bool(item.get("zcompleted") or item.get("completed")) if (item.get("zcompleted") or item.get("completed")) not in {None,""} else "",
                "list_id":list_id or "",
                "list_title":list_titles.get(list_id,""),
                "priority":item.get("zpriority") or item.get("priority") or "",
                "answer_candidate":str(title or notes)[:1000],
                "manual_next_step":"iOS Reminders row reconstructed structurally. Schema names and completed/due semantics vary by iOS/CloudKit sync version; recurrence, attachments and shared-list membership are not expanded here.",
            })
    except Exception:
        return rows
    finally:
        conn.close()
    return rows

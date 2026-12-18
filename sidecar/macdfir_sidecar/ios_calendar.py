from __future__ import annotations

from pathlib import Path
from typing import Any

from .ios_telephony import apple_time, readonly


def parse_ios_calendar_database(path: Path, source: str, max_rows: int = 10000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        conn = readonly(path)
    except Exception:
        return rows
    try:
        tables = {str(row[0]).lower(): str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        item_table = tables.get("calendaritem") or tables.get("event") or tables.get("occurrencecache")
        if not item_table:
            return rows
        def cols(table: str) -> dict[str, str]:
            return {str(row[1]).lower(): str(row[1]) for row in conn.execute(f'PRAGMA table_info("{table}")')}
        item_cols = cols(item_table)
        calendar_titles: dict[Any, str] = {}
        calendar_table = tables.get("calendar")
        if calendar_table:
            cal_cols = cols(calendar_table)
            id_col = cal_cols.get("rowid") or cal_cols.get("z_pk") or cal_cols.get("id")
            title_col = cal_cols.get("title") or cal_cols.get("name")
            if id_col and title_col:
                try:
                    for ident,title in conn.execute(f'SELECT "{id_col}","{title_col}" FROM "{calendar_table}"'):
                        calendar_titles[ident]=str(title or "")
                except Exception:pass
        wanted=["rowid","z_pk","id","summary","title","description","location","start_date","end_date","start_tz","end_tz","all_day","unique_id","calendar_id","sequence","last_modified","creation_date"]
        selected=[item_cols[name] for name in wanted if name in item_cols]
        if not selected:return rows
        for rec in conn.execute("SELECT "+",".join(chr(34)+col+chr(34) for col in selected)+f' FROM "{item_table}" LIMIT ?',(max_rows,)):
            item={str(k).lower():v for k,v in dict(rec).items()}
            cal_id=item.get("calendar_id")
            rows.append({
                "record_type":"ios_calendar_event",
                "database":source,
                "table":item_table,
                "event_id":item.get("rowid") or item.get("z_pk") or item.get("id"),
                "summary":str(item.get("summary") or item.get("title") or "")[:2000],
                "description":str(item.get("description") or "")[:4000],
                "location":str(item.get("location") or "")[:1000],
                "start_time_utc":apple_time(item.get("start_date")),
                "end_time_utc":apple_time(item.get("end_date")),
                "start_timezone":item.get("start_tz") or "",
                "end_timezone":item.get("end_tz") or "",
                "all_day":bool(item.get("all_day")) if item.get("all_day") not in {None,""} else "",
                "unique_id":item.get("unique_id") or "",
                "calendar_id":cal_id or "",
                "calendar_title":calendar_titles.get(cal_id,""),
                "sequence":item.get("sequence") or "",
                "answer_candidate":str(item.get("summary") or item.get("title") or "")[:1000],
                "manual_next_step":"iOS Calendar event row reconstructed structurally. Table names and date semantics vary by iOS version; raw calendar/id/sequence values are preserved and recurrence expansion is not claimed.",
            })
    except Exception:
        return rows
    finally:
        conn.close()
    return rows

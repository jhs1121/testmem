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


def columns(conn: sqlite3.Connection, table: str) -> list[str]:
    try:
        return [str(row[1]) for row in conn.execute(f'PRAGMA table_info("{table}")')]
    except Exception:
        return []


def pick(row: dict[str, Any], *names: str) -> Any:
    lookup = {str(key).lower(): key for key in row}
    for name in names:
        key = lookup.get(name.lower())
        if key is not None and row.get(key) not in {None, ""}:
            return row.get(key)
    return ""


def parse_android_calendar_database(path: Path, source: str, max_rows: int = 10000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        conn = readonly(path)
    except Exception:
        return rows
    try:
        tables = {str(row[0]).lower(): str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        calendars_table = tables.get("calendars")
        if calendars_table:
            cols = columns(conn, calendars_table)
            select = ",".join(f'"{column}"' for column in cols)
            for item in conn.execute(f"SELECT {select} FROM \"{calendars_table}\" LIMIT ?", (max_rows,)):
                row = dict(item)
                rows.append({
                    "record_type": "android_calendar",
                    "database": source,
                    "row_id": pick(row, "_id", "id"),
                    "account_name": pick(row, "account_name", "accountName"),
                    "account_type": pick(row, "account_type", "accountType"),
                    "display_name": pick(row, "calendar_displayName", "displayName", "name"),
                    "owner_account": pick(row, "ownerAccount"),
                    "sync_events": pick(row, "sync_events"),
                    "calendar_color": pick(row, "calendar_color"),
                    "raw_subset": {key: row.get(key) for key in list(row.keys())[:40]},
                    "manual_next_step": "Android CalendarProvider calendar row. Use row_id as calendar_id join key for events and validate account/owner before attribution.",
                })
        events_table = tables.get("events")
        if events_table:
            cols = columns(conn, events_table)
            select = ",".join(f'"{column}"' for column in cols)
            order = "dtstart" if "dtstart" in cols else "_id"
            for item in conn.execute(f"SELECT {select} FROM \"{events_table}\" ORDER BY \"{order}\" LIMIT ?", (max_rows,)):
                row = dict(item)
                rows.append({
                    "record_type": "android_calendar_event",
                    "database": source,
                    "row_id": pick(row, "_id", "id"),
                    "calendar_id": pick(row, "calendar_id", "calendarId"),
                    "title": pick(row, "title", "eventTitle"),
                    "location": pick(row, "eventLocation", "location"),
                    "description": pick(row, "description")[:8000] if isinstance(pick(row, "description"), str) else pick(row, "description"),
                    "start_timestamp_utc": iso_ms(pick(row, "dtstart", "startTime")),
                    "end_timestamp_utc": iso_ms(pick(row, "dtend", "endTime")),
                    "all_day": bool(pick(row, "allDay", "all_day")),
                    "organizer": pick(row, "organizer"),
                    "timezone": pick(row, "eventTimezone", "timezone"),
                    "deleted": bool(pick(row, "deleted")),
                    "dirty": bool(pick(row, "dirty")),
                    "raw_subset": {key: row.get(key) for key in list(row.keys())[:50]},
                    "manual_next_step": "Android CalendarProvider event row. dtstart/dtend are normally millisecond Unix timestamps; deleted/dirty flags can indicate unsynced or removed events and deserve manual validation.",
                })
        attendees_table = tables.get("attendees")
        if attendees_table:
            cols = columns(conn, attendees_table)
            select = ",".join(f'"{column}"' for column in cols)
            for item in conn.execute(f"SELECT {select} FROM \"{attendees_table}\" LIMIT ?", (max_rows,)):
                row = dict(item)
                rows.append({
                    "record_type": "android_calendar_attendee",
                    "database": source,
                    "row_id": pick(row, "_id", "id"),
                    "event_id": pick(row, "event_id", "eventId"),
                    "name": pick(row, "attendeeName", "name"),
                    "email": pick(row, "attendeeEmail", "email"),
                    "relationship": pick(row, "attendeeRelationship"),
                    "status": pick(row, "attendeeStatus"),
                    "raw_subset": {key: row.get(key) for key in list(row.keys())[:40]},
                    "manual_next_step": "Calendar attendee row. Join event_id to android_calendar_event row_id and interpret relationship/status using the Android CalendarContract constants.",
                })
        reminders_table = tables.get("reminders")
        if reminders_table:
            cols = columns(conn, reminders_table)
            select = ",".join(f'"{column}"' for column in cols)
            for item in conn.execute(f"SELECT {select} FROM \"{reminders_table}\" LIMIT ?", (max_rows,)):
                row = dict(item)
                rows.append({
                    "record_type": "android_calendar_reminder",
                    "database": source,
                    "row_id": pick(row, "_id", "id"),
                    "event_id": pick(row, "event_id", "eventId"),
                    "minutes_before": pick(row, "minutes"),
                    "method": pick(row, "method"),
                    "raw_subset": {key: row.get(key) for key in list(row.keys())[:30]},
                    "manual_next_step": "Calendar reminder row. Join event_id to event row_id; method/minutes constants should be validated against the device Android version.",
                })
    except Exception:
        return rows
    finally:
        conn.close()
    return rows

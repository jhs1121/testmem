from __future__ import annotations

from pathlib import Path
from typing import Any

from .ios_telephony import readonly


def parse_android_deskclock(path: Path, source: str, max_rows: int = 10000) -> list[dict[str, Any]]:
    rows = []
    try:
        conn = readonly(path)
    except Exception:
        return rows
    try:
        tables = {str(row[0]).lower(): str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}

        def selected_columns(table: str, wanted: list[str]) -> list[str]:
            cols = {str(row[1]).lower(): str(row[1]) for row in conn.execute(f'PRAGMA table_info("{table}")')}
            return [cols[name.lower()] for name in wanted if name.lower() in cols]

        def rows_for(table: str, selected: list[str]):
            quoted = ','.join('"' + col + '"' for col in selected)
            for rec in conn.execute(f'SELECT {quoted} FROM "{table}" LIMIT ?', (max_rows,)):
                yield {str(k).lower(): v for k, v in dict(rec).items()}

        for table_key, row_type in [('alarms', 'android_alarm'), ('alarm_templates', 'android_alarm_template')]:
            table = tables.get(table_key)
            if not table:
                continue
            selected = selected_columns(table, ['_id', 'hour', 'minutes', 'daysofweek', 'alarmtime', 'enabled', 'vibrate', 'label', 'alert', 'ringtone', 'time', 'delete_after_use'])
            for item in rows_for(table, selected):
                hour = item.get('hour')
                minute = item.get('minutes')
                rows.append({'record_type': row_type, 'database': source, 'alarm_id': item.get('_id'), 'time_local': f'{int(hour):02d}:{int(minute):02d}' if isinstance(hour, int) and isinstance(minute, int) else '', 'hour': hour, 'minutes': minute, 'days_of_week': item.get('daysofweek'), 'enabled': bool(item.get('enabled')), 'vibrate': bool(item.get('vibrate')), 'label': item.get('label') or '', 'alert_uri': item.get('alert') or item.get('ringtone') or '', 'alarm_time_raw': item.get('alarmtime') or item.get('time') or '', 'delete_after_use': bool(item.get('delete_after_use')), 'raw_subset': {key: item.get(key) for key in list(item.keys())[:30]}, 'manual_next_step': 'Android DeskClock alarm/template row. hour/minute are device-local schedule fields, not absolute forensic timestamps; daysOfWeek uses Android bitmask semantics and enabled/label/alert are preserved for manual reconstruction.'})

        instances = tables.get('alarm_instances')
        if instances:
            selected = selected_columns(instances, ['_id', 'year', 'month', 'day', 'hour', 'minutes', 'vibrate', 'label', 'ringtone', 'alarm_state', 'alarm_id'])
            for item in rows_for(instances, selected):
                rows.append({'record_type': 'android_alarm_instance', 'database': source, 'instance_id': item.get('_id'), 'alarm_id': item.get('alarm_id'), 'local_date': f"{item.get('year')}-{int(item.get('month') or 0):02d}-{int(item.get('day') or 0):02d}" if item.get('year') else '', 'time_local': f"{int(item.get('hour') or 0):02d}:{int(item.get('minutes') or 0):02d}" if item.get('hour') is not None else '', 'label': item.get('label') or '', 'ringtone': item.get('ringtone') or '', 'alarm_state': item.get('alarm_state'), 'vibrate': bool(item.get('vibrate')), 'raw_subset': {key: item.get(key) for key in list(item.keys())[:30]}, 'manual_next_step': 'Android DeskClock scheduled alarm instance. year/month/day/hour/minutes are device-local calendar fields, not UTC forensic timestamps; alarm_state is version-specific.'})

        cities = tables.get('selected_cities')
        if cities:
            selected = selected_columns(cities, ['city_id', 'city_name', 'timezone_name', 'timezone_offset'])
            for item in rows_for(cities, selected):
                rows.append({'record_type': 'android_clock_city', 'database': source, 'city_id': item.get('city_id') or '', 'city_name': item.get('city_name') or '', 'timezone_name': item.get('timezone_name') or '', 'timezone_offset': item.get('timezone_offset'), 'manual_next_step': 'Android DeskClock world-clock city row preserving city/timezone selection.'})
    except Exception:
        return rows
    finally:
        conn.close()
    return rows

from __future__ import annotations

from pathlib import Path
from typing import Any

from .ios_telephony import apple_time, readonly


def parse_ios_interactionc_database(path: Path, source: str, max_rows: int = 20000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        conn = readonly(path)
    except Exception:
        return rows
    try:
        tables = {str(row[0]).upper(): str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        interaction_table = tables.get("ZINTERACTIONS") or tables.get("ZINTERACTION")
        if not interaction_table:
            return rows
        cols = {str(row[1]).upper(): str(row[1]) for row in conn.execute(f'PRAGMA table_info("{interaction_table}")')}
        selected = [cols[name] for name in ["Z_PK","ZSTARTDATE","ZENDDATE","ZCREATIONDATE","ZDIRECTIONINCOMING","ZINCOMING","ZSERVICE","ZMESSAGETYPE","ZCONTENTTYPE","ZBUNDLEID","ZSOURCEAPPLICATIONBUNDLEIDENTIFIER","ZACCOUNT","ZSENDER","ZRECIPIENTS","ZRECIPIENT","ZDISPLAYNAME","ZIDENTIFIERS","ZUUID"] if name in cols]
        if not selected:
            selected = list(cols.values())[:20]
        for rec in conn.execute("SELECT " + ",".join(chr(34)+col+chr(34) for col in selected) + f' FROM "{interaction_table}" ORDER BY rowid DESC LIMIT ?', (max_rows,)):
            item = {str(k).upper(): v for k, v in dict(rec).items()}
            direction = item.get("ZDIRECTIONINCOMING") if item.get("ZDIRECTIONINCOMING") not in {None,""} else item.get("ZINCOMING")
            rows.append({
                "record_type": "ios_interaction_event",
                "database": source,
                "interaction_id": item.get("Z_PK"),
                "bundle_identifier": item.get("ZBUNDLEID") or item.get("ZSOURCEAPPLICATIONBUNDLEIDENTIFIER") or "",
                "service": item.get("ZSERVICE") or "",
                "message_type": item.get("ZMESSAGETYPE") or "",
                "content_type": item.get("ZCONTENTTYPE") or "",
                "incoming": bool(direction) if direction not in {None,""} else "",
                "start_time_utc": apple_time(item.get("ZSTARTDATE")),
                "end_time_utc": apple_time(item.get("ZENDDATE")),
                "creation_time_utc": apple_time(item.get("ZCREATIONDATE")),
                "sender": str(item.get("ZSENDER") or "")[:1000],
                "recipients": str(item.get("ZRECIPIENTS") or item.get("ZRECIPIENT") or "")[:2000],
                "display_name": str(item.get("ZDISPLAYNAME") or "")[:1000],
                "account": str(item.get("ZACCOUNT") or "")[:1000],
                "identifiers": str(item.get("ZIDENTIFIERS") or "")[:2000],
                "uuid": item.get("ZUUID") or "",
                "manual_next_step": "iOS interactionC.db event row. Interaction/contact schema is version-specific and may reference contacts/accounts indirectly; preserve raw identifiers and direction semantics rather than treating rows as complete message content.",
            })
    except Exception:
        return rows
    finally:
        conn.close()
    return rows

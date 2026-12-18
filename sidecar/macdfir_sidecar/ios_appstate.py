from __future__ import annotations

import plistlib
from pathlib import Path
from typing import Any

from .ios_telephony import readonly


def parse_ios_application_state_database(path: Path, source: str, max_rows: int = 10000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        conn = readonly(path)
    except Exception:
        return rows
    try:
        tables = {str(row[0]).lower(): str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        table = tables.get("application_identifier_tab") or tables.get("kvs") or tables.get("application_state")
        if not table:
            return rows
        cols = {str(row[1]).lower(): str(row[1]) for row in conn.execute(f'PRAGMA table_info("{table}")')}
        selected = list(cols.values())[:20]
        for rec in conn.execute("SELECT " + ",".join(chr(34)+col+chr(34) for col in selected) + f' FROM "{table}" LIMIT ?', (max_rows,)):
            item = {str(k).lower(): v for k, v in dict(rec).items()}
            bundle = item.get("application_identifier") or item.get("bundle_identifier") or item.get("key") or item.get("bundle_id") or ""
            value = item.get("value") or item.get("application_state") or item.get("data") or b""
            meta: dict[str, Any] = {}
            if isinstance(value, (bytes, bytearray, memoryview)) and bytes(value).startswith(b"bplist"):
                try:
                    plist = plistlib.loads(bytes(value))
                    if isinstance(plist, dict):
                        for key in ["bundleVersion","version","path","entitlements","isBetaApp","isDemotedApp","isHidden","signerIdentity"]:
                            if key in plist: meta[key]=str(plist.get(key))[:500]
                except Exception:pass
            rows.append({
                "record_type": "ios_application_state",
                "database": source,
                "table": table,
                "bundle_identifier": str(bundle)[:500],
                "plist_metadata": meta,
                "raw_columns": {key: (len(value2) if isinstance(value2,(bytes,bytearray,memoryview)) else str(value2)[:300]) for key,value2 in item.items() if key not in {"value","application_state","data"}},
                "value_length": len(value) if isinstance(value,(bytes,bytearray,memoryview,str)) else 0,
                "manual_next_step": "iOS applicationState row. Binary plist payloads are decoded conservatively for inventory metadata only; exact install state/entitlements require returning to original plist bytes in evidence.",
            })
    except Exception:
        return rows
    finally:
        conn.close()
    return rows

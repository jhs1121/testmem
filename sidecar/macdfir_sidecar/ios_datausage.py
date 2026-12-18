from __future__ import annotations

from pathlib import Path
from typing import Any

from .ios_telephony import apple_time, readonly


def parse_ios_datausage_database(path: Path, source: str, max_rows: int = 20000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        conn = readonly(path)
    except Exception:
        return rows
    try:
        tables = {str(row[0]).upper(): str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        process_table = tables.get("ZPROCESS")
        usage_table = tables.get("ZLIVEUSAGE")
        if not process_table or not usage_table:
            return rows
        def cols(table: str) -> dict[str, str]:
            return {str(row[1]).upper(): str(row[1]) for row in conn.execute(f'PRAGMA table_info("{table}")')}
        process_cols = cols(process_table); usage_cols = cols(usage_table)
        process_ids: dict[Any, dict[str, Any]] = {}
        wanted = [process_cols[name] for name in ["Z_PK","ZBUNDLENAME","ZPROCNAME","ZBUNDLEID"] if name in process_cols]
        if wanted:
            for values in conn.execute("SELECT " + ",".join(chr(34)+col+chr(34) for col in wanted) + f' FROM "{process_table}"'):
                item = {str(k).upper(): v for k, v in dict(zip(wanted, values)).items()}
                process_ids[item.get("Z_PK")] = item
        selected = [usage_cols[name] for name in ["Z_PK","ZHASPROCESS","ZTIMESTAMP","ZWIFIIN","ZWIFIOUT","ZWWANIN","ZWWANOUT","ZRXBYTES","ZTXBYTES"] if name in usage_cols]
        if not selected:
            return rows
        for values in conn.execute("SELECT " + ",".join(chr(34)+col+chr(34) for col in selected) + f' FROM "{usage_table}" ORDER BY ZTIMESTAMP DESC LIMIT ?' if "ZTIMESTAMP" in usage_cols else "SELECT " + ",".join(chr(34)+col+chr(34) for col in selected) + f' FROM "{usage_table}" LIMIT ?', (max_rows,)):
            item = {str(k).upper(): v for k, v in dict(zip(selected, values)).items()}
            proc = process_ids.get(item.get("ZHASPROCESS"), {})
            wifi_in = item.get("ZWIFIIN") or 0; wifi_out = item.get("ZWIFIOUT") or 0; wwan_in = item.get("ZWWANIN") or 0; wwan_out = item.get("ZWWANOUT") or 0
            rx = item.get("ZRXBYTES") if item.get("ZRXBYTES") not in {None,""} else wifi_in + wwan_in
            tx = item.get("ZTXBYTES") if item.get("ZTXBYTES") not in {None,""} else wifi_out + wwan_out
            rows.append({
                "record_type": "ios_network_usage",
                "database": source,
                "process_id": item.get("ZHASPROCESS"),
                "bundle_name": proc.get("ZBUNDLENAME") or proc.get("ZBUNDLEID") or "",
                "process_name": proc.get("ZPROCNAME") or "",
                "timestamp_utc": apple_time(item.get("ZTIMESTAMP")),
                "wifi_in_bytes": wifi_in,
                "wifi_out_bytes": wifi_out,
                "cellular_in_bytes": wwan_in,
                "cellular_out_bytes": wwan_out,
                "rx_bytes": rx,
                "tx_bytes": tx,
                "manual_next_step": "iOS network/data usage row. Counter semantics and reset boundaries are version-specific; preserve WiFi/cellular direction split and process joins before treating totals as exact transferred bytes.",
            })
    except Exception:
        return rows
    finally:
        conn.close()
    return rows

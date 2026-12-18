from __future__ import annotations

from pathlib import Path
from typing import Any

from .ios_telephony import apple_time, readonly


STREAM_HINTS = {
    "/app/usage": "application usage interval",
    "/app/infocus": "application in foreground/focus",
    "/app/install": "application installation/update activity",
    "/device/islocked": "device lock state transition",
    "/device/unlocked": "device unlock activity",
    "/display/isbacklit": "screen backlight on/off state",
    "/wifi/connection": "WiFi connection state/network metadata",
    "/bluetooth/isconnected": "Bluetooth connection state",
    "/audio/outputroute": "audio output route change",
    "/media/nowplaying": "now-playing media metadata",
    "/safari/history": "Safari/browser activity hint",
    "/spotlight/donations": "app/action donation metadata",
}


def stream_hint(stream_name: Any) -> str:
    lowered = str(stream_name or "").lower()
    if lowered in STREAM_HINTS:
        return STREAM_HINTS[lowered]
    for prefix, hint in STREAM_HINTS.items():
        if lowered.startswith(prefix):
            return hint
    return ""


def parse_ios_knowledgec_database(path: Path, source: str, max_rows: int = 20000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        conn = readonly(path)
    except Exception:
        return rows
    try:
        tables = {str(row[0]).upper(): str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        object_table = tables.get("ZOBJECT")
        if not object_table:
            return rows
        def cols(table: str) -> dict[str, str]:
            return {str(row[1]).upper(): str(row[1]) for row in conn.execute(f'PRAGMA table_info("{table}")')}
        object_cols = cols(object_table)
        metadata_table = tables.get("ZSTRUCTUREDMETADATA")
        source_table = tables.get("ZSOURCE")
        selected = [object_cols[name] for name in ["Z_PK","ZSTARTDATE","ZENDDATE","ZCREATIONDATE","ZSTREAMNAME","ZVALUESTRING","ZVALUEINTEGER","ZVALUEDOUBLE","ZSTRUCTUREDMETADATA","ZSOURCE","ZUUID","ZHASSTRUCTUREDMETADATA","ZHASDAYSCORE"] if name in object_cols]
        if not selected:
            return rows
        query = "SELECT " + ",".join("o." + chr(34) + col + chr(34) for col in selected) + f' FROM "{object_table}" o ORDER BY o.ZSTARTDATE DESC LIMIT ?' if "ZSTARTDATE" in object_cols else "SELECT " + ",".join("o." + chr(34) + col + chr(34) for col in selected) + f' FROM "{object_table}" o ORDER BY o.rowid DESC LIMIT ?'
        metadata: dict[Any, dict[str, Any]] = {}
        if metadata_table:
            meta_cols = cols(metadata_table)
            wanted = [meta_cols[name] for name in ["Z_PK","Z_BUNDLEIDENTIFIER","ZBUNDLEIDENTIFIER","ZKEY","ZVALUE","ZNAME"] if name in meta_cols]
            if wanted:
                try:
                    for values in conn.execute("SELECT " + ",".join(chr(34)+col+chr(34) for col in wanted) + f' FROM "{metadata_table}"'):
                        item = {str(k).upper(): v for k, v in dict(zip(wanted, values)).items()}
                        metadata[item.get("Z_PK")] = item
                except Exception:
                    pass
        sources: dict[Any, dict[str, Any]] = {}
        if source_table:
            source_cols = cols(source_table)
            wanted = [source_cols[name] for name in ["Z_PK","ZBUNDLEID","ZDEVICEID","ZDEVICE"] if name in source_cols]
            if wanted:
                try:
                    for values in conn.execute("SELECT " + ",".join(chr(34)+col+chr(34) for col in wanted) + f' FROM "{source_table}"'):
                        item = {str(k).upper(): v for k, v in dict(zip(wanted, values)).items()}
                        sources[item.get("Z_PK")] = item
                except Exception:
                    pass
        for values in conn.execute(query, (max_rows,)):
            item = {str(k).upper(): v for k, v in dict(zip(selected, values)).items()}
            meta = metadata.get(item.get("ZSTRUCTUREDMETADATA"), {})
            src = sources.get(item.get("ZSOURCE"), {})
            bundle = meta.get("Z_BUNDLEIDENTIFIER") or meta.get("ZBUNDLEIDENTIFIER") or src.get("ZBUNDLEID") or ""
            value = item.get("ZVALUESTRING")
            if value in {None, ""}:
                value = item.get("ZVALUEINTEGER") if item.get("ZVALUEINTEGER") not in {None, ""} else item.get("ZVALUEDOUBLE")
            rows.append({
                "record_type": "ios_knowledgec_event",
                "database": source,
                "object_id": item.get("Z_PK"),
                "stream_name": item.get("ZSTREAMNAME") or "",
                "semantic_hint": stream_hint(item.get("ZSTREAMNAME")),
                "bundle_identifier": bundle,
                "start_time_utc": apple_time(item.get("ZSTARTDATE")),
                "end_time_utc": apple_time(item.get("ZENDDATE")),
                "creation_time_utc": apple_time(item.get("ZCREATIONDATE")),
                "value": str(value)[:2000] if value not in {None, ""} else "",
                "uuid": item.get("ZUUID") or "",
                "device_id": src.get("ZDEVICEID") or src.get("ZDEVICE") or "",
                "structured_metadata_id": item.get("ZSTRUCTUREDMETADATA") or "",
                "source_id": item.get("ZSOURCE") or "",
                "manual_next_step": "iOS knowledgeC.db event row. Stream semantics are iOS-version-specific; preserve stream name, bundle id, exact start/end values and source/metadata joins instead of interpreting every row as user-visible app usage.",
            })
    except Exception:
        return rows
    finally:
        conn.close()
    return rows

from __future__ import annotations

import json
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import quote

from evtx import PyEvtxParser
from regipy.registry import RegistryHive
try:
    from mft import PyMftParser
except ImportError:
    PyMftParser = None

REGISTRY_NAMES = {"SAM", "SYSTEM", "SECURITY", "SOFTWARE", "NTUSER.DAT", "USRCLASS.DAT", "DEFAULT"}
MAX_SCAN_FILES = 5000
MAX_ROWS_PER_SOURCE = 100000


def append_jsonl(path: Path, rows: Iterator[dict[str, Any]]) -> int:
    count = 0
    with path.open("a", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
            count += 1
    return count


def file_header(path: Path, length: int = 16) -> bytes:
    try:
        with path.open("rb") as handle:
            return handle.read(length)
    except OSError:
        return b""


def candidate_kind(path: Path) -> str:
    if not path.is_file():
        return ""
    header = file_header(path)
    name = path.name.lower()
    if header.startswith(b"ElfFile\x00") or path.suffix.lower() == ".evtx":
        return "evtx"
    if header.startswith(b"regf") or path.name.upper() in REGISTRY_NAMES:
        return "registry"
    if header.startswith(b"SQLite format 3\x00") and name in {"history", "places.sqlite"}:
        return "browser"
    if name.startswith("$mft") or (header.startswith(b"FILE") and path.stat().st_size >= 1024):
        return "mft"
    return ""


def iter_candidates(input_path: Path) -> Iterator[Path]:
    if input_path.is_file():
        yield input_path
        return
    scanned = 0
    for child in sorted(input_path.rglob("*")):
        if scanned >= MAX_SCAN_FILES:
            break
        if not child.is_file():
            continue
        scanned += 1
        yield child


def compact_value(value: Any, depth: int = 0) -> Any:
    if depth >= 4:
        return str(value)[:2048]
    if isinstance(value, str):
        return value if len(value) <= 4096 else value[:4096] + "…[truncated]"
    if isinstance(value, bytes):
        text = repr(value)
        return text if len(text) <= 4096 else text[:4096] + "…[truncated]"
    if isinstance(value, list):
        return [compact_value(item, depth + 1) for item in value[:50]]
    if isinstance(value, tuple):
        return [compact_value(item, depth + 1) for item in list(value)[:50]]
    if isinstance(value, dict):
        return {str(key)[:120]: compact_value(item, depth + 1) for key, item in list(value.items())[:80]}
    return value


def parse_json_data(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            value = json.loads(raw)
            return value if isinstance(value, dict) else {}
        except json.JSONDecodeError:
            return {}
    return {}


def flatten_event(event: dict[str, Any], source: Path) -> dict[str, Any]:
    data = parse_json_data(event.get("data"))
    event_data = data.get("Event") or {}
    system = event_data.get("System") or {}
    provider = system.get("Provider") or {}
    provider_attributes = provider.get("#attributes") or {}
    execution = system.get("Execution") or {}
    execution_attributes = execution.get("#attributes") or {}
    time_created = system.get("TimeCreated") or {}
    time_attributes = time_created.get("#attributes") or {}
    event_data_values = event_data.get("EventData") or event_data.get("UserData") or {}
    row = {
        "timestamp": event.get("timestamp") or time_attributes.get("SystemTime"),
        "event_record_id": event.get("event_record_id") or system.get("EventRecordID"),
        "event_id": system.get("EventID"),
        "channel": system.get("Channel"),
        "computer": system.get("Computer"),
        "provider": provider_attributes.get("Name"),
        "provider_guid": provider_attributes.get("Guid"),
        "level": system.get("Level"),
        "task": system.get("Task"),
        "opcode": system.get("Opcode"),
        "keywords": system.get("Keywords"),
        "process_id": execution_attributes.get("ProcessID"),
        "thread_id": execution_attributes.get("ThreadID"),
        "recovered": event.get("recovered"),
        "source_file": str(source),
    }
    if isinstance(event_data_values, dict):
        for key, value in event_data_values.items():
            clean_key = str(key).replace("#", "").replace("@", "")[:80]
            if clean_key and clean_key not in row:
                row[f"data_{clean_key}"] = compact_value(value)
    return row


def parse_evtx_file(path: Path, max_rows: int) -> tuple[list[dict[str, Any]], str]:
    rows: list[dict[str, Any]] = []
    error = ""
    try:
        parser = PyEvtxParser(str(path), skip_errors=True)
        for record in parser.records_json():
            rows.append(flatten_event(record, path))
            if len(rows) >= max_rows:
                break
    except Exception as exc:
        error = str(exc)[-1000:]
    return rows, error


def parse_registry_file(path: Path, max_rows: int) -> tuple[list[dict[str, Any]], str]:
    rows: list[dict[str, Any]] = []
    error = ""
    try:
        hive = RegistryHive(str(path))
        hive_type = getattr(hive, "hive_type", "")
        for subkey in hive.recurse_subkeys(as_json=True):
            item = subkey.to_dict() if hasattr(subkey, "to_dict") else dict(subkey)
            values = []
            for value in item.get("values") or []:
                if isinstance(value, dict):
                    values.append(value)
                else:
                    values.append({"name": getattr(value, "name", ""), "value": compact_value(getattr(value, "value", "")), "value_type": getattr(value, "value_type", "")})
            row = {
                "timestamp": item.get("timestamp"),
                "key_path": item.get("path"),
                "key_name": item.get("subkey_name"),
                "values_count": item.get("values_count"),
                "values": [compact_value(value) for value in values[:100]],
                "hive_type": hive_type,
                "source_file": str(path),
            }
            rows.append(row)
            if len(rows) >= max_rows:
                break
    except Exception as exc:
        error = str(exc)[-1000:]
    return rows, error


def chrome_time(value: Any) -> Any:
    if not isinstance(value, (int, float)) or value <= 0:
        return value
    try:
        return (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=value)).isoformat()
    except (OverflowError, ValueError):
        return value


def unix_micro_time(value: Any) -> Any:
    if not isinstance(value, (int, float)) or value <= 0:
        return value
    try:
        return datetime.fromtimestamp(value / 1_000_000, tz=timezone.utc).isoformat()
    except (OverflowError, ValueError):
        return value


def connect_sqlite_readonly(path: Path) -> sqlite3.Connection:
    quoted = quote(str(path.resolve()), safe="/")
    conn = sqlite3.connect(f"file:{quoted}?mode=ro&immutable=1", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def table_exists(conn: sqlite3.Connection, name: str) -> bool:
    return bool(conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone())


def table_columns(conn: sqlite3.Connection, name: str) -> set[str]:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({name})").fetchall()}


def parse_chrome_history(conn: sqlite3.Connection, source: Path, max_rows: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    history: list[dict[str, Any]] = []
    downloads: list[dict[str, Any]] = []
    if table_exists(conn, "visits") and table_exists(conn, "urls"):
        query = """
        SELECT visits.id AS visit_id, visits.visit_time, visits.transition, visits.visit_duration,
               urls.url, urls.title, urls.visit_count, urls.typed_count
        FROM visits JOIN urls ON urls.id=visits.url
        ORDER BY visits.visit_time DESC LIMIT ?
        """
        for row in conn.execute(query, (max_rows,)).fetchall():
            history.append({
                "browser": "chromium",
                "timestamp": chrome_time(row["visit_time"]),
                "url": row["url"],
                "title": row["title"],
                "visit_count": row["visit_count"],
                "typed_count": row["typed_count"],
                "transition": row["transition"],
                "visit_duration_us": row["visit_duration"],
                "source_file": str(source),
            })
    elif table_exists(conn, "urls"):
        for row in conn.execute("SELECT * FROM urls ORDER BY last_visit_time DESC LIMIT ?", (max_rows,)).fetchall():
            history.append({
                "browser": "chromium",
                "timestamp": chrome_time(row["last_visit_time"]),
                "url": row["url"],
                "title": row["title"],
                "visit_count": row["visit_count"],
                "typed_count": row["typed_count"],
                "source_file": str(source),
            })
    if table_exists(conn, "downloads"):
        columns = table_columns(conn, "downloads")
        for row in conn.execute("SELECT * FROM downloads LIMIT ?", (max_rows,)).fetchall():
            item = {key: compact_value(row[key]) for key in row.keys()}
            for key in list(item):
                if key.endswith("_time"):
                    item[key] = chrome_time(item[key])
            item["browser"] = "chromium"
            item["source_file"] = str(source)
            item["columns"] = sorted(columns)
            downloads.append(item)
    return history, downloads


def parse_firefox_history(conn: sqlite3.Connection, source: Path, max_rows: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    history: list[dict[str, Any]] = []
    if table_exists(conn, "moz_historyvisits") and table_exists(conn, "moz_places"):
        query = """
        SELECT h.id AS visit_id, h.visit_date, h.visit_type,
               p.url, p.title, p.visit_count, p.last_visit_date
        FROM moz_historyvisits h JOIN moz_places p ON p.id=h.place_id
        ORDER BY h.visit_date DESC LIMIT ?
        """
        for row in conn.execute(query, (max_rows,)).fetchall():
            history.append({
                "browser": "firefox",
                "timestamp": unix_micro_time(row["visit_date"]),
                "url": row["url"],
                "title": row["title"],
                "visit_count": row["visit_count"],
                "visit_type": row["visit_type"],
                "last_visit_time": unix_micro_time(row["last_visit_date"]),
                "source_file": str(source),
            })
    elif table_exists(conn, "moz_places"):
        for row in conn.execute("SELECT * FROM moz_places ORDER BY last_visit_date DESC LIMIT ?", (max_rows,)).fetchall():
            history.append({
                "browser": "firefox",
                "timestamp": unix_micro_time(row["last_visit_date"]),
                "url": row["url"],
                "title": row["title"],
                "visit_count": row["visit_count"],
                "source_file": str(source),
            })
    return history, []


def parse_browser_file(path: Path, max_rows: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str]:
    try:
        conn = connect_sqlite_readonly(path)
        try:
            tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "moz_places" in tables:
                history, downloads = parse_firefox_history(conn, path, max_rows)
            else:
                history, downloads = parse_chrome_history(conn, path, max_rows)
            return history, downloads, ""
        finally:
            conn.close()
    except Exception as exc:
        return [], [], str(exc)[-1000:]


def flatten_mft_entry(raw: str, source: Path) -> dict[str, Any]:
    try:
        item = json.loads(raw)
    except json.JSONDecodeError:
        return {"source_file": str(source), "parse_error": "invalid MFT JSON entry"}
    header = item.get("header") or {}
    standard: dict[str, Any] = {}
    filename: dict[str, Any] = {}
    data_sizes = []
    attribute_types = []
    for attribute in item.get("attributes") or []:
        attr_header = attribute.get("header") or {}
        attr_data = attribute.get("data") or {}
        attr_type = str(attr_header.get("type_code") or "")
        attribute_types.append(attr_type)
        if attr_type == "StandardInformation" and isinstance(attr_data, dict):
            standard = attr_data
        elif attr_type == "FileName" and isinstance(attr_data, dict):
            filename = attr_data
        elif attr_type.upper() == "DATA":
            residential = attr_header.get("residential_header") or {}
            try:
                data_sizes.append(int(residential.get("file_size") or 0))
            except (TypeError, ValueError):
                pass
    parent = filename.get("parent") or {}
    allocated = "ALLOCATED" in str(header.get("flags") or "")
    return {
        "record_number": header.get("record_number"),
        "sequence": header.get("sequence"),
        "allocated": allocated,
        "deleted": not allocated,
        "flags": header.get("flags"),
        "path": filename.get("name"),
        "name": filename.get("name"),
        "parent_record": parent.get("entry"),
        "logical_size": filename.get("logical_size"),
        "physical_size": filename.get("physical_size"),
        "data_size": max(data_sizes) if data_sizes else filename.get("logical_size"),
        "created": filename.get("created") or standard.get("created"),
        "modified": filename.get("modified") or standard.get("modified"),
        "mft_modified": filename.get("mft_modified") or standard.get("mft_modified"),
        "accessed": filename.get("accessed") or standard.get("accessed"),
        "file_flags": filename.get("flags") or standard.get("file_flags"),
        "attribute_types": attribute_types,
        "valid_fixup": item.get("valid_fixup"),
        "source_file": str(source),
    }


def parse_mft_file(path: Path, max_rows: int) -> tuple[list[dict[str, Any]], str]:
    if PyMftParser is None:
        return [], "mft python package unavailable"
    rows: list[dict[str, Any]] = []
    error = ""
    try:
        parser = PyMftParser(str(path), skip_errors=True)
        for raw in parser.entries_json():
            row = flatten_mft_entry(raw, path)
            if row.get("name") or row.get("record_number") is not None:
                rows.append(row)
            if len(rows) >= max_rows:
                break
    except Exception as exc:
        error = str(exc)[-1000:]
    return rows, error


def main() -> int:
    if len(sys.argv) not in {3, 4}:
        print("usage: windows_worker.py input_path output_dir [max_rows_per_source]", file=sys.stderr)
        return 2
    input_path = Path(sys.argv[1])
    output_dir = Path(sys.argv[2])
    output_dir.mkdir(parents=True, exist_ok=True)
    max_rows = int(sys.argv[3]) if len(sys.argv) == 4 else MAX_ROWS_PER_SOURCE

    output_paths = {
        "evtx": output_dir / "windows_evtx_events.jsonl",
        "registry": output_dir / "windows_registry_keys.jsonl",
        "browser": output_dir / "browser_history.jsonl",
        "downloads": output_dir / "browser_downloads.jsonl",
        "mft": output_dir / "windows_mft_entries.jsonl",
    }
    for output_path in [*output_paths.values(), output_dir / "windows_artifact_sources.jsonl"]:
        if output_path.exists():
            output_path.unlink()
    row_counts = {"evtx": 0, "registry": 0, "browser": 0, "downloads": 0, "mft": 0}
    sources: list[dict[str, Any]] = []
    counts = {"candidate_files": 0, "parsed_files": 0, "errors": 0, "skipped_files": 0}

    for path in iter_candidates(input_path):
        kind = candidate_kind(path)
        if not kind:
            counts["skipped_files"] += 1
            continue
        counts["candidate_files"] += 1
        source_info: dict[str, Any] = {"path": str(path), "kind": kind, "size_bytes": path.stat().st_size}
        if kind == "evtx":
            rows, error = parse_evtx_file(path, max_rows)
            row_counts["evtx"] += append_jsonl(output_paths["evtx"], iter(rows))
            source_info["rows"] = len(rows)
        elif kind == "registry":
            rows, error = parse_registry_file(path, max_rows)
            row_counts["registry"] += append_jsonl(output_paths["registry"], iter(rows))
            source_info["rows"] = len(rows)
        elif kind == "browser":
            history, downloads, error = parse_browser_file(path, max_rows)
            row_counts["browser"] += append_jsonl(output_paths["browser"], iter(history))
            row_counts["downloads"] += append_jsonl(output_paths["downloads"], iter(downloads))
            source_info["rows"] = len(history) + len(downloads)
        else:
            rows, error = parse_mft_file(path, max_rows)
            row_counts["mft"] += append_jsonl(output_paths["mft"], iter(rows))
            source_info["rows"] = len(rows)
        source_info["error"] = error
        if error:
            counts["errors"] += 1
        else:
            counts["parsed_files"] += 1
        sources.append(source_info)

    for output_path in output_paths.values():
        if not output_path.exists():
            output_path.write_text("", encoding="utf-8")
    output_counts = {
        "windows_evtx_events.jsonl": row_counts["evtx"],
        "windows_registry_keys.jsonl": row_counts["registry"],
        "browser_history.jsonl": row_counts["browser"],
        "browser_downloads.jsonl": row_counts["downloads"],
        "windows_mft_entries.jsonl": row_counts["mft"],
        "windows_artifact_sources.jsonl": append_jsonl(output_dir / "windows_artifact_sources.jsonl", iter(sources)),
    }
    summary = {
        "status": "completed",
        **counts,
        "evtx_events": row_counts["evtx"],
        "registry_keys": row_counts["registry"],
        "browser_history_rows": row_counts["browser"],
        "browser_download_rows": row_counts["downloads"],
        "mft_entries": row_counts["mft"],
        "output_counts": output_counts,
    }
    (output_dir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

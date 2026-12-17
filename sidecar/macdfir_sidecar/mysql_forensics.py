from __future__ import annotations

import json
import re
import struct
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

BINLOG_MAGIC = b"\xfe\x62\x69\x6e"
EVENT_NAMES = {
    2: "QUERY_EVENT",
    4: "ROTATE_EVENT",
    15: "FORMAT_DESCRIPTION_EVENT",
    16: "XID_EVENT",
    19: "TABLE_MAP_EVENT",
    23: "WRITE_ROWS_EVENTv1",
    24: "UPDATE_ROWS_EVENTv1",
    25: "DELETE_ROWS_EVENTv1",
    30: "WRITE_ROWS_EVENTv2",
    31: "UPDATE_ROWS_EVENTv2",
    32: "DELETE_ROWS_EVENTv2",
    33: "GTID_LOG_EVENT",
    34: "ANONYMOUS_GTID_LOG_EVENT",
    35: "PREVIOUS_GTIDS_LOG_EVENT",
}
PRINTABLE_RUN = re.compile(rb"[ -~]{5,}")
MAX_BINLOGS = 100
MAX_EVENTS_PER_LOG = 500000


def printable_strings(data: bytes, limit: int = 20) -> list[str]:
    values = []
    for match in PRINTABLE_RUN.finditer(data):
        try:
            text = match.group(0).decode("utf-8", "replace")
        except UnicodeDecodeError:
            continue
        if text not in values:
            values.append(text)
        if len(values) >= limit:
            break
    return values


def parse_query_payload(payload: bytes) -> dict[str, Any]:
    if len(payload) < 13:
        return {}
    status_len = struct.unpack_from("<H", payload, 11)[0]
    schema_len = payload[8]
    cursor = 13 + status_len
    if len(payload) < cursor + schema_len + 1:
        return {}
    schema = payload[cursor:cursor + schema_len].decode("utf-8", "replace")
    query_start = cursor + schema_len + 1
    query = payload[query_start:]
    if len(query) > 4:
        query = query[:-4]
    return {"schema": schema, "query": query.decode("utf-8", "replace"), "thread_id": struct.unpack_from("<I", payload, 0)[0], "execution_time": struct.unpack_from("<I", payload, 4)[0]}


def parse_table_map_payload(payload: bytes) -> dict[str, Any]:
    if len(payload) < 10:
        return {}
    cursor = 8
    schema_len = payload[cursor]
    cursor += 1
    if len(payload) < cursor + schema_len + 2:
        return {}
    schema = payload[cursor:cursor + schema_len].decode("utf-8", "replace")
    cursor += schema_len + 1
    table_len = payload[cursor]
    cursor += 1
    table = payload[cursor:cursor + table_len].decode("utf-8", "replace")
    return {"schema": schema, "table": table, "table_id": int.from_bytes(payload[:6], "little")}


def parse_binlog(path: Path, max_events: int = MAX_EVENTS_PER_LOG) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    data = path.read_bytes()
    if not data.startswith(BINLOG_MAGIC):
        raise ValueError("不是 MySQL/MariaDB binlog（缺少 magic）")
    rows: list[dict[str, Any]] = []
    cursor = 4
    truncated = False
    while cursor + 19 <= len(data) and len(rows) < max_events:
        timestamp, event_type, server_id, event_size, next_pos, flags = struct.unpack_from("<IBIIIH", data, cursor)
        if event_size < 19 or cursor + event_size > len(data):
            truncated = True
            break
        payload = data[cursor + 19:cursor + event_size]
        row: dict[str, Any] = {
            "source_file": path.name,
            "offset": cursor,
            "timestamp_epoch": timestamp,
            "event_type": event_type,
            "event_name": EVENT_NAMES.get(event_type, f"TYPE_{event_type}"),
            "server_id": server_id,
            "event_size": event_size,
            "next_pos": next_pos,
            "flags": flags,
        }
        if event_type == 2:
            row.update(parse_query_payload(payload))
        elif event_type == 19:
            row.update(parse_table_map_payload(payload))
        elif event_type in {23, 24, 25, 30, 31, 32}:
            strings = printable_strings(payload, limit=30)
            row["printable_values"] = strings
            row["printable_count"] = len(strings)
        elif event_type in {33, 34}:
            strings = printable_strings(payload, limit=5)
            if strings:
                row["printable_values"] = strings
        rows.append(row)
        if event_size <= 0:
            break
        cursor += event_size
    metadata = {"events": len(rows), "parsed_bytes": cursor, "file_size": len(data), "truncated": truncated or cursor < len(data)}
    return rows, metadata


def mysql_candidates(source: Path, max_files: int = MAX_BINLOGS) -> list[Path]:
    candidates: list[Path] = []
    if source.is_file():
        try:
            if source.read_bytes()[:4] == BINLOG_MAGIC:
                return [source]
        except OSError:
            return []
        return []
    if not source.is_dir():
        return []
    interesting = []
    for path in source.rglob("*"):
        if len(candidates) >= max_files:
            break
        if not path.is_file() or path.stat().st_size < 20 or path.stat().st_size > 2 * 1024 * 1024 * 1024:
            continue
        lowered = path.name.lower()
        if lowered.startswith(("mysql-bin.", "mariadb-bin.", "binlog.", "mysql-binlog.")) or "binlog" in lowered:
            interesting.append(path)
    for path in sorted(interesting)[:max_files]:
        try:
            with path.open("rb") as handle:
                if handle.read(4) == BINLOG_MAGIC:
                    candidates.append(path)
        except OSError:
            continue
    return candidates


def run_mysql_forensics(case_path: str, evidence_id: int, max_files: int = MAX_BINLOGS, timeout: int = 900) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    source = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "mysql:forensics", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=5, message="解析 MySQL/MariaDB binlog")
    candidates = mysql_candidates(source, max_files=max_files)
    if not candidates:
        result = {"job_id": job_id, "status": "completed", "row_count": 0, "query_count": 0, "files": 0, "skipped": True}
        update_job(conn, job_id, status="completed", progress=100, message="未发现 binlog，跳过", result=result)
        return result
    all_rows: list[dict[str, Any]] = []
    summaries = []
    errors = []
    artifact_ids = []
    try:
        for path in candidates[:max_files]:
            try:
                rows, metadata = parse_binlog(path)
                all_rows.extend(rows)
                summaries.append({"file": str(path), **metadata})
            except Exception as exc:
                errors.append(f"{path}: {exc}")
        rows_path = output_dir / "mysql_binlog_events.jsonl"
        with rows_path.open("w", encoding="utf-8") as handle:
            for row in all_rows:
                handle.write(json.dumps(row, ensure_ascii=False) + "\n")
        query_rows = [row for row in all_rows if row.get("query")]
        query_path = output_dir / "mysql_sql_statements.jsonl"
        with query_path.open("w", encoding="utf-8") as handle:
            for row in query_rows:
                handle.write(json.dumps(row, ensure_ascii=False) + "\n")
        table_rows = [row for row in all_rows if row.get("table")]
        table_path = output_dir / "mysql_table_map.jsonl"
        with table_path.open("w", encoding="utf-8") as handle:
            for row in table_rows:
                handle.write(json.dumps(row, ensure_ascii=False) + "\n")
        for artifact_type, name, path_obj, rows_list in [
            ("mysql_binlog_events", "MySQL Binlog Events", rows_path, all_rows),
            ("mysql_sql_statements", "MySQL SQL Statements", query_path, query_rows),
            ("mysql_table_map", "MySQL Table Map", table_path, table_rows),
        ]:
            cur = conn.execute(
                """
                INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
                VALUES(?,?,?,?,?,?,?,?,?,?)
                """,
                (case_id, evidence_id, job_id, artifact_type, "mysql-binlog-parser", name, len(rows_list), str(path_obj), utc_now(), json.dumps({"files": len(candidates), "errors": errors}, ensure_ascii=False)),
            )
            artifact_ids.append(int(cur.lastrowid))
        conn.commit()
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="MySQL 解析失败", error=str(exc)[-2000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-2000:]}
    status = "completed" if all_rows else "failed"
    result = {"job_id": job_id, "status": status, "row_count": len(all_rows), "query_count": len(query_rows), "table_count": len(table_rows), "files": len(candidates), "artifact_ids": artifact_ids, "summaries": summaries, "errors": errors}
    update_job(conn, job_id, status=status, progress=100, message=f"完成，{len(all_rows)} 个 binlog 事件" if all_rows else "未解析出事件", result=result, error="; ".join(errors)[-1000:] if errors and not all_rows else None)
    audit(conn, "mysql.forensics", {"job_id": job_id, "rows": len(all_rows), "files": len(candidates)})
    return result

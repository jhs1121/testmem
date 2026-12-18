from __future__ import annotations

import json
import re
import sqlite3
import struct
import subprocess
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job
from .toolchain import repo_path, venv_python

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



def ibd_candidates(source: Path, max_files: int = 100) -> list[Path]:
    candidates: list[Path] = []
    if source.is_file():
        return [source] if source.suffix.lower() == ".ibd" or source.name in {"ibdata1", "ibdata"} else []
    if not source.is_dir():
        return []
    for path in sorted(source.rglob("*")):
        if len(candidates) >= max_files:
            break
        if not path.is_file() or path.stat().st_size < 16 * 1024 or path.stat().st_size > 20 * 1024 * 1024 * 1024:
            continue
        if path.suffix.lower() == ".ibd" or path.name in {"ibdata1", "ibdata"}:
            candidates.append(path)
    return candidates


def parse_ibd_with_ibd2sql(path: Path, timeout: int = 600, max_rows: int = 100000) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    python = venv_python("ibd2sql")
    script = repo_path("ibd2sql", {"name": "ibd2sql"}) / "main.py"
    if not python.exists() or not script.exists():
        raise RuntimeError("ibd2sql 组件未安装")
    completed = subprocess.run(
        [str(python), str(script), "--sql", "--complete-insert", "--limit", str(max_rows), str(path)],
        text=True,
        capture_output=True,
        timeout=timeout,
        errors="replace",
    )
    stderr = completed.stderr.strip()
    if completed.returncode != 0:
        raise RuntimeError(stderr[-1000:] or completed.stdout[-1000:] or "ibd2sql 解析失败")
    rows: list[dict[str, Any]] = []
    tables: dict[str, int] = {}
    for line in completed.stdout.splitlines():
        statement = line.strip()
        if not statement:
            continue
        row: dict[str, Any] = {"source_file": str(path), "sql_statement": statement[:200000]}
        match = re.match(r"(?is)(insert|replace)\s+into\s+`([^`]+)`\.`([^`]+)`", statement)
        if match:
            row.update({"operation": match.group(1).upper(), "schema": match.group(2), "table": match.group(3)})
            key = f"{match.group(2)}.{match.group(3)}"
            tables[key] = tables.get(key, 0) + 1
        rows.append(row)
    return rows, {"statements": len(rows), "tables": tables, "stderr": stderr[-1000:], "truncated_to_rows": max_rows}


def split_sql_csv(text: str) -> list[str]:
    values: list[str] = []
    start = 0
    quote: str | None = None
    escaped = False
    depth = 0
    for index, char in enumerate(text):
        if quote:
            if escaped:
                escaped = False
                continue
            if char == "\\":
                escaped = True
                continue
            if char == quote:
                # SQL doubles a quote to represent a literal quote.
                if index + 1 < len(text) and text[index + 1] == quote:
                    continue
                quote = None
            continue
        if char in {"'", '"', "`"}:
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth = max(0, depth - 1)
        elif char == "," and depth == 0:
            values.append(text[start:index].strip())
            start = index + 1
    tail = text[start:].strip()
    if tail:
        values.append(tail)
    return values


def sql_literal_value(raw: str) -> Any:
    raw = raw.strip()
    if raw.upper() == "NULL":
        return None
    if len(raw) >= 2 and raw[0] in {"'", '"'} and raw[-1] == raw[0]:
        quote = raw[0]
        body = raw[1:-1]
        body = body.replace(quote + quote, quote)
        body = body.replace("\\0", "\x00").replace("\\n", "\n").replace("\\r", "\r").replace("\\t", "\t").replace("\\Z", "\x1a")
        body = body.replace("\\'", "'").replace('\\"', '"').replace("\\\\", "\\")
        return body
    if re.fullmatch(r"[-+]?\d+", raw):
        try:
            return int(raw)
        except ValueError:
            return raw
    if re.fullmatch(r"[-+]?(?:\d+\.\d*|\d*\.\d+)(?:[eE][-+]?\d+)?", raw):
        try:
            return float(raw)
        except ValueError:
            return raw
    return raw


def parse_complete_insert(statement: str) -> tuple[str, str, list[str], list[Any]] | None:
    match = re.match(r"(?is)(?:insert|replace)\s+into\s+`([^`]+)`\.`([^`]+)`\s*\((.*?)\)\s*values\s*\((.*)\)\s*;?\s*$", statement)
    if not match:
        return None
    schema, table, columns_text, values_text = match.groups()
    columns = [part.strip().strip("`") for part in split_sql_csv(columns_text)]
    raw_values = split_sql_csv(values_text)
    if len(columns) != len(raw_values):
        return None
    return schema, table, columns, [sql_literal_value(raw) for raw in raw_values]


def sqlite_identifier(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def build_ibd_sqlite(rows: list[dict[str, Any]], destination: Path) -> dict[str, Any]:
    grouped: dict[tuple[str, str], list[tuple[list[str], list[Any]]]] = {}
    for row in rows:
        parsed = parse_complete_insert(str(row.get("sql_statement") or ""))
        if not parsed:
            continue
        schema, table, columns, values = parsed
        key = (schema, table)
        if key not in grouped:
            grouped[key] = []
        grouped[key].append((columns, values))
    if destination.exists():
        destination.unlink()
    conn = sqlite3.connect(destination)
    tables_created = 0
    inserted = 0
    errors = []
    try:
        for (schema, table), entries in grouped.items():
            first_columns = entries[0][0]
            sqlite_table = re.sub(r"[^A-Za-z0-9_]+", "_", f"{schema}__{table}").strip("_") or "recovered_table"
            try:
                column_defs = ", ".join(f"{sqlite_identifier(column)} TEXT" for column in first_columns)
                conn.execute(f"CREATE TABLE {sqlite_identifier(sqlite_table)} ({column_defs})")
                placeholders = ",".join("?" for _ in first_columns)
                insert_sql = f"INSERT INTO {sqlite_identifier(sqlite_table)} VALUES ({placeholders})"
                batch = []
                for columns, values in entries:
                    if columns == first_columns:
                        batch.append([" ".join(str(value).splitlines()) if value is not None else None for value in values])
                        if len(batch) >= 1000:
                            conn.executemany(insert_sql, batch)
                            inserted += len(batch)
                            batch = []
                if batch:
                    conn.executemany(insert_sql, batch)
                    inserted += len(batch)
                tables_created += 1
            except Exception as exc:
                if len(errors) < 20:
                    errors.append(f"{schema}.{table}: {exc}")
        conn.commit()
    finally:
        conn.close()
    return {"tables": tables_created, "inserted_rows": inserted, "path": str(destination), "errors": errors}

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
    ibds = ibd_candidates(source, max_files=max_files)
    if not candidates and not ibds:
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
        ibd_rows: list[dict[str, Any]] = []
        ibd_summaries = []
        for path in ibds[:max_files]:
            try:
                rows, metadata = parse_ibd_with_ibd2sql(path, timeout=min(timeout, 1200))
                ibd_rows.extend(rows)
                ibd_summaries.append({"file": str(path), **metadata})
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
        ibd_path = output_dir / "mysql_ibd_rows.jsonl"
        with ibd_path.open("w", encoding="utf-8") as handle:
            for row in ibd_rows:
                handle.write(json.dumps(row, ensure_ascii=False) + "\n")
        ibd_sqlite_path = output_dir / "mysql_ibd_recovered.sqlite"
        ibd_sqlite_summary = build_ibd_sqlite(ibd_rows, ibd_sqlite_path) if ibd_rows else {"tables": 0, "inserted_rows": 0, "path": str(ibd_sqlite_path), "errors": []}
        for artifact_type, name, path_obj, rows_list in [
            ("mysql_binlog_events", "MySQL Binlog Events", rows_path, all_rows),
            ("mysql_sql_statements", "MySQL SQL Statements", query_path, query_rows),
            ("mysql_table_map", "MySQL Table Map", table_path, table_rows),
            ("mysql_ibd_rows", "InnoDB IBD Recovered Rows", ibd_path, ibd_rows),
            ("mysql_ibd_sqlite", "InnoDB IBD Queryable SQLite", ibd_sqlite_path, [{}] * int(ibd_sqlite_summary.get("inserted_rows", 0))),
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
    status = "completed" if all_rows or ibd_rows else "failed"
    result = {"job_id": job_id, "status": status, "row_count": len(all_rows), "query_count": len(query_rows), "table_count": len(table_rows), "files": len(candidates), "ibd_files": len(ibds), "ibd_row_count": len(ibd_rows), "artifact_ids": artifact_ids, "summaries": summaries, "ibd_summaries": ibd_summaries, "ibd_sqlite": ibd_sqlite_summary, "errors": errors}
    update_job(conn, job_id, status=status, progress=100, message=f"完成，{len(all_rows)} 个 binlog 事件、{len(ibd_rows)} 条 InnoDB 行" if all_rows or ibd_rows else "未解析出事件", result=result, error="; ".join(errors)[-1000:] if errors and not all_rows else None)
    audit(conn, "mysql.forensics", {"job_id": job_id, "rows": len(all_rows), "files": len(candidates)})
    return result

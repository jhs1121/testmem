from __future__ import annotations

import gzip
import json
import re
import zlib
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job
from .sqlite_extract import integer_ip_text

MAX_DUMP_BYTES = 512 * 1024 * 1024
MAX_ROWS_PER_TABLE = 100000
INSERT_RE = re.compile(r"INSERT\s+INTO\s+[`\"]?([A-Za-z0-9_.$-]+)[`\"]?\s*(?:\((.*?)\))?\s*VALUES\s*(.*?);", re.I | re.S)
CREATE_RE = re.compile(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`\"]?([A-Za-z0-9_.$-]+)[`\"]?\s*\((.*?)\)\s*(?:ENGINE|DEFAULT|CHARSET|COLLATE|;)", re.I | re.S)


def read_dump(path: Path) -> str:
    raw = path.read_bytes()[:MAX_DUMP_BYTES]
    if path.suffix.lower() == ".gz" or raw.startswith(b"\x1f\x8b"):
        try:
            raw = gzip.decompress(raw)
        except (OSError, EOFError, zlib.error):
            pass
    return raw.decode("utf-8", "replace")


def split_sql_list(text: str) -> list[str]:
    values = []
    start = 0
    quote = ""
    escaped = False
    depth = 0
    for index, char in enumerate(text):
        if escaped:
            escaped = False
            continue
        if char == "\\" and quote:
            escaped = True
            continue
        if quote:
            if char == quote:
                quote = ""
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


def parse_scalar(text: str) -> Any:
    value = text.strip()
    if not value or value.upper() == "NULL":
        return None
    if len(value) >= 2 and value[0] in {"'", '"'} and value[-1] == value[0]:
        body = value[1:-1]
        return body.replace("\\'", "'").replace('\\"', '"').replace("\\n", "\n").replace("\\r", "\r").replace("\\t", "\t").replace("\\\\", "\\")
    if re.fullmatch(r"[-+]?\d+", value):
        try:
            return int(value)
        except ValueError:
            return value
    if re.fullmatch(r"[-+]?(?:\d+\.\d*|\d*\.\d+)(?:[eE][-+]?\d+)?", value):
        try:
            return float(value)
        except ValueError:
            return value
    if value.upper() in {"TRUE", "FALSE"}:
        return value.upper() == "TRUE"
    return value


def split_insert_tuples(values_text: str) -> list[str]:
    tuples = []
    depth = 0
    start = -1
    quote = ""
    escaped = False
    for index, char in enumerate(values_text):
        if escaped:
            escaped = False
            continue
        if char == "\\" and quote:
            escaped = True
            continue
        if quote:
            if char == quote:
                quote = ""
            continue
        if char in {"'", '"'}:
            quote = char
            continue
        if char == "(":
            if depth == 0:
                start = index + 1
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0 and start >= 0:
                tuples.append(values_text[start:index])
                start = -1
        if len(tuples) >= MAX_ROWS_PER_TABLE:
            break
    return tuples


def parse_create_tables(text: str) -> dict[str, list[str]]:
    schemas = {}
    for match in CREATE_RE.finditer(text):
        table = match.group(1).split(".")[-1]
        columns = []
        for line in split_sql_list(match.group(2)):
            column_match = re.match(r"\s*[`\"]?([A-Za-z0-9_$-]+)[`\"]?\s+", line)
            if column_match and column_match.group(1).lower() not in {"primary", "key", "unique", "constraint", "index", "foreign"}:
                columns.append(column_match.group(1))
        if columns:
            schemas[table] = columns
    return schemas


def parse_sql_dump_text(text: str) -> tuple[dict[str, list[dict[str, Any]]], dict[str, Any]]:
    schemas = parse_create_tables(text)
    tables: dict[str, list[dict[str, Any]]] = {}
    insert_count = 0
    for match in INSERT_RE.finditer(text):
        table = match.group(1).split(".")[-1]
        insert_count += 1
        columns = []
        if match.group(2):
            columns = [item.strip().strip("`\"") for item in split_sql_list(match.group(2))]
        if not columns:
            columns = schemas.get(table) or []
        rows = tables.setdefault(table, [])
        for tuple_text in split_insert_tuples(match.group(3)):
            if len(rows) >= MAX_ROWS_PER_TABLE:
                break
            values = [parse_scalar(item) for item in split_sql_list(tuple_text)]
            if not columns or len(columns) != len(values):
                columns_for_row = columns or [f"column_{index + 1}" for index in range(len(values))]
                if len(columns_for_row) < len(values):
                    columns_for_row.extend(f"column_{index + 1}" for index in range(len(columns_for_row), len(values)))
            else:
                columns_for_row = columns
            row = {columns_for_row[index]: values[index] for index in range(min(len(columns_for_row), len(values)))}
            semantic = {}
            for key, raw in list(row.items()):
                lowered = str(key).lower()
                if isinstance(raw, int) and (lowered == "ip" or lowered.endswith("_ip") or "ipaddr" in lowered or "ip_int" in lowered):
                    dotted = integer_ip_text(raw)
                    if dotted:
                        semantic[f"{key}_inet_ntoa"] = dotted
            row.update(semantic)
            rows.append(row)
    metadata = {
        "insert_statements": insert_count,
        "tables": len(tables),
        "schema_tables": len(schemas),
        "maccms_detected": any(table.startswith("mac_") for table in set(schemas) | set(tables)),
        "maccms_tables": sorted(table for table in set(schemas) | set(tables) if table.startswith("mac_"))[:100],
    }
    return tables, metadata


def run_sqldump_parse(case_path: str, evidence_id: int, max_rows_per_table: int = MAX_ROWS_PER_TABLE) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    root_path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "sqldump:parse", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=15, message="解析 SQL dump")
    paths = []
    if root_path.is_file():
        paths = [root_path]
    else:
        for path in sorted(root_path.rglob("*")):
            if path.is_file() and (path.suffix.lower() == ".sql" or path.name.lower().endswith(".sql.gz")) and path.stat().st_size <= MAX_DUMP_BYTES:
                paths.append(path)
            if len(paths) >= 20:
                break
    artifacts = []
    total_rows = 0
    table_count = 0
    maccms = False
    errors = []
    for source_path in paths:
        try:
            text = read_dump(source_path)
            tables, metadata = parse_sql_dump_text(text)
            maccms = maccms or bool(metadata.get("maccms_detected"))
            for table, rows in tables.items():
                if max_rows_per_table:
                    rows = rows[:max_rows_per_table]
                safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", table)[:120] or "table"
                out = output_dir / f"sqldump_{safe}.jsonl"
                with out.open("w", encoding="utf-8") as handle:
                    for row_index, row in enumerate(rows):
                        row = dict(row)
                        row["_source_file"] = source_path.name
                        row["_table"] = table
                        row["_row_index"] = row_index
                        handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
                parser = "sqldump-maccms" if table.startswith("mac_") else "sqldump"
                cur = conn.execute(
                    """
                    INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json)
                    VALUES(?,?,?,?,?,?,?,?,?,?)
                    """,
                    (case_id, evidence_id, job_id, "database_analysis", parser, f"sqldump_{table}", len(rows), str(out), utc_now(), json.dumps({"table": table, **metadata}, ensure_ascii=False)),
                )
                artifacts.append({"artifact_id": int(cur.lastrowid), "name": f"sqldump_{table}", "row_count": len(rows)})
                total_rows += len(rows)
                table_count += 1
        except Exception as exc:
            errors.append({"file": str(source_path), "error": str(exc)[:500]})
    conn.commit()
    result = {"output_dir": str(output_dir), "files": len(paths), "table_count": table_count, "total_rows": total_rows, "maccms_detected": maccms, "artifacts": artifacts, "errors": errors}
    status = "completed" if artifacts else ("failed" if errors else "completed")
    update_job(conn, job_id, status=status, progress=100, message=f"完成，{table_count} 张表，{total_rows} 行", result=result, error=json.dumps(errors, ensure_ascii=False) if errors else None)
    audit(conn, "sqldump.parse", {"job_id": job_id, "tables": table_count, "rows": total_rows, "maccms": maccms})
    return {"job_id": job_id, "status": status, **result}

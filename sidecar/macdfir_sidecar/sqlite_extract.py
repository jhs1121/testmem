from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job


def json_value(value: Any) -> Any:
    if isinstance(value, bytes):
        try:
            return value.decode("utf-8")
        except UnicodeDecodeError:
            return {"type": "bytes", "hex": value.hex(), "length": len(value)}
    return value


def integer_ip_text(value: int) -> str:
    if not 0 <= int(value) <= 0xFFFFFFFF:
        return ""
    number = int(value)
    return ".".join(str((number >> shift) & 0xFF) for shift in (24, 16, 8, 0))


def quote_identifier(value: str) -> str:
    return '"' + value.replace('"', '""') + '"'


def extract_sqlite_database(case_path: str, evidence_id: int, max_rows_per_table: int = 100000) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    db_path = Path(evidence["path"])
    if not db_path.is_file():
        raise ValueError("SQLite 提取需要文件证据")
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "sqlite:extract", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=10, message="枚举 SQLite 表结构")

    artifacts = []
    total_rows = 0
    errors = []
    try:
        source = sqlite3.connect(str(db_path))
        source.row_factory = sqlite3.Row
        table_rows = source.execute(
            "SELECT name,sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).fetchall()
        for table_index, table in enumerate(table_rows):
            table_name = str(table["name"])
            safe_name = "".join(char if char.isalnum() or char in "._-" else "_" for char in table_name)[:120] or "table"
            output_path = output_dir / f"sqlite_{safe_name}.jsonl"
            row_count = 0
            columns: list[str] = []
            try:
                cursor = source.execute(f"SELECT * FROM {quote_identifier(table_name)} LIMIT ?", (int(max_rows_per_table),))
                columns = [item[0] for item in cursor.description or []]
                with output_path.open("w", encoding="utf-8") as handle:
                    for row in cursor:
                        value = {columns[index]: json_value(row[index]) for index in range(len(columns))}
                        semantic_values = {}
                        for column_index, column in enumerate(columns):
                            raw = row[column_index]
                            lowered_column = column.lower()
                            if isinstance(raw, int) and (lowered_column == "ip" or lowered_column.endswith("_ip") or "ipaddr" in lowered_column or "ip_int" in lowered_column):
                                dotted = integer_ip_text(raw)
                                if dotted:
                                    semantic_values[f"{column}_inet_ntoa"] = dotted
                        value.update(semantic_values)
                        handle.write(json.dumps(value, ensure_ascii=False, default=str) + "\n")
                        row_count += 1
            except sqlite3.Error as exc:
                errors.append({"table": table_name, "error": str(exc)})
                continue
            cur = conn.execute(
                """
                INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
                VALUES(?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    case_id,
                    evidence_id,
                    job_id,
                    "database_analysis",
                    "sqlite",
                    f"sqlite_{table_name}",
                    row_count,
                    str(output_path),
                    utc_now(),
                    json.dumps({"table": table_name, "columns": columns, "schema": table["sql"] or ""}, ensure_ascii=False),
                ),
            )
            artifacts.append({"artifact_id": int(cur.lastrowid), "name": f"sqlite_{table_name}", "row_count": row_count, "columns": columns})
            total_rows += row_count
            progress = 10 + int(((table_index + 1) / max(1, len(table_rows))) * 80)
            update_job(conn, job_id, status="running", progress=progress, message=f"已提取 {table_name}")
        source.close()
    except sqlite3.Error as exc:
        update_job(conn, job_id, status="failed", progress=100, message="SQLite 打开失败", error=str(exc))
        return {"job_id": job_id, "status": "failed", "error": str(exc)}
    conn.commit()
    result = {
        "table_count": len(table_rows) if "table_rows" in locals() else 0,
        "artifact_count": len(artifacts),
        "total_rows": total_rows,
        "artifacts": artifacts,
        "errors": errors,
        "output_dir": str(output_dir),
    }
    status = "completed" if artifacts or not errors else "failed"
    update_job(
        conn,
        job_id,
        status=status,
        progress=100,
        message=f"完成，{result['table_count']} 张表，{total_rows} 行",
        result=result,
        error=json.dumps(errors, ensure_ascii=False) if errors else None,
    )
    audit(conn, "sqlite.extract", {"job_id": job_id, "tables": result["table_count"], "rows": total_rows})
    return {"job_id": job_id, "status": status, **result}

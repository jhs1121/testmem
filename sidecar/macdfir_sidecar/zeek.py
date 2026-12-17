from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

MAX_ROWS_PER_FILE = 200000
MAX_FILES = 100


def parse_json_zeek_log(path: Path, max_rows: int = MAX_ROWS_PER_FILE) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    stream_counts: dict[str, int] = {}
    fields: set[str] = set()
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(row, dict):
                continue
            row["_source_file"] = path.name
            stream = str(row.get("@stream") or row.get("_path") or "json")
            row["_zeek_stream"] = stream
            stream_counts[stream] = stream_counts.get(stream, 0) + 1
            fields.update(str(key) for key in row.keys())
            rows.append(row)
            if len(rows) >= max_rows:
                break
    return rows, {"format": "json-lines", "stream_counts": stream_counts, "fields": sorted(fields)[:200], "field_count": len(fields), "truncated": len(rows) >= max_rows}


def parse_zeek_log(path: Path, max_rows: int = MAX_ROWS_PER_FILE) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    try:
        with path.open("rb") as probe:
            first = probe.read(4096).lstrip()
            if first.startswith(b"{"):
                return parse_json_zeek_log(path, max_rows)
    except OSError:
        pass
    separator = "\t"
    set_separator = ","
    empty_field = "(empty)"
    unset_field = "-"
    fields: list[str] = []
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.rstrip("\n")
            if line.startswith("#separator"):
                try:
                    separator = line.split(None, 1)[1].encode("utf-8").decode("unicode_escape")
                except Exception:
                    separator = "\t"
                continue
            if line.startswith("#set_separator"):
                parts = line.split(separator)
                if len(parts) > 1:
                    set_separator = parts[1]
                continue
            if line.startswith("#empty_field"):
                parts = line.split(separator)
                if len(parts) > 1:
                    empty_field = parts[1]
                continue
            if line.startswith("#unset_field"):
                parts = line.split(separator)
                if len(parts) > 1:
                    unset_field = parts[1]
                continue
            if line.startswith("#fields"):
                fields = line.split(separator)[1:]
                continue
            if line.startswith("#") or not line.strip() or not fields:
                continue
            values = line.split(separator)
            row = {field: values[index] if index < len(values) else unset_field for index, field in enumerate(fields)}
            for key, value in list(row.items()):
                if value == unset_field:
                    row[key] = None
                elif value == empty_field:
                    row[key] = ""
                elif isinstance(value, str) and set_separator in value and key not in {"uid", "ts"}:
                    row[key] = value.split(set_separator)
            row["_source_file"] = path.name
            rows.append(row)
            if len(rows) >= max_rows:
                break
    metadata = {"fields": fields, "field_count": len(fields), "truncated": len(rows) >= max_rows}
    return rows, metadata


def run_zeek_scan(case_path: str, evidence_id: int, max_files: int = MAX_FILES, timeout: int = 600) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    source = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "zeek:scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=5, message="扫描 Zeek/Bro 日志")
    candidates: list[Path] = []
    if source.is_file() and source.suffix.lower() in {".log", ".tsv"}:
        candidates = [source]
    elif source.is_dir():
        for path in sorted(source.rglob("*")):
            if len(candidates) >= max_files:
                break
            if path.is_file() and (path.name.endswith(".log") or "zeek" in str(path.parent).lower() or "bro" in str(path.parent).lower()):
                try:
                    with path.open("rb") as handle:
                        prefix = handle.read(4096).lstrip()
                        if prefix.startswith(b"#separator") or (prefix.startswith(b"{") and b"\"@stream\"" in prefix[:300]):
                            candidates.append(path)
                except OSError:
                    continue
    rows_written = 0
    files_written = 0
    summaries = []
    artifact_ids = []
    try:
        for path in candidates[:max_files]:
            rows, metadata = parse_zeek_log(path)
            if not rows:
                continue
            safe_name = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in path.name)[:100]
            output_path = output_dir / f"zeek_{safe_name}.jsonl"
            with output_path.open("w", encoding="utf-8") as handle:
                for row in rows:
                    handle.write(json.dumps(row, ensure_ascii=False) + "\n")
            log_type = path.name.split(".", 1)[0] or "unknown"
            cur = conn.execute(
                """
                INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
                VALUES(?,?,?,?,?,?,?,?,?,?)
                """,
                (case_id, evidence_id, job_id, "zeek_logs", "zeek-parser", f"Zeek {log_type}", len(rows), str(output_path), utc_now(), json.dumps(metadata, ensure_ascii=False)),
            )
            artifact_ids.append(int(cur.lastrowid))
            rows_written += len(rows)
            files_written += 1
            summaries.append({"file": str(path), "rows": len(rows), "type": log_type, **metadata})
        conn.commit()
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="Zeek 扫描失败", error=str(exc)[-2000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-2000:]}
    status = "completed"
    result = {"job_id": job_id, "status": status, "row_count": rows_written, "files": files_written, "artifact_ids": artifact_ids, "summaries": summaries, "skipped": rows_written == 0}
    update_job(conn, job_id, status=status, progress=100, message=f"完成，{files_written} 个 Zeek 日志 / {rows_written} 行" if rows_written else "未发现 Zeek 日志，跳过", result=result)
    audit(conn, "zeek.scan", {"job_id": job_id, "rows": rows_written, "files": files_written})
    return result

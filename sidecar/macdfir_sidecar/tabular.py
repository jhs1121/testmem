from __future__ import annotations

import csv
import json
import re
from pathlib import Path
from typing import Any

from .db import connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

TABULAR_EXTENSIONS = {".csv", ".tsv"}
KEYWORDS = ["password", "passwd", "secret", "token", "key", "flag", "invoice", "offshore", "routing", "account", "金额", "密码", "密钥", "发票", "账户", "洗钱"]
TIMESTAMP_RE = re.compile(r"^(?:\d{4}[-/]\d{1,2}[-/]\d{1,2}|\d{1,2}[-/]\d{1,2}[-/]\d{2,4}|\d{10}(?:\.\d+)?)(?:[ T]\d{1,2}:\d{2}(?::\d{2}(?:\.\d+)?)?)?")


def tabular_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if target.suffix.lower() in TABULAR_EXTENSIONS else []
    return sorted(path for path in target.rglob("*") if path.is_file() and path.suffix.lower() in TABULAR_EXTENSIONS)


def infer_kind(value: str) -> str:
    text = value.strip()
    if not text:
        return "empty"
    if re.fullmatch(r"[-+]?\d+", text):
        return "integer"
    if re.fullmatch(r"[-+]?(?:\d+\.\d*|\d*\.\d+)", text):
        return "float"
    if TIMESTAMP_RE.match(text):
        return "timestamp-like"
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", text):
        return "ipv4"
    if re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text):
        return "email"
    if re.fullmatch(r"\+?[0-9][0-9 .()\-]{6,24}", text):
        return "phone-like"
    return "text"


def scan_tabular(target: Path, max_files: int = 500, max_rows_per_file: int = 200000) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    files = tabular_files(target)[:max_files]
    total_data_rows = 0
    for path in files:
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        if len(raw) > 256 * 1024 * 1024:
            rows.append({"kind": "tabular_error", "file": str(path), "error": "file too large"})
            continue
        text = raw.decode("utf-8-sig", errors="replace")
        sample = text[:8192]
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",\t;|")
        except csv.Error:
            dialect = csv.excel_tab if path.suffix.lower() == ".tsv" else csv.excel
        reader = csv.reader(text.splitlines(), dialect)
        try:
            header = next(reader)
        except StopIteration:
            rows.append({"kind": "tabular_summary", "file": str(path), "rows": 0, "columns": 0, "error": "empty"})
            continue
        header = [item.strip() or f"column_{index+1}" for index, item in enumerate(header)]
        column_stats = [{"name": name, "kinds": {}, "non_empty": 0, "examples": []} for name in header]
        keyword_hits = []
        row_count = 0
        for record in reader:
            row_count += 1
            if row_count > max_rows_per_file:
                break
            if len(record) < len(header):
                record = record + [""] * (len(header) - len(record))
            row_text = " ".join(record)
            lowered = row_text.lower()
            if len(keyword_hits) < 500 and any(keyword in lowered for keyword in KEYWORDS):
                keyword_hits.append({"row_number": row_count + 1, "row": {header[index]: record[index] if index < len(record) else "" for index in range(len(header))}})
            for index, value in enumerate(record[:len(header)]):
                value = value.strip()
                if not value:
                    continue
                stat = column_stats[index]
                stat["non_empty"] += 1
                kind = infer_kind(value)
                stat["kinds"][kind] = stat["kinds"].get(kind, 0) + 1
                if len(stat["examples"]) < 5 and value not in stat["examples"]:
                    stat["examples"].append(value[:200])
        total_data_rows += row_count
        rows.append({
            "kind": "tabular_summary",
            "file": str(path),
            "delimiter": "\\t" if dialect.delimiter == "\t" else dialect.delimiter,
            "rows": row_count,
            "columns": len(header),
            "headers": header,
            "column_profiles": [{**stat, "dominant_kind": max(stat["kinds"], key=stat["kinds"].get) if stat["kinds"] else "empty"} for stat in column_stats],
            "keyword_hit_count": len(keyword_hits),
        })
        for hit in keyword_hits:
            rows.append({"kind": "tabular_keyword_hit", "file": str(path), **hit})
    return rows, {"files": len(files), "data_rows": total_data_rows, "keyword_hits": sum(row.get("keyword_hit_count", 0) for row in rows if row.get("kind") == "tabular_summary")}


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def run_tabular_scan(case_path: str, evidence_id: int, max_files: int = 500) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    target = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "tabular:scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=25, message="解析 CSV/TSV 表格结构与金融/凭据关键词")
    try:
        rows, summary = scan_tabular(target, max_files=max_files)
        rows_path = output_dir / "tabular_rows.jsonl"
        write_jsonl(rows_path, rows)
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (case_id, evidence_id, job_id, "tabular_data", "tabular-scan", "CSV/TSV Tabular Data", len(rows), str(rows_path), utc_now(), json.dumps(summary, ensure_ascii=False)),
        )
        conn.commit()
        result = {"artifact_id": int(cur.lastrowid), "row_count": len(rows), "output_dir": str(output_dir), **summary}
        update_job(conn, job_id, status="completed", progress=100, message=f"完成，{summary['files']} 个表格，{summary['data_rows']} 行", result=result)
        return {"job_id": job_id, "status": "completed", **result}
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="表格解析失败", error=str(exc)[-4000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-4000:]}

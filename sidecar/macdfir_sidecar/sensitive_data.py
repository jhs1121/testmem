from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from .db import connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
PHONE_RE = re.compile(r"\b\d{11,15}\b")
LONG_DIGIT_RE = re.compile(r"\b\d{15,18}\b")
TEXT_EXTENSIONS = {".txt", ".log", ".csv", ".tsv", ".json", ".xml", ".html", ".htm", ".md", ".ini", ".conf", ".yaml", ".yml"}


def candidate_files(target: Path, max_files: int = 300) -> list[Path]:
    if target.is_file():
        return [target]
    files: list[Path] = []
    for path in sorted(target.rglob("*")):
        if len(files) >= max_files:
            break
        if not path.is_file() or path.suffix.lower() not in TEXT_EXTENSIONS:
            continue
        try:
            if path.stat().st_size <= 64 * 1024 * 1024:
                files.append(path)
        except OSError:
            pass
    return files


def md5_join(values: list[str]) -> str:
    return hashlib.md5(",".join(values).encode()).hexdigest()


def scan_sensitive_data(target: Path, max_files: int = 300, max_rows: int = 100000) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    all_values: dict[str, list[str]] = {"email": [], "ipv4": [], "phone_or_id_11_15": [], "long_digit_15_18": []}
    files = candidate_files(target, max_files=max_files)
    scanned_files = 0
    for path in files:
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if len(data) > 64 * 1024 * 1024:
            continue
        sample = data[:8192]
        if path.suffix.lower() not in TEXT_EXTENSIONS and b"\x00" in sample:
            continue
        text = data.decode("utf-8", errors="replace")
        scanned_files += 1
        found = {
            "email": EMAIL_RE.findall(text),
            "ipv4": IP_RE.findall(text),
            "phone_or_id_11_15": PHONE_RE.findall(text),
            "long_digit_15_18": LONG_DIGIT_RE.findall(text),
        }
        file_counts: dict[str, int] = {}
        for kind, values in found.items():
            file_counts[kind] = len(values)
            all_values[kind].extend(values)
            if len(rows) < max_rows:
                rows.append({
                    "kind": "sensitive_data_file_summary",
                    "file": str(path),
                    "email_count": len(found["email"]),
                    "ipv4_count": len(found["ipv4"]),
                    "phone_or_id_11_15_count": len(found["phone_or_id_11_15"]),
                    "long_digit_15_18_count": len(found["long_digit_15_18"]),
                })
            for position, value in enumerate(values):
                if len(rows) >= max_rows:
                    break
                rows.append({"kind": "sensitive_data_value", "file": str(path), "data_type": kind, "ordinal": position, "value": value})
    counts = {kind: len(values) for kind, values in all_values.items()}
    type_md5 = {kind: md5_join(values) for kind, values in all_values.items()}
    combined_source = type_md5["email"] + type_md5["ipv4"] + type_md5["phone_or_id_11_15"] + type_md5["long_digit_15_18"]
    combined_md5 = hashlib.md5(combined_source.encode()).hexdigest()
    summary = {
        "files": len(files),
        "scanned_files": scanned_files,
        **{f"{kind}_count": count for kind, count in counts.items()},
        **{f"{kind}_md5": value for kind, value in type_md5.items()},
        "combined_sensitive_md5": combined_md5,
        "answer_candidate": f"flag{{{combined_md5}}}" if any(counts.values()) else "",
    }
    rows.insert(0, {"kind": "sensitive_data_batch_summary", **summary})
    return rows[:max_rows], summary


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def run_sensitive_data_scan(case_path: str, evidence_id: int, max_files: int = 300) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    target = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "sensitive-data:scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=25, message="提取混合文本中的邮箱、IP、手机号/证件号并计算批量哈希")
    try:
        rows, summary = scan_sensitive_data(target, max_files=max_files)
        rows_path = output_dir / "sensitive_data_rows.jsonl"
        write_jsonl(rows_path, rows)
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (case_id, evidence_id, job_id, "sensitive_data", "sensitive-data-scan", "Sensitive Data Extraction", len(rows), str(rows_path), utc_now(), json.dumps(summary, ensure_ascii=False)),
        )
        conn.commit()
        result = {"artifact_id": int(cur.lastrowid), "row_count": len(rows), "output_dir": str(output_dir), **summary}
        update_job(conn, job_id, status="completed", progress=100, message="敏感数据提取完成", result=result)
        return {"job_id": job_id, "status": "completed", **result}
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="敏感数据提取失败", error=str(exc)[-4000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-4000:]}

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Iterator

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

PATTERNS: dict[str, bytes] = {
    "url": rb"https?://[^\s\"'<>\)\]]{4,300}",
    "email": rb"\b[A-Za-z0-9._%+-]{1,80}@[A-Za-z0-9.-]{2,120}\.[A-Za-z]{2,20}\b",
    "ipv4": rb"\b(?:(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\b",
    "domain": rb"\b(?:[a-zA-Z0-9-]{1,63}\.){1,4}(?:com|net|org|cn|io|top|xyz|info|biz|me|cc|ru|su|vip)\b",
    "md5": rb"\b[a-fA-F0-9]{32}\b",
    "sha1": rb"\b[a-fA-F0-9]{40}\b",
    "sha256": rb"\b[a-fA-F0-9]{64}\b",
    "btc_address": rb"\b(?:bc1[a-zA-HJ-NP-Z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b",
    "flag": rb"(?:flag|FLAG|ctf|CTF)\{[^\r\n}]{1,160}\}",
}
COMPILED = {name: re.compile(pattern) for name, pattern in PATTERNS.items()}


def iter_scan_files(path: Path, max_file_bytes: int = 512 * 1024 * 1024) -> Iterator[Path]:
    if path.is_file():
        if path.stat().st_size <= max_file_bytes:
            yield path
        return
    for child in sorted(path.rglob("*")):
        if child.is_file():
            try:
                if child.stat().st_size <= max_file_bytes:
                    yield child
            except OSError:
                continue


def scan_file(path: Path, chunk_size: int = 4 * 1024 * 1024, overlap: int = 512) -> Counter[tuple[str, str]]:
    found: Counter[tuple[str, str]] = Counter()
    with path.open("rb") as handle:
        previous = b""
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            data = previous + chunk
            for name, pattern in COMPILED.items():
                for match in pattern.finditer(data):
                    try:
                        value = match.group(0).decode("utf-8", "replace")
                    except UnicodeDecodeError:
                        continue
                    found[(name, value)] += 1
            previous = data[-overlap:]
    return found


def extract_iocs(case_path: str, evidence_id: int, max_file_bytes: int = 512 * 1024 * 1024) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "builtin:ioc_extract", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=5, message="扫描 IOC")
    evidence_path = Path(evidence["path"])
    rows_path = output_dir / "rows.jsonl"
    total_found: Counter[tuple[str, str]] = Counter()
    scanned_files = 0
    for file_path in iter_scan_files(evidence_path, max_file_bytes=max_file_bytes):
        scanned_files += 1
        for key, count in scan_file(file_path).items():
            total_found[key] += count
    with rows_path.open("w", encoding="utf-8") as handle:
        for (ioc_type, value), count in sorted(total_found.items()):
            handle.write(json.dumps({"type": ioc_type, "value": value, "count": count}, ensure_ascii=False) + "\n")
    row_count = len(total_found)
    cur = conn.execute(
        """
        INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
        VALUES(?,?,?,?,?,?,?,?,?,?)
        """,
        (
            case_id,
            evidence_id,
            job_id,
            "ioc_extraction",
            "builtin",
            "IOC Extractor",
            row_count,
            str(rows_path),
            utc_now(),
            json.dumps({"scanned_files": scanned_files}, ensure_ascii=False),
        ),
    )
    conn.commit()
    result = {"artifact_id": int(cur.lastrowid), "row_count": row_count, "scanned_files": scanned_files}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{row_count} 个唯一 IOC", result=result)
    audit(conn, "ioc.extract", {"job_id": job_id, "rows": row_count, "scanned_files": scanned_files})
    return {"job_id": job_id, "status": "completed", **result}

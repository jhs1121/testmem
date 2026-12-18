from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .db import connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

FRAGMENT_NAME = re.compile(r"(?:^|[^a-z0-9])(?:part|fragment|frag|piece)[-_ ]?(\d{1,4})(?:[^0-9]|$)", re.I)
FLAG_RE = re.compile(r"[A-Za-z0-9_]{2,32}\{[A-Za-z0-9_!@#$%^&*+=:;,.?/\\|-]{4,160}\}")


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def scan_fragments(target: Path, max_file_bytes: int = 1024 * 1024, max_files: int = 1000) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not target.is_dir():
        return rows, {"fragment_sets": 0, "files": 0}
    grouped: dict[str, list[tuple[int, Path, bytes]]] = {}
    scanned = 0
    for path in sorted(target.rglob("*")):
        if scanned >= max_files:
            break
        if not path.is_file() or path.stat().st_size > max_file_bytes or path.stat().st_size == 0:
            continue
        match = FRAGMENT_NAME.search(path.name)
        if not match:
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        scanned += 1
        key = str(path.parent)
        grouped.setdefault(key, []).append((int(match.group(1)), path, data))
    sets = 0
    for directory, parts in sorted(grouped.items()):
        unique: dict[int, tuple[Path, bytes]] = {}
        for index, path, data in parts:
            unique.setdefault(index, (path, data))
        if len(unique) < 2:
            continue
        ordered = [unique[index] for index in sorted(unique)]
        contiguous = sorted(unique) == list(range(min(unique), max(unique) + 1))
        combined = b"".join(data for _path, data in ordered)
        text = combined.decode("utf-8", "replace").strip()
        flags = FLAG_RE.findall(text)
        rows.append({
            "kind": "fragment_reassembly",
            "directory": directory,
            "part_count": len(ordered),
            "indexes": sorted(unique),
            "contiguous": contiguous,
            "files": [str(path) for path, _data in ordered],
            "combined_size": len(combined),
            "combined_text": text[:20000],
            "flag_candidates": flags,
        })
        sets += 1
    rows.insert(0, {"kind": "fragment_scan_summary", "fragment_sets": sets, "files": scanned}) if rows or scanned else None
    return rows, {"fragment_sets": sets, "files": scanned}


def run_fragment_scan(case_path: str, evidence_id: int, max_files: int = 1000) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    target = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "fragments:scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=25, message="重组 part/fragment 分片文件")
    try:
        rows, summary = scan_fragments(target, max_files=max_files)
        rows_path = output_dir / "fragment_rows.jsonl"
        write_jsonl(rows_path, rows)
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (case_id, evidence_id, job_id, "fragment_reassembly", "fragment-scan", "Fragment File Reassembly", len(rows), str(rows_path), utc_now(), json.dumps(summary, ensure_ascii=False)),
        )
        conn.commit()
        result = {"artifact_id": int(cur.lastrowid), "row_count": len(rows), "output_dir": str(output_dir), **summary}
        update_job(conn, job_id, status="completed", progress=100, message=f"完成，{summary['fragment_sets']} 个分片组", result=result)
        return {"job_id": job_id, "status": "completed", **result}
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="分片重组失败", error=str(exc)[-4000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-4000:]}

from __future__ import annotations

import json
import sqlite3
import string
from pathlib import Path
from typing import Any

from .db import connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

PRINTABLE = set(bytes(string.printable, "ascii")) - {0x0b, 0x0c}


def read_hex(path: str, offset: int = 0, length: int = 4096) -> dict[str, Any]:
    file_path = Path(path).expanduser().resolve()
    if not file_path.is_file():
        raise ValueError(f"文件不存在：{file_path}")
    length = max(16, min(int(length), 1024 * 1024))
    offset = max(0, int(offset))
    with file_path.open("rb") as handle:
        handle.seek(offset)
        data = handle.read(length)
    rows = []
    for row_offset in range(0, len(data), 16):
        chunk = data[row_offset:row_offset + 16]
        hex_bytes = " ".join(f"{byte:02x}" for byte in chunk)
        ascii_text = "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in chunk)
        rows.append({"offset": offset + row_offset, "hex": hex_bytes, "ascii": ascii_text})
    return {"path": str(file_path), "offset": offset, "length": len(data), "size": file_path.stat().st_size, "rows": rows}


def sqlite_tables(path: str) -> dict[str, Any]:
    file_path = Path(path).expanduser().resolve()
    if not file_path.is_file():
        raise ValueError(f"SQLite 文件不存在：{file_path}")
    conn = sqlite3.connect(f"file:{file_path}?mode=ro", uri=True)
    try:
        rows = conn.execute("SELECT name, type FROM sqlite_master WHERE type IN ('table','view') ORDER BY type, name").fetchall()
        result = []
        for name, object_type in rows:
            count = None
            if object_type == "table":
                try:
                    escaped_name = name.replace('"', '""')
                    count = conn.execute(f'SELECT COUNT(*) FROM "{escaped_name}"').fetchone()[0]
                except sqlite3.Error:
                    count = None
            result.append({"name": name, "type": object_type, "rows": count})
        return {"path": str(file_path), "tables": result}
    finally:
        conn.close()


def sqlite_query(path: str, query: str, limit: int = 500) -> dict[str, Any]:
    file_path = Path(path).expanduser().resolve()
    if not file_path.is_file():
        raise ValueError(f"SQLite 文件不存在：{file_path}")
    if not query.strip().lower().startswith(("select", "with", "pragma")):
        raise ValueError("只允许 SELECT / WITH / PRAGMA 只读查询")
    conn = sqlite3.connect(f"file:{file_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(query).fetchmany(max(1, min(int(limit), 5000)))
        return {
            "path": str(file_path),
            "columns": rows[0].keys() if rows else [],
            "rows": [dict(row) for row in rows],
            "count": len(rows),
        }
    finally:
        conn.close()


def extract_strings(path: str, min_length: int = 6, offset: int = 0, length: int = 16 * 1024 * 1024) -> dict[str, Any]:
    file_path = Path(path).expanduser().resolve()
    if not file_path.is_file():
        raise ValueError(f"文件不存在：{file_path}")
    length = max(1024, min(int(length), 256 * 1024 * 1024))
    min_length = max(4, min(int(min_length), 128))
    strings = []
    current = bytearray()
    current_offset = 0
    with file_path.open("rb") as handle:
        handle.seek(max(0, int(offset)))
        data = handle.read(length)
    for index, byte in enumerate(data):
        if byte in PRINTABLE and byte not in {ord("\n"), ord("\r"), ord("\t")}:
            if not current:
                current_offset = index
            current.append(byte)
        else:
            if len(current) >= min_length:
                strings.append({"offset": int(offset) + current_offset, "text": current.decode("utf-8", "replace")})
            current = bytearray()
    if len(current) >= min_length:
        strings.append({"offset": int(offset) + current_offset, "text": current.decode("utf-8", "replace")})
    return {"path": str(file_path), "count": len(strings), "strings": strings[:5000]}


def file_entropy(path: str, chunk_size: int = 1024 * 1024) -> dict[str, Any]:
    import math

    file_path = Path(path).expanduser().resolve()
    if not file_path.is_file():
        raise ValueError(f"文件不存在：{file_path}")
    chunks = []
    with file_path.open("rb") as handle:
        offset = 0
        while len(chunks) < 4096:
            data = handle.read(chunk_size)
            if not data:
                break
            counts = [0] * 256
            stride = max(1, len(data) // 65536)
            sample = data[::stride]
            for byte in sample:
                counts[byte] += 1
            entropy = 0.0
            for count in counts:
                if count:
                    probability = count / len(sample)
                    entropy -= probability * math.log2(probability)
            chunks.append({"offset": offset, "size": len(data), "sampled_bytes": len(sample), "entropy": round(entropy, 4)})
            offset += len(data)
    average = round(sum(item["entropy"] for item in chunks) / len(chunks), 4) if chunks else 0
    return {"path": str(file_path), "average_entropy": average, "chunks": chunks}


SIGNATURES = [
    {"type": "jpeg", "extension": ".jpg", "start": b"\xff\xd8\xff", "end": b"\xff\xd9", "end_len": 2, "max_size": 64 * 1024 * 1024},
    {"type": "png", "extension": ".png", "start": b"\x89PNG\r\n\x1a\n", "end": b"IEND", "end_len": 8, "max_size": 64 * 1024 * 1024},
    {"type": "gif", "extension": ".gif", "start": b"GIF8", "end": b"\x3b", "end_len": 1, "max_size": 32 * 1024 * 1024},
    {"type": "pdf", "extension": ".pdf", "start": b"%PDF-", "end": b"%%EOF", "end_len": 5, "max_size": 128 * 1024 * 1024},
    {"type": "zip", "extension": ".zip", "start": b"PK\x03\x04", "end": b"PK\x05\x06", "end_len": 22, "max_size": 256 * 1024 * 1024},
]


def write_carving_analyst_handoff(job_output_dir: Path, rows: list[dict[str, Any]], source: Path) -> dict[str, int]:
    """Write a compact manual-analysis index for carved objects."""
    handoff_rows = []
    for row in rows:
        output_file = str(row.get("output_file") or "")
        try:
            relative = str(Path(output_file).relative_to(job_output_dir))
        except Exception:
            relative = output_file
        carve_type = str(row.get("type") or "")
        next_steps = []
        if carve_type in {"jpeg", "png", "gif"}:
            next_steps.append("open the carved image visually and run media stego/OCR analysis if content is not immediately readable")
        elif carve_type == "zip":
            next_steps.append("inspect/extract the carved archive; nested archives may need recursive extraction")
        elif carve_type == "pdf":
            next_steps.append("open the carved PDF and inspect embedded/incremental objects if visible content is incomplete")
        handoff_rows.append({**row, "relative_file": relative, "manual_next_steps": next_steps})
    payload = {"source": str(source), "carved_count": len(rows), "rows": handoff_rows}
    (job_output_dir / "carving_analyst_handoff.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = [
        "# File Carving Analyst Handoff",
        "",
        f"- source: `{source}`",
        f"- carved objects: {len(rows)}",
        "",
        "Paths are relative to this carving job output directory. Offsets refer to bytes in the original evidence and can be used for manual hex-level continuation.",
        "",
        "| file | type | offset | end | size | sha256 | manual continuation |",
        "|---|---|---:|---:|---:|---|---|",
    ]
    for row in handoff_rows[:500]:
        lines.append(f"| `{row['relative_file']}` | {row['type']} | {row['offset']} | {row['end']} | {row['size']} | `{row['sha256']}` | {'; '.join(row['manual_next_steps'])} |")
    (job_output_dir / "carving_analyst_handoff.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"rows": len(rows)}


def carve_evidence(case_path: str, evidence_id: int, max_scan_bytes: int = 512 * 1024 * 1024, max_hits: int = 500) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    source = Path(evidence["path"]).expanduser().resolve()
    if not source.is_file():
        raise ValueError("文件雕刻目前需要文件型证据，不能直接扫描目录")
    if source.stat().st_size > max_scan_bytes:
        raise ValueError(f"文件超过当前扫描上限 {max_scan_bytes} bytes；可先截取或调大 max_scan_bytes")
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "builtin:file_carve", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}" / "carved"
    output_dir.mkdir(parents=True, exist_ok=True)
    rows_path = output_dir.parent / "rows.jsonl"
    update_job(conn, job_id, status="running", progress=10, message="扫描文件签名")
    data = source.read_bytes()
    rows = []
    count = 0
    for signature in SIGNATURES:
        position = 0
        while count < max_hits:
            start = data.find(signature["start"], position)
            if start < 0:
                break
            end_marker = data.find(signature["end"], start + len(signature["start"]))
            if end_marker < 0:
                break
            end = end_marker + signature["end_len"]
            if end - start > signature["max_size"]:
                position = start + len(signature["start"])
                continue
            count += 1
            name = f"{signature['type']}_{start:x}_{end:x}{signature['extension']}"
            output_path = output_dir / name
            output_path.write_bytes(data[start:end])
            rows.append(
                {
                    "type": signature["type"],
                    "offset": start,
                    "end": end,
                    "size": end - start,
                    "output_file": str(output_path),
                    "sha256": __import__("hashlib").sha256(data[start:end]).hexdigest(),
                }
            )
            position = end
    handoff_stats = write_carving_analyst_handoff(output_dir.parent, rows, source)
    with rows_path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    cur = conn.execute(
        """
        INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
        VALUES(?,?,?,?,?,?,?,?,?,?)
        """,
        (
            case_id,
            evidence_id,
            job_id,
            "file_carving",
            "builtin",
            "Carved Files",
            len(rows),
            str(rows_path),
            utc_now(),
            json.dumps({"output_dir": str(output_dir), "max_scan_bytes": max_scan_bytes, "analyst_handoff": handoff_stats}, ensure_ascii=False),
        ),
    )
    conn.commit()
    result = {"artifact_id": int(cur.lastrowid), "row_count": len(rows), "output_dir": str(output_dir)}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，提取 {len(rows)} 个对象", result=result)
    return {"job_id": job_id, "status": "completed", **result}

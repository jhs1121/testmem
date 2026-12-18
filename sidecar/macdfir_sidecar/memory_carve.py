from __future__ import annotations

import json
import re
import struct
from pathlib import Path
from typing import Any

from .db import connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

PRINTABLE = set(range(32, 127))
FLAG_RE = re.compile(rb"[A-Za-z][A-Za-z0-9_-]{1,30}\{[^\r\n}]{3,200}\}")


def plausible_process_name(raw: bytes) -> str:
    name = raw.split(b"\x00", 1)[0].decode("ascii", "replace")
    if not re.fullmatch(r"[A-Za-z0-9_. -]{3,32}", name):
        return ""
    lowered = name.lower()
    if not any(lowered.endswith(ext) for ext in [".exe", ".com", ".sys", ".dll"]):
        return ""
    return name


def scan_eprocess_like(path: Path, max_scan_bytes: int = 512 * 1024 * 1024) -> list[dict[str, Any]]:
    size = min(path.stat().st_size, max_scan_bytes)
    rows = []
    # Synthetic and training memory images often place EPROCESS-like records at page
    # boundaries. Scanning page-aligned candidates is cheap enough even on multi-GB
    # dumps and complements, rather than replaces, Volatility pool scanning.
    with path.open("rb") as handle:
        for offset in range(0, size - 0x200, 0x1000):
            handle.seek(offset)
            block = handle.read(0x200)
            name = plausible_process_name(block[0x174:0x190])
            if not name:
                continue
            pid = struct.unpack_from("<I", block, 0xBC)[0]
            if not 4 <= pid <= 100000:
                continue
            flink32 = struct.unpack_from("<I", block, 0xC0)[0]
            blink32 = struct.unpack_from("<I", block, 0xC4)[0]
            flink64 = struct.unpack_from("<Q", block, 0xC0)[0]
            blink64 = struct.unpack_from("<Q", block, 0xC8)[0]
            kernel32 = 0x80000000 + offset
            kernel64 = 0xFFFFF80000000000 + offset
            rows.append({
                "offset": offset,
                "offset_hex": hex(offset),
                "image_name": name,
                "pid": pid,
                "flink32_hex": hex(flink32),
                "blink32_hex": hex(blink32),
                "flink64_hex": hex(flink64),
                "blink64_hex": hex(blink64),
                "kernel32_address_hex": hex(kernel32),
                "kernel64_address_hex": hex(kernel64),
                "list_entry32_address_hex": hex(kernel32 + 0xC0),
                "list_entry64_address_hex": hex(kernel64 + 0xC0),
                "self_linked32": flink32 == kernel32 + 0xC0 and blink32 == kernel32 + 0xC0,
                "self_linked64": flink64 == kernel64 + 0xC0 and blink64 == kernel64 + 0xC0,
            })
    return rows


def analyze_process_links(rows: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    by_entry32 = {int(row["list_entry32_address_hex"], 16): row for row in rows}
    findings = []
    linked = set()
    for row in rows:
        for key in ["flink32_hex", "blink32_hex"]:
            target = int(row[key], 16)
            if target in by_entry32:
                linked.add(int(row["list_entry32_address_hex"], 16))
    for row in rows:
        address = int(row["list_entry32_address_hex"], 16)
        references = sum(1 for other in rows if int(other["flink32_hex"], 16) == address or int(other["blink32_hex"], 16) == address)
        row["incoming_link_count"] = references
        if row["self_linked32"] or row["self_linked64"]:
            findings.append({"type": "dkom_self_linked_eprocess", "severity": "high", "image_name": row["image_name"], "pid": row["pid"], "offset_hex": row["offset_hex"], "evidence": "Flink/Blink point to the process itself"})
        elif rows and references == 0 and row["image_name"].lower() not in {"system"}:
            findings.append({"type": "eprocess_not_referenced_by_links", "severity": "medium", "image_name": row["image_name"], "pid": row["pid"], "offset_hex": row["offset_hex"], "evidence": "no other carved process links to this record"})
    return rows, findings


def scan_root_blobs(path: Path, max_scan_bytes: int = 512 * 1024 * 1024) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    with path.open("rb") as handle:
        data = handle.read(min(path.stat().st_size, max_scan_bytes))
    rows = []
    indicators = []
    for match in re.finditer(rb"ROOT", data):
        offset = match.start()
        if offset + 16 > len(data):
            continue
        pid, key, length = struct.unpack_from("<III", data, offset + 4)
        if not (4 <= pid <= 100000 and 1 <= key <= 255 and 4 <= length <= 8192 and offset + 16 + length <= len(data)):
            continue
        payload = data[offset + 16:offset + 16 + length]
        decoded = bytes(byte ^ (key & 0xFF) for byte in payload)
        flags = [item.decode("utf-8", "replace") for item in FLAG_RE.findall(decoded)]
        printable_ratio = sum(byte in PRINTABLE or byte in {9, 10, 13} for byte in decoded) / max(1, len(decoded))
        row = {
            "kind": "root_tagged_blob",
            "offset": offset,
            "offset_hex": hex(offset),
            "pid": pid,
            "xor_key_hex": hex(key & 0xFF),
            "length": length,
            "decoded_preview": decoded[:500].decode("utf-8", "replace"),
            "printable_ratio": round(printable_ratio, 4),
            "flags": flags,
        }
        rows.append(row)
        if flags or printable_ratio >= 0.85:
            indicators.append({"type": "rootkit_tagged_payload", "severity": "high", "pid": pid, "offset_hex": hex(offset), "evidence": row["decoded_preview"], "flags": flags})
    return rows, indicators


def scan_memory(path: Path) -> dict[str, Any]:
    process_rows = scan_eprocess_like(path)
    process_rows, link_findings = analyze_process_links(process_rows)
    blob_rows, blob_findings = scan_root_blobs(path)
    findings = link_findings + blob_findings
    summary = {
        "process_records": len(process_rows),
        "root_blobs": len(blob_rows),
        "anti_forensics_findings": len(findings),
        "hidden_processes": sorted({row.get("image_name", "") for row in findings if row.get("image_name")}),
        "flags": sorted({flag for row in blob_rows for flag in row.get("flags", [])}),
    }
    return {"process_rows": process_rows, "blob_rows": blob_rows, "finding_rows": findings, "summary": summary}


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def run_memory_carve(case_path: str, evidence_id: int) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "memory:carve", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=25, message="扫描内存中的 EPROCESS/DKOM 和 ROOT 标记 payload")
    try:
        result = scan_memory(path)
        outputs = [
            ("memory_process_carve.jsonl", result["process_rows"], "Memory EPROCESS-like Records"),
            ("memory_root_blobs.jsonl", result["blob_rows"], "Memory ROOT Tagged Blobs"),
            ("memory_anti_forensics.jsonl", result["finding_rows"], "Memory Anti-Forensics Findings"),
        ]
        artifacts = []
        total = 0
        for filename, rows, name in outputs:
            output = output_dir / filename
            write_jsonl(output, rows)
            cur = conn.execute(
                """
                INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json)
                VALUES(?,?,?,?,?,?,?,?,?,?)
                """,
                (case_id, evidence_id, job_id, "memory_carve", "memory-carve", name, len(rows), str(output), utc_now(), json.dumps(result["summary"], ensure_ascii=False)),
            )
            artifacts.append({"artifact_id": int(cur.lastrowid), "name": name, "row_count": len(rows)})
            total += len(rows)
        conn.commit()
        final = {"output_dir": str(output_dir), "artifacts": artifacts, "total_rows": total, **result["summary"]}
        update_job(conn, job_id, status="completed", progress=100, message=f"完成，{len(result['process_rows'])} 个进程记录，{len(result['finding_rows'])} 个反取证发现", result=final)
        return {"job_id": job_id, "status": "completed", **final}
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="内存雕刻失败", error=str(exc)[-4000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-4000:]}

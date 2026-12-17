from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .disk import scan_disk_image
from .evidence import get_evidence, import_evidence, sha256_file, sniff_binary_type
from .jobs import create_job, update_job

CANDIDATE_SUFFIXES = {".img", ".dd", ".bin", ".raw", ".001"}
MAX_AUTO_FILE_BYTES = 256 * 1024 * 1024
SAMPLE_BYTES = 1024 * 1024


def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def xor_sample(path_a: Path, path_b: Path, size: int = SAMPLE_BYTES) -> tuple[bytes, bytes]:
    with path_a.open("rb") as fa, path_b.open("rb") as fb:
        prefix = xor_bytes(fa.read(size), fb.read(size))
    # ext4/3/2 superblock magic is at byte 1080 in the resulting image.
    try:
        with path_a.open("rb") as fa, path_b.open("rb") as fb:
            fa.seek(1080)
            fb.seek(1080)
            ext = xor_bytes(fa.read(2), fb.read(2))
    except OSError:
        ext = b""
    return prefix, ext


def score_xor_sample(prefix: bytes, ext_superblock: bytes = b"") -> tuple[int, str]:
    score = 0
    reasons = []
    if b"mkfs.fat" in prefix[:64] or prefix[54:62] == b"FAT16   " or prefix[82:90] == b"FAT32   ":
        score += 100
        reasons.append("FAT boot sector")
    if prefix[3:11] == b"NTFS    ":
        score += 100
        reasons.append("NTFS boot sector")
    if ext_superblock == b"\x53\xef":
        score += 100
        reasons.append("ext filesystem superblock")
    if len(prefix) >= 512 and prefix[510:512] == b"\x55\xaa":
        partition_types = {prefix[446 + index * 16 + 4] for index in range(4)}
        if partition_types - {0}:
            score += 70
            reasons.append("MBR partition table")
    if len(prefix) >= 520 and prefix[512:520] == b"EFI PART":
        score += 80
        reasons.append("GPT header")
    if prefix.startswith(b"SQLite format 3\x00"):
        score += 60
        reasons.append("SQLite database")
    if prefix.startswith((b"\x7fELF", b"MZ", b"PK\x03\x04")):
        score += 40
        reasons.append("known binary/archive magic")
    return score, ",".join(reasons)


def xor_write(path_a: Path, path_b: Path, output_path: Path, chunk_size: int = 1024 * 1024) -> dict[str, Any]:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    bytes_written = 0
    with path_a.open("rb") as fa, path_b.open("rb") as fb, output_path.open("wb") as out:
        while True:
            chunk_a = fa.read(chunk_size)
            chunk_b = fb.read(chunk_size)
            if not chunk_a or not chunk_b:
                break
            length = min(len(chunk_a), len(chunk_b))
            out.write(xor_bytes(chunk_a[:length], chunk_b[:length]))
            bytes_written += length
    return {
        "path": str(output_path),
        "size_bytes": bytes_written,
        "sha256": sha256_file(output_path) if bytes_written else "",
    }


def recover_xor_pair(case_path: str, evidence_id: int, other_evidence_id: int, execute_scan: bool = True) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    other = get_evidence(case_path, other_evidence_id)
    path_a = Path(evidence["path"]).expanduser().resolve()
    path_b = Path(other["path"]).expanduser().resolve()
    if not path_a.is_file() or not path_b.is_file():
        raise ValueError("XOR 恢复需要两个文件证据")
    root = Path(case_path).expanduser().resolve()
    recovered_dir = root / "recovered"
    output_path = recovered_dir / f"xor_{path_a.stem}_{path_b.stem}.bin"
    result = xor_write(path_a, path_b, output_path)
    detected = sniff_binary_type(output_path) or "file"
    child = import_evidence(case_path, str(output_path), f"XOR恢复 {path_a.name}+{path_b.name}", evidence_type_override=detected if detected != "file" else "")
    scan_result: dict[str, Any] = {"skipped": True}
    if execute_scan and detected == "disk_image":
        try:
            scan_result = scan_disk_image(case_path, int(child["id"]))
        except Exception as exc:
            scan_result = {"status": "failed", "error": str(exc)[-1000:]}
    return {"status": "completed", "output": result, "detected_type": detected, "child_evidence": child, "scan": scan_result}


def scan_xor_pairs(case_path: str, evidence_id: int, max_file_bytes: int = MAX_AUTO_FILE_BYTES) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "disk:xor_recovery_scan", evidence_id)
    output_dir = Path(case_path).expanduser().resolve() / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=20, message="扫描可 XOR 恢复的磁盘碎片")
    rows: list[dict[str, Any]] = []
    try:
        if not path.is_file():
            raise ValueError("XOR 自动恢复需要文件证据")
        size = path.stat().st_size
        if size > max_file_bytes or size < 512:
            raise ValueError("文件过大或过小，跳过自动 XOR 扫描")
        siblings = []
        for sibling in sorted(path.parent.iterdir()):
            if not sibling.is_file() or sibling == path:
                continue
            try:
                sibling_size = sibling.stat().st_size
            except OSError:
                continue
            if sibling_size < 512 or sibling_size > max_file_bytes:
                continue
            if abs(sibling_size - size) > max(512, int(size * 0.02)):
                continue
            if sibling.suffix.lower() not in CANDIDATE_SUFFIXES and path.suffix.lower() not in CANDIDATE_SUFFIXES:
                continue
            siblings.append(sibling)
        candidates = [(path, sibling) for sibling in siblings[:10]]
        recovered = []
        for left, right in candidates:
            sample, ext = xor_sample(left, right)
            score, reason = score_xor_sample(sample, ext)
            row = {"left": str(left), "right": str(right), "score": score, "reason": reason}
            rows.append(row)
            if score < 60:
                continue
            output_path = Path(case_path).expanduser().resolve() / "recovered" / f"xor_{left.stem}_{right.stem}.bin"
            if not output_path.exists() or output_path.stat().st_size == 0:
                output = xor_write(left, right, output_path)
            else:
                output = {"path": str(output_path), "size_bytes": output_path.stat().st_size, "sha256": sha256_file(output_path)}
            detected = sniff_binary_type(output_path) or "file"
            child = import_evidence(case_path, str(output_path), f"XOR恢复 {left.name}+{right.name}", evidence_type_override=detected if detected != "file" else "")
            scan_result: dict[str, Any] = {"skipped": detected != "disk_image"}
            if detected == "disk_image":
                try:
                    scan_result = scan_disk_image(case_path, int(child["id"]))
                except Exception as exc:
                    scan_result = {"status": "failed", "error": str(exc)[-1000:]}
            row.update({"output": output, "detected_type": detected, "child_evidence_id": child["id"], "scan_status": scan_result.get("status", "completed")})
            recovered.append(row)
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="XOR 扫描失败", error=str(exc)[-2000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-2000:]}
    rows_path = output_dir / "xor_recovery.jsonl"
    with rows_path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
    cur = conn.execute(
        """
        INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json)
        VALUES(?,?,?,?,?,?,?,?,?,?)
        """,
        (case_id, evidence_id, job_id, "xor_recovery", "xor-recovery", "XOR Disk Recovery", len(rows), str(rows_path), utc_now(), json.dumps({"recovered": len(recovered)}, ensure_ascii=False)),
    )
    conn.commit()
    result = {"artifact_id": int(cur.lastrowid), "row_count": len(rows), "recovered_count": len(recovered), "recovered": recovered, "output_dir": str(output_dir)}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{len(recovered)} 个候选恢复", result=result)
    audit(conn, "disk.xor_scan", {"job_id": job_id, "recovered": len(recovered)})
    return {"job_id": job_id, "status": "completed", **result}

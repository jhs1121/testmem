from __future__ import annotations

import io
import json
import tarfile
import zlib
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence, import_evidence
from .jobs import create_job, update_job

MAX_PAYLOAD_BYTES = 2 * 1024 * 1024 * 1024
MAX_FILES = 50000


def parse_android_backup(path: Path) -> tuple[dict[str, str], bytes]:
    raw = path.read_bytes()
    if not raw.startswith(b"ANDROID BACKUP\n"):
        raise ValueError("不是标准 Android .ab 备份文件")
    cursor = 0
    lines: list[bytes] = []
    for _ in range(4):
        newline = raw.find(b"\n", cursor)
        if newline < 0:
            raise ValueError("Android 备份头部不完整")
        lines.append(raw[cursor:newline])
        cursor = newline + 1
    header = {
        "version": lines[1].decode("ascii", "replace"),
        "compression": lines[2].decode("ascii", "replace"),
        "encryption": lines[3].decode("ascii", "replace"),
    }
    payload = raw[cursor:]
    if header["encryption"] != "none":
        raise ValueError(f"Android 备份已加密（{header['encryption']}）；当前支持 none，加密解密仍在补齐")
    if header["compression"] == "1":
        decompressor = zlib.decompressobj()
        try:
            payload = decompressor.decompress(payload, MAX_PAYLOAD_BYTES)
            payload += decompressor.flush()
        except zlib.error as exc:
            raise ValueError(f"Android 备份压缩数据损坏：{exc}") from exc
    elif header["compression"] != "0":
        raise ValueError(f"未知 Android 备份压缩模式：{header['compression']}")
    return header, payload


def safe_extract_tar(payload: bytes, destination: Path, max_files: int = MAX_FILES, max_bytes: int = MAX_PAYLOAD_BYTES) -> tuple[int, int, int]:
    destination.mkdir(parents=True, exist_ok=True)
    extracted = 0
    skipped = 0
    total_bytes = 0
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:*") as archive:
        for member in archive:
            if member.isdir():
                continue
            name = member.name.replace("\\", "/")
            parts = [part for part in name.split("/") if part not in {"", ".", ".."}]
            if not parts or member.issym() or member.islnk() or member.isdev():
                skipped += 1
                continue
            if extracted >= max_files or total_bytes + member.size > max_bytes:
                skipped += 1
                continue
            target = destination.joinpath(*parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            source = archive.extractfile(member)
            if source is None:
                skipped += 1
                continue
            completed = True
            with target.open("wb") as output:
                while True:
                    chunk = source.read(1024 * 1024)
                    if not chunk:
                        break
                    output.write(chunk)
                    total_bytes += len(chunk)
                    if total_bytes > max_bytes:
                        target.unlink(missing_ok=True)
                        skipped += 1
                        completed = False
                        break
            if completed:
                extracted += 1
    return extracted, skipped, total_bytes


def extract_android_backup(case_path: str, evidence_id: int, timeout: int = 900) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "android:extract_backup", evidence_id)
    update_job(conn, job_id, status="running", progress=20, message="解析 Android backup 头部")
    case_root = Path(case_path).expanduser().resolve()
    output_dir = case_root / "artifacts" / f"job_{job_id}"
    content_dir = output_dir / "content"
    try:
        header, payload = parse_android_backup(path)
        update_job(conn, job_id, progress=50, message=f"解包 Android backup tar（{len(payload)} bytes）")
        extracted, skipped, total_bytes = safe_extract_tar(payload, content_dir)
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="Android backup 解包失败", error=str(exc)[-2000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-2000:]}
    summary = {**header, "payload_bytes": len(payload), "extracted_files": extracted, "skipped_entries": skipped, "extracted_bytes": total_bytes}
    (output_dir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    child = None
    if extracted:
        child = import_evidence(case_path, str(content_dir), f"Android backup 解包内容 #{evidence_id}")
    result = {"output_dir": str(output_dir), "content_root": str(content_dir), "summary": summary, "child_evidence_id": child["id"] if child else None, "child_evidence_type": child["evidence_type"] if child else None}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，提取 {extracted} 个文件", result=result)
    audit(conn, "android.extract_backup", {"job_id": job_id, "extracted": extracted, "bytes": total_bytes})
    return {"job_id": job_id, "status": "completed", **result}

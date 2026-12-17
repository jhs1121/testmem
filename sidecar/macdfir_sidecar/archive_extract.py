from __future__ import annotations

import gzip
import json
import shutil
import tarfile
import zipfile
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence, import_evidence
from .jobs import create_job, update_job


def safe_extract_zip(archive_path: Path, destination: Path, max_files: int, max_bytes: int) -> tuple[int, int, int]:
    extracted = 0
    skipped = 0
    extracted_bytes = 0
    base = destination.resolve()
    with zipfile.ZipFile(archive_path) as archive:
        for member in archive.infolist():
            name = member.filename
            target = (destination / name).resolve()
            if not target.is_relative_to(base) or target == base:
                skipped += 1
                continue
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if extracted >= max_files or extracted_bytes + int(member.file_size) > max_bytes:
                skipped += 1
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(member) as source, target.open("wb") as output:
                shutil.copyfileobj(source, output, length=1024 * 1024)
            extracted += 1
            extracted_bytes += int(member.file_size)
    return extracted, skipped, extracted_bytes


def safe_extract_tar(archive_path: Path, destination: Path, max_files: int, max_bytes: int) -> tuple[int, int, int]:
    extracted = 0
    skipped = 0
    extracted_bytes = 0
    base = destination.resolve()
    with tarfile.open(archive_path) as archive:
        for member in archive.getmembers():
            target = (destination / member.name).resolve()
            if not target.is_relative_to(base) or target == base:
                skipped += 1
                continue
            if member.islnk() or member.issym() or member.isdev():
                skipped += 1
                continue
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if not member.isfile():
                skipped += 1
                continue
            if extracted >= max_files or extracted_bytes + int(member.size) > max_bytes:
                skipped += 1
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            source = archive.extractfile(member)
            if source is None:
                skipped += 1
                continue
            with source, target.open("wb") as output:
                shutil.copyfileobj(source, output, length=1024 * 1024)
            extracted += 1
            extracted_bytes += int(member.size)
    return extracted, skipped, extracted_bytes


def extraction_content_root(payload_dir: Path) -> Path:
    children = [child for child in payload_dir.iterdir()]
    if len(children) == 1:
        return children[0]
    return payload_dir


def extract_archive(case_path: str, evidence_id: int, timeout: int = 1800, max_files: int = 20000, max_bytes: int = 2 * 1024 * 1024 * 1024) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    archive_path = Path(evidence["path"]).expanduser().resolve()
    if not archive_path.is_file():
        raise ValueError("压缩包解包需要文件证据")
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "builtin:archive_extract", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    payload_dir = output_dir / "payload"
    payload_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=10, message="安全解包压缩包")
    extracted = 0
    skipped = 0
    extracted_bytes = 0
    mode = ""
    try:
        if zipfile.is_zipfile(archive_path):
            mode = "zip"
            extracted, skipped, extracted_bytes = safe_extract_zip(archive_path, payload_dir, max_files, max_bytes)
        elif tarfile.is_tarfile(archive_path):
            mode = "tar"
            extracted, skipped, extracted_bytes = safe_extract_tar(archive_path, payload_dir, max_files, max_bytes)
        elif archive_path.suffix.lower() == ".gz":
            mode = "gzip-file"
            output_name = archive_path.name[:-3] or f"{archive_path.name}.out"
            target = payload_dir / output_name
            copied = 0
            with gzip.open(archive_path, "rb") as source, target.open("wb") as output:
                while copied < max_bytes:
                    chunk = source.read(min(1024 * 1024, max_bytes - copied))
                    if not chunk:
                        break
                    output.write(chunk)
                    copied += len(chunk)
            extracted = 1
            extracted_bytes = copied
            if source.read(1):
                skipped = 1
        else:
            raise ValueError("暂不支持该压缩格式；当前支持 zip/tar/tar.gz/gz/xz")
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="解包失败", error=str(exc)[-1000:])
        raise

    content_root = extraction_content_root(payload_dir)
    metadata = {
        "mode": mode,
        "extracted_files": extracted,
        "skipped_entries": skipped,
        "extracted_bytes": extracted_bytes,
        "max_files": max_files,
        "max_bytes": max_bytes,
        "limits_reached": skipped > 0,
        "content_root": str(content_root),
    }
    (output_dir / "extract-summary.json").write_text(json.dumps(metadata, ensure_ascii=False, indent=2), encoding="utf-8")
    rows_path = output_dir / "rows.jsonl"
    rows_path.write_text(json.dumps({**metadata, "archive": str(archive_path)}, ensure_ascii=False) + "\n", encoding="utf-8")
    child = import_evidence(
        case_path,
        str(content_root),
        label=f"{evidence.get('label') or archive_path.name} · 解包内容",
    )
    cur = conn.execute(
        """
        INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
        VALUES(?,?,?,?,?,?,?,?,?,?)
        """,
        (
            case_id,
            evidence_id,
            job_id,
            "archive_extraction",
            "builtin",
            "Archive Extraction",
            1,
            str(rows_path),
            utc_now(),
            json.dumps({**metadata, "child_evidence_id": child["id"], "child_evidence_type": child["evidence_type"]}, ensure_ascii=False),
        ),
    )
    conn.commit()
    result = {
        "artifact_id": int(cur.lastrowid),
        "extracted_files": extracted,
        "skipped_entries": skipped,
        "extracted_bytes": extracted_bytes,
        "limits_reached": skipped > 0,
        "content_root": str(content_root),
        "child_evidence_id": child["id"],
        "child_evidence_type": child["evidence_type"],
        "child_label": child["label"],
    }
    update_job(conn, job_id, status="completed", progress=100, message=f"解包 {extracted} 个文件", result=result)
    audit(conn, "archive.extract", {"job_id": job_id, "extracted": extracted, "skipped": skipped, "child_evidence_id": child["id"]})
    return {"job_id": job_id, "status": "completed", **result}

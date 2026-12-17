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


def safe_extract_zip(archive_path: Path, destination: Path) -> tuple[int, int]:
    extracted = 0
    skipped = 0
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
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(member) as source, target.open("wb") as output:
                shutil.copyfileobj(source, output, length=1024 * 1024)
            extracted += 1
    return extracted, skipped


def safe_extract_tar(archive_path: Path, destination: Path) -> tuple[int, int]:
    extracted = 0
    skipped = 0
    base = destination.resolve()
    with tarfile.open(archive_path) as archive:
        members = archive.getmembers()
        for member in members:
            target = (destination / member.name).resolve()
            if not target.is_relative_to(base) or target == base:
                skipped += 1
                continue
            if member.islnk() or member.issym() or member.isdev():
                skipped += 1
                continue
        archive.extractall(destination, members=[member for member in members if (destination / member.name).resolve().is_relative_to(base) and not (member.islnk() or member.issym() or member.isdev())], filter="data")
        extracted = sum(1 for member in members if member.isfile() and (destination / member.name).resolve().is_relative_to(base))
    return extracted, skipped


def extraction_content_root(payload_dir: Path) -> Path:
    children = [child for child in payload_dir.iterdir()]
    if len(children) == 1 and children[0].is_dir():
        return children[0]
    return payload_dir


def extract_archive(case_path: str, evidence_id: int, timeout: int = 1800) -> dict[str, Any]:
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
    mode = ""
    try:
        if zipfile.is_zipfile(archive_path):
            mode = "zip"
            extracted, skipped = safe_extract_zip(archive_path, payload_dir)
        elif tarfile.is_tarfile(archive_path):
            mode = "tar"
            extracted, skipped = safe_extract_tar(archive_path, payload_dir)
        elif archive_path.suffix.lower() == ".gz":
            mode = "gzip-file"
            output_name = archive_path.name[:-3] or f"{archive_path.name}.out"
            target = payload_dir / output_name
            with gzip.open(archive_path, "rb") as source, target.open("wb") as output:
                shutil.copyfileobj(source, output, length=1024 * 1024)
            extracted = 1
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
        "content_root": str(content_root),
        "child_evidence_id": child["id"],
        "child_evidence_type": child["evidence_type"],
        "child_label": child["label"],
    }
    update_job(conn, job_id, status="completed", progress=100, message=f"解包 {extracted} 个文件", result=result)
    audit(conn, "archive.extract", {"job_id": job_id, "extracted": extracted, "skipped": skipped, "child_evidence_id": child["id"]})
    return {"job_id": job_id, "status": "completed", **result}

from __future__ import annotations

import gzip
import json
import lzma
import re
import shutil
import tarfile
import zipfile
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence, import_evidence
from .jobs import create_job, update_job


def zip_password_candidates(archive_path: Path, password: str | None = None, limit: int = 30) -> list[str]:
    candidates: list[str] = []

    def add(value: str) -> None:
        value = value.strip().strip("'\"`")
        if value and value not in candidates and len(value) <= 200:
            candidates.append(value)

    if password:
        for part in re.split(r"[\n,]+", password):
            add(part)
    for extra in ["infected", "password", "123456", "flag"]:
        add(extra)
    date_match = re.search(r"(20\d{2})[-_]?(\d{2})[-_]?(\d{2})", archive_path.name)
    if date_match:
        add("infected_" + "".join(date_match.groups()))
    for sibling in list(archive_path.parent.glob("README*"))[:4] + list(archive_path.parent.glob("*.txt"))[:4]:
        try:
            text = sibling.read_text(encoding="utf-8", errors="replace")[:200000]
        except OSError:
            continue
        for match in re.finditer(r"(?:password|passphrase|密码|口令)\s*(?:is|为|是|:|：)?\s*[`'\"]?([^\s`'\"，。；;]+)", text, re.IGNORECASE):
            add(match.group(1))
        for match in re.finditer(r"(?:链接密码|提取码|访问码|解压密码)[:：\s]*([A-Za-z0-9_@#%^+=.-]{3,80})", text):
            add(match.group(1))
        if len(candidates) >= limit:
            break
    return candidates[:limit]


def probe_zip_password(archive: zipfile.ZipFile, candidates: list[str]) -> str | None:
    encrypted = next((member for member in archive.infolist() if member.flag_bits & 0x1 and not member.is_dir()), None)
    if encrypted is None:
        return None
    for candidate in candidates:
        try:
            with archive.open(encrypted, pwd=candidate.encode("utf-8")) as source:
                source.read(min(max(int(encrypted.file_size), 1), 1024 * 1024))
            return candidate
        except (RuntimeError, zipfile.BadZipFile, NotImplementedError):
            continue
    raise ValueError("ZIP 已加密，自动候选密码未命中；请在界面输入解压密码")


def safe_extract_zip(archive_path: Path, destination: Path, max_files: int, max_bytes: int, password: str | None = None) -> tuple[int, int, int, bool]:
    extracted = 0
    skipped = 0
    extracted_bytes = 0
    password_used = False
    base = destination.resolve()
    with zipfile.ZipFile(archive_path) as archive:
        zip_password: str | None = None
        if any(member.flag_bits & 0x1 for member in archive.infolist()):
            zip_password = probe_zip_password(archive, zip_password_candidates(archive_path, password))
            password_used = zip_password is not None
        pwd = zip_password.encode("utf-8") if zip_password else None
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
            with archive.open(member, pwd=pwd) as source, target.open("wb") as output:
                shutil.copyfileobj(source, output, length=1024 * 1024)
            extracted += 1
            extracted_bytes += int(member.file_size)
    return extracted, skipped, extracted_bytes, password_used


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


def extract_archive(case_path: str, evidence_id: int, timeout: int = 1800, max_files: int = 20000, max_bytes: int = 2 * 1024 * 1024 * 1024, password: str | None = None) -> dict[str, Any]:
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
    password_used = False
    mode = ""
    try:
        if zipfile.is_zipfile(archive_path):
            mode = "zip"
            extracted, skipped, extracted_bytes, password_used = safe_extract_zip(archive_path, payload_dir, max_files, max_bytes, password)
        elif tarfile.is_tarfile(archive_path):
            mode = "tar"
            extracted, skipped, extracted_bytes = safe_extract_tar(archive_path, payload_dir, max_files, max_bytes)
        elif archive_path.suffix.lower() in {".gz", ".xz"}:
            suffix = archive_path.suffix.lower()
            mode = "gzip-file" if suffix == ".gz" else "xz-file"
            output_name = archive_path.name[: -len(suffix)] or f"{archive_path.name}.out"
            target = payload_dir / output_name
            copied = 0
            opener = gzip.open if suffix == ".gz" else lzma.open
            truncated = False
            with opener(archive_path, "rb") as source, target.open("wb") as output:
                while copied < max_bytes:
                    chunk = source.read(min(1024 * 1024, max_bytes - copied))
                    if not chunk:
                        break
                    output.write(chunk)
                    copied += len(chunk)
                truncated = bool(source.read(1))
            extracted = 1
            extracted_bytes = copied
            if truncated:
                skipped = 1
        elif archive_path.suffix.lower() == ".7z":
            try:
                import py7zr
            except ImportError as exc:
                raise ValueError("7z 解包需要安装 py7zr") from exc
            mode = "7z"
            last_error: Exception | None = None
            candidates = [None] + zip_password_candidates(archive_path, password)
            for candidate in candidates:
                try:
                    with py7zr.SevenZipFile(archive_path, password=candidate) as archive:
                        names = archive.getnames()
                        if len(names) > max_files:
                            skipped = len(names) - max_files
                            names = names[:max_files]
                        archive.extractall(payload_dir, targets=names)
                        extracted = len(names)
                        extracted_bytes = sum((payload_dir / name).stat().st_size for name in names if (payload_dir / name).is_file())
                        password_used = bool(candidate)
                    break
                except Exception as exc:
                    last_error = exc
            else:
                raise ValueError(f"7z 解包失败或密码未命中：{last_error}")
        else:
            raise ValueError("暂不支持该压缩格式；当前支持 zip/tar/tar.gz/gz/xz/7z")
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="解包失败", error=str(exc)[-1000:])
        raise

    content_root = extraction_content_root(payload_dir)
    metadata = {
        "mode": mode,
        "extracted_files": extracted,
        "skipped_entries": skipped,
        "extracted_bytes": extracted_bytes,
        "password_used": password_used,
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
        "password_used": password_used,
        "limits_reached": skipped > 0,
        "content_root": str(content_root),
        "child_evidence_id": child["id"],
        "child_evidence_type": child["evidence_type"],
        "child_label": child["label"],
    }
    update_job(conn, job_id, status="completed", progress=100, message=f"解包 {extracted} 个文件", result=result)
    audit(conn, "archive.extract", {"job_id": job_id, "extracted": extracted, "skipped": skipped, "child_evidence_id": child["id"]})
    return {"job_id": job_id, "status": "completed", **result}

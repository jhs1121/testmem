from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job
from .toolchain import install_marker, load_manifests

FLS_LINE = re.compile(r"^(\S+)\s+(\*\s+)?([0-9][0-9-]*):\s*(.+)$")
PARTITION_LINE = re.compile(r"^\s*\d+:\s+\d+:\d+\s+(\d+)\s+\d+\s+\d+\s+(.+)$")


def sleuthkit_image() -> str:
    manifest = load_manifests().get("sleuthkit", {})
    configured = str(manifest.get("install", {}).get("image") or "macdfir/sleuthkit:4.12")
    state_path = install_marker("sleuthkit")
    if state_path.exists():
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
            return str(state.get("image") or state.get("install_path") or configured)
        except json.JSONDecodeError:
            pass
    return configured


def docker_run(evidence_path: Path, args: list[str], timeout: int = 1800, binary: bool = False) -> subprocess.CompletedProcess:
    if not evidence_path.is_file():
        raise RuntimeError("磁盘镜像分析当前要求证据是单个镜像文件")
    command = [
        "docker", "run", "--rm",
        "-v", f"{evidence_path.parent}:/evidence:ro",
        sleuthkit_image(),
        *args,
    ]
    return subprocess.run(command, capture_output=True, text=not binary, timeout=timeout)


def evidence_container_path(evidence_path: Path) -> str:
    return f"/evidence/{evidence_path.name}"


def parse_partitions(mmls_output: str) -> list[dict[str, Any]]:
    partitions = []
    for line in mmls_output.splitlines():
        match = PARTITION_LINE.match(line)
        if not match:
            continue
        start, description = match.groups()
        partitions.append({"offset_sectors": int(start), "description": description.strip(), "raw": line.strip()})
    return partitions


def parse_fls(output: str, partition_offset: int, max_rows: int) -> list[dict[str, Any]]:
    rows = []
    for line in output.splitlines():
        match = FLS_LINE.match(line.strip())
        if not match:
            continue
        entry_type, deleted_marker, inode, path = match.groups()
        name = path.strip()
        if name in {".", ".."}:
            continue
        rows.append({
            "partition_offset": partition_offset,
            "entry_type": "directory" if entry_type.startswith("d/") else "file" if entry_type.startswith("r/") else entry_type,
            "inode": inode.split("-", 1)[0],
            "inode_detail": inode,
            "deleted": bool(deleted_marker),
            "path": name if name.startswith("/") else f"/{name}",
            "name": name.rsplit("/", 1)[-1],
        })
        if len(rows) >= max_rows:
            break
    return rows



def analysis_image_path(case_path: str, evidence_path: Path, evidence_id: int, timeout: int = 1800) -> tuple[Path, dict[str, Any]]:
    root = Path(case_path).expanduser().resolve()
    if re.search(r"\.001$", evidence_path.name.lower()) and evidence_path.suffix.lower() not in {".e01", ".ex01", ".l01", ".lx01"}:
        cache_dir = root / "cache" / "multipart-raw"
        cache_dir.mkdir(parents=True, exist_ok=True)
        target = cache_dir / f"evidence-{evidence_id}.raw"
        base = evidence_path.name[:-4]
        segments = [p for p in sorted(evidence_path.parent.glob(base + ".*")) if re.fullmatch(re.escape(base) + r"\.\d{3}", p.name)]
        if len(segments) < 2:
            return evidence_path, {"converted": False}
        if target.exists() and target.stat().st_size > 0:
            return target, {"converted": True, "multipart_raw": True, "segments": len(segments), "cache_path": str(target), "cached": True, "size_bytes": target.stat().st_size}
        with target.open("wb") as output:
            copied = 0
            for segment in segments:
                with segment.open("rb") as source:
                    while chunk := source.read(8 * 1024 * 1024):
                        output.write(chunk)
                        copied += len(chunk)
        return target, {"converted": True, "multipart_raw": True, "segments": len(segments), "cache_path": str(target), "cached": False, "size_bytes": copied}
    if evidence_path.suffix.lower() not in {".e01", ".ex01", ".l01", ".lx01"}:
        return evidence_path, {"converted": False}
    cache_dir = root / "cache" / "ewf"
    cache_dir.mkdir(parents=True, exist_ok=True)
    target_base = cache_dir / f"evidence-{evidence_id}"
    target = cache_dir / f"evidence-{evidence_id}.raw"
    if target.exists() and target.stat().st_size > 0:
        return target, {"converted": True, "cache_path": str(target), "cached": True, "size_bytes": target.stat().st_size}
    command = [
        "docker", "run", "--rm",
        "-v", f"{evidence_path.parent}:/evidence:ro",
        "-v", f"{cache_dir}:/out",
        sleuthkit_image(),
        "ewfexport", "-u", "-q", "-f", "raw", "-t", f"/out/{target_base.name}", f"/evidence/{evidence_path.name}",
    ]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    if completed.returncode != 0 or not target.exists() or target.stat().st_size == 0:
        raise RuntimeError((completed.stderr or completed.stdout or "EWF 转换失败").strip()[-1000:])
    return target, {"converted": True, "cache_path": str(target), "cached": False, "size_bytes": target.stat().st_size}

def scan_disk_image(case_path: str, evidence_id: int, timeout: int = 1800, max_rows: int = 100000) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    evidence_path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "sleuthkit:disk-scan", evidence_id)
    update_job(conn, job_id, status="running", progress=5, message="识别磁盘分区")
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    conversion: dict[str, Any] = {"converted": False}
    try:
        analysis_path, conversion = analysis_image_path(case_path, evidence_path, evidence_id, timeout=timeout)
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="EWF/磁盘镜像预处理失败", error=str(exc)[-2000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-2000:]}
    container_path = evidence_container_path(analysis_path)

    try:
        mmls = docker_run(analysis_path, ["mmls", container_path], timeout=min(timeout, 300))
    except subprocess.TimeoutExpired:
        update_job(conn, job_id, status="failed", progress=100, message="mmls 分区识别超时", error=f"超过 {timeout} 秒")
        return {"job_id": job_id, "status": "failed", "error": "mmls 分区识别超时"}
    (output_dir / "mmls.stdout.txt").write_text(mmls.stdout or "", encoding="utf-8", errors="replace")
    (output_dir / "mmls.stderr.txt").write_text(mmls.stderr or "", encoding="utf-8", errors="replace")
    partitions = parse_partitions(mmls.stdout or "") if mmls.returncode == 0 else []
    if not partitions:
        partitions = [{"offset_sectors": 0, "description": "single filesystem / unknown partition table", "raw": ""}]
    update_job(conn, job_id, status="running", progress=20, message=f"递归读取 {len(partitions)} 个分区文件列表")

    rows: list[dict[str, Any]] = []
    errors: list[str] = []
    partition_results = []
    for index, partition in enumerate(partitions):
        offset = int(partition["offset_sectors"])
        try:
            completed = docker_run(analysis_path, ["fls", "-r", "-p", "-o", str(offset), container_path], timeout=timeout)
        except subprocess.TimeoutExpired:
            errors.append(f"分区 {offset}: fls 超过 {timeout} 秒")
            continue
        (output_dir / f"fls-{index}.stdout.txt").write_text(completed.stdout or "", encoding="utf-8", errors="replace")
        (output_dir / f"fls-{index}.stderr.txt").write_text(completed.stderr or "", encoding="utf-8", errors="replace")
        if completed.returncode != 0:
            errors.append(f"分区 {offset}: {(completed.stderr or completed.stdout or '').strip()[-500:]}")
            partition_results.append({**partition, "ok": False, "rows": 0})
            continue
        parsed = parse_fls(completed.stdout or "", offset, max_rows - len(rows))
        rows.extend(parsed)
        partition_results.append({**partition, "ok": True, "rows": len(parsed)})
        if len(rows) >= max_rows:
            break

    files_path = output_dir / "disk_files.jsonl"
    with files_path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    partitions_path = output_dir / "disk_partitions.jsonl"
    with partitions_path.open("w", encoding="utf-8") as handle:
        for row in partition_results:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")

    artifact_ids = []
    for artifact_type, name, path, count in [
        ("disk_partitions", "Disk Partitions", partitions_path, len(partition_results)),
        ("disk_files", "Disk Filesystem Entries", files_path, len(rows)),
    ]:
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (case_id, evidence_id, job_id, artifact_type, "sleuthkit", name, count, str(path), utc_now(), json.dumps({"errors": errors}, ensure_ascii=False)),
        )
        artifact_ids.append(int(cur.lastrowid))
    conn.commit()
    status = "completed" if rows or not errors else "failed"
    result = {
        "job_id": job_id,
        "status": status,
        "partition_count": len(partition_results),
        "file_count": len(rows),
        "artifact_ids": artifact_ids,
        "errors": errors,
        "output_dir": str(output_dir),
        "conversion": conversion,
    }
    update_job(conn, job_id, status=status, progress=100, message=f"完成，{len(rows)} 个文件系统条目" if status == "completed" else "磁盘扫描失败", result=result, error="; ".join(errors)[-2000:] if errors else None)
    audit(conn, "disk.scan", {"job_id": job_id, "rows": len(rows), "partitions": len(partition_results), "errors": len(errors)})
    return result


def extract_disk_file(case_path: str, evidence_id: int, inode: str, partition_offset: int = 0, output_name: str = "", timeout: int = 600, max_bytes: int = 100 * 1024 * 1024) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    evidence_path = Path(evidence["path"]).expanduser().resolve()
    if not re.fullmatch(r"\d+", str(inode)):
        raise ValueError("inode 必须是数字")
    analysis_path, conversion = analysis_image_path(case_path, evidence_path, evidence_id, timeout=timeout)
    completed = docker_run(
        analysis_path,
        ["icat", "-o", str(int(partition_offset)), evidence_container_path(analysis_path), str(inode)],
        timeout=timeout,
        binary=True,
    )
    if completed.returncode != 0:
        stderr = completed.stderr.decode(errors="replace") if isinstance(completed.stderr, bytes) else str(completed.stderr)
        raise RuntimeError(stderr.strip()[-1000:] or "icat 文件提取失败")
    data = completed.stdout if isinstance(completed.stdout, bytes) else bytes(completed.stdout or "", "utf-8")
    if len(data) > max_bytes:
        raise RuntimeError(f"文件大小 {len(data)} 超过提取限额 {max_bytes}")
    root = Path(case_path).expanduser().resolve()
    export_dir = root / "exports" / "disk"
    export_dir.mkdir(parents=True, exist_ok=True)
    safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", output_name or f"inode-{inode}")[:120] or f"inode-{inode}"
    destination = export_dir / f"evidence-{evidence_id}-{inode}-{safe_name}"
    destination.write_bytes(data)
    conn = connect(case_path)
    result = {"output_path": str(destination), "size_bytes": len(data), "inode": str(inode), "partition_offset": int(partition_offset), "conversion": conversion}
    audit(conn, "disk.extract_file", {"evidence_id": evidence_id, **result})
    return result

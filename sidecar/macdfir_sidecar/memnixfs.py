from __future__ import annotations

import csv
import io
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job
from .mvtscan import rows_from_json
from .toolchain import install_marker, load_manifests, toolchain_root
from .volatility import discover_memory_symbol_dirs

MAX_OUTPUT_CHARS = 2000


def memnixfs_image() -> str:
    manifest = load_manifests().get("memnixfs", {})
    image = str(manifest.get("install", {}).get("image") or "macdfir/memnixfs:1.2")
    state_path = install_marker("memnixfs")
    if state_path.exists():
        state = json.loads(state_path.read_text(encoding="utf-8"))
        return str(state.get("image") or state.get("install_path") or image)
    return image


def ensure_memnixfs_image() -> str:
    if not shutil.which("docker"):
        raise RuntimeError("MemNixFS 需要 Docker；macOS 请安装 Docker Desktop 或兼容容器运行时")
    image = memnixfs_image()
    completed = subprocess.run(["docker", "image", "inspect", image], text=True, capture_output=True, timeout=30)
    if completed.returncode != 0:
        raise RuntimeError("MemNixFS 未安装，请先在环境中心安装 memnixfs")
    return image


def clip_text(value: str, limit: int = MAX_OUTPUT_CHARS) -> str:
    return value if len(value) <= limit else value[:limit] + "…"


def sanitized_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace").replace("\x00", "\\x00")


def rows_from_export_file(path: Path, max_rows: int) -> list[dict[str, Any]]:
    suffix = path.suffix.lower()
    rows: list[dict[str, Any]] = []
    text_data = sanitized_text(path)
    if suffix == ".json":
        try:
            payload = json.loads(text_data)
            rows = rows_from_json(payload)
        except json.JSONDecodeError as exc:
            rows = [{"parse_error": str(exc), "raw": clip_text(text_data)}]
    elif suffix == ".jsonl":
        for line in text_data.splitlines():
            if len(rows) >= max_rows:
                break
            try:
                value = json.loads(line)
                rows.append(value if isinstance(value, dict) else {"value": value})
            except json.JSONDecodeError:
                rows.append({"line": clip_text(line)})
    elif suffix == ".csv":
        reader = csv.DictReader(io.StringIO(text_data, newline=""))
        for row in reader:
            if len(rows) >= max_rows:
                break
            rows.append(dict(row))
    else:
        for line_number, text in enumerate(text_data.splitlines(), start=1):
            if len(rows) >= max_rows:
                break
            if text:
                rows.append({"line_number": line_number, "line": clip_text(text)})
    return rows[:max_rows]


def safe_artifact_name(relative: Path) -> str:
    return relative.as_posix().replace("/", "__")[:180]


def ingest_export_tree(conn, case_id: int, evidence_id: int, job_id: int, export_root: Path, max_files: int = 150, max_rows_per_file: int = 100000, max_file_bytes: int = 32 * 1024 * 1024) -> dict[str, Any]:
    artifacts = []
    total_rows = 0
    scanned_files = 0
    skipped_files = 0
    for path in sorted(item for item in export_root.rglob("*") if item.is_file()):
        if scanned_files >= max_files:
            skipped_files += 1
            continue
        try:
            size = path.stat().st_size
        except OSError:
            skipped_files += 1
            continue
        if size > max_file_bytes or path.name in {"proc.dmp", "phys.raw", "kern_va.raw"}:
            skipped_files += 1
            continue
        scanned_files += 1
        relative = path.relative_to(export_root)
        rows = rows_from_export_file(path, max_rows_per_file)
        rows_path = export_root / "ingested" / f"{safe_artifact_name(relative)}.jsonl"
        rows_path.parent.mkdir(parents=True, exist_ok=True)
        with rows_path.open("w", encoding="utf-8") as handle:
            for row in rows:
                row.setdefault("source_file", str(relative))
                handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
        artifact_name = str(relative)[:180]
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (
                case_id,
                evidence_id,
                job_id,
                "linux_memory_memnixfs",
                "memnixfs",
                artifact_name,
                len(rows),
                str(rows_path),
                utc_now(),
                json.dumps({"exported_file": str(path), "size_bytes": size}, ensure_ascii=False),
            ),
        )
        artifacts.append({"artifact_id": int(cur.lastrowid), "name": artifact_name, "row_count": len(rows)})
        total_rows += len(rows)
    conn.commit()
    return {
        "artifact_count": len(artifacts),
        "total_rows": total_rows,
        "scanned_files": scanned_files,
        "skipped_files": skipped_files,
        "artifacts": artifacts[:100],
    }


def seed_memnixfs_symbols(evidence_path: Path, symbol_cache: Path) -> list[str]:
    seeded: list[str] = []
    symbol_cache.mkdir(parents=True, exist_ok=True)
    for directory_text in discover_memory_symbol_dirs(str(evidence_path)):
        directory = Path(directory_text)
        try:
            candidates = sorted(path for path in directory.rglob("*.json*") if path.suffix.lower() in {".json", ".xz", ".bz2"})
        except OSError:
            continue
        for source in candidates[:200]:
            name = source.name
            if not name.startswith("linux-") and not any(part.startswith("symbols") for part in source.parts):
                continue
            if name.startswith("linux-"):
                name = name.removeprefix("linux-")
            target = symbol_cache / name
            if target.exists():
                continue
            try:
                shutil.copy2(source, target)
                seeded.append(str(target))
            except OSError:
                pass
    return seeded


def select_memnixfs_symbol_file(evidence_path: Path, symbol_cache: Path, seeded_symbols: list[str]) -> str:
    candidates = sorted(path for path in symbol_cache.glob("*.json*") if path.is_file())
    if not candidates:
        return ""
    version_match = re.search(r"\d+\.\d+\.\d+(?:\.\d+)?", evidence_path.name)
    if version_match:
        token = version_match.group(0)
        matching = [path for path in candidates if token in path.name]
        if matching:
            matching.sort(key=lambda path: (0 if "-lab.json" in path.name else 1, len(path.name), path.name))
            return str(matching[0])
    seeded_paths = [Path(item) for item in seeded_symbols if Path(item).exists()]
    if len(seeded_paths) == 1:
        return str(seeded_paths[0])
    if len(candidates) == 1:
        return str(candidates[0])
    return ""


def run_memnixfs_export(case_path: str, evidence_id: int, vfs_paths: str = "/sys,/forensic", timeout: int = 3600) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    evidence_path = Path(evidence["path"]).expanduser().resolve()
    if not evidence_path.is_file():
        raise ValueError("MemNixFS 需要 AVML/LiME/raw/kdump 单文件内存镜像")
    image = ensure_memnixfs_image()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "memnixfs:export", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    export_root = output_dir / "export"
    export_root.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=5, message="启动 MemNixFS 导出")
    paths = [item.strip() for item in vfs_paths.split(",") if item.strip()] or ["/sys", "/forensic"]
    command_logs: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    for vfs_path in paths:
        clean_name = vfs_path.strip("/").replace("/", "_") or "root"
        destination = export_root / clean_name
        destination.mkdir(parents=True, exist_ok=True)
        symbol_cache = toolchain_root() / "state" / "memnixfs" / "symbols"
        symbol_cache.mkdir(parents=True, exist_ok=True)
        seeded_symbols = seed_memnixfs_symbols(evidence_path, symbol_cache)
        selected_symbol = select_memnixfs_symbol_file(evidence_path, symbol_cache, seeded_symbols)
        command = [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{evidence_path.parent}:/evidence:ro",
            "-v",
            f"{destination}:/output",
            "-v",
            f"{symbol_cache}:/symbols",
            image,
            "--dump",
            f"/evidence/{evidence_path.name}",
            "--symbol-cache",
            "/symbols",
            "--symbols",
            f"/symbols/{Path(selected_symbol).name}" if selected_symbol else "/symbols",
            "export",
            vfs_path,
            "/output",
        ]
        try:
            completed = subprocess.run(command, text=True, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            errors.append({"path": vfs_path, "error": f"超过 {timeout} 秒"})
            continue
        command_logs.append({"path": vfs_path, "command": command, "returncode": completed.returncode, "stdout": completed.stdout[-4000:], "stderr": completed.stderr[-4000:]})
        (output_dir / f"stdout-{clean_name}.txt").write_text(completed.stdout, encoding="utf-8", errors="replace")
        (output_dir / f"stderr-{clean_name}.txt").write_text(completed.stderr, encoding="utf-8", errors="replace")
        if completed.returncode != 0:
            errors.append({"path": vfs_path, "error": (completed.stderr.strip() or completed.stdout.strip() or f"退出码 {completed.returncode}")[-1000:]})
    (output_dir / "commands.json").write_text(json.dumps(command_logs, ensure_ascii=False, indent=2), encoding="utf-8")
    update_job(conn, job_id, status="running", progress=70, message="解析 MemNixFS 导出文件")
    try:
        ingestion = ingest_export_tree(conn, case_id, evidence_id, job_id, export_root)
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="MemNixFS 导出结果解析失败", error=str(exc)[-4000:])
        raise
    if not ingestion["scanned_files"] and errors:
        error = "; ".join(f"{item['path']}: {item['error']}" for item in errors)
        update_job(conn, job_id, status="failed", progress=100, message="MemNixFS 执行失败", error=error[-4000:])
        return {"job_id": job_id, "status": "failed", "error": error[-4000:]}
    result = {"output_dir": str(output_dir), "errors": errors, "seeded_symbols": seeded_symbols if "seeded_symbols" in locals() else [], "selected_symbol": selected_symbol if "selected_symbol" in locals() else "", **ingestion}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{ingestion['artifact_count']} 个 artifact，{ingestion['total_rows']} 行", result=result)
    audit(conn, "memnixfs.export", {"job_id": job_id, "rows": ingestion["total_rows"], "errors": len(errors)})
    return {"job_id": job_id, "status": "completed", **result}

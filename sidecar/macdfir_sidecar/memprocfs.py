from __future__ import annotations

import csv
import json
import os
import platform
import subprocess
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job
from .runtime import managed_python
from .toolchain import install_marker, toolchain_root

RUNNER_TEMPLATE = r'''
import csv
import json
import os
import sys
import time
import traceback

binary_dir = __BINARY_DIR__
output_dir = __OUTPUT_DIR__
evidence_path = __EVIDENCE_PATH__
timeout = int(__TIMEOUT__)
yara_rules = __YARA_RULES__

sys.path.insert(0, binary_dir)
import memprocfs

result = {"ok": False, "files": [], "error": ""}
try:
    args = ["-device", evidence_path, "-forensic", "1"]
    if yara_rules:
        args.extend(["-forensic-yara-rules", yara_rules])
    vmm = memprocfs.Vmm(args)
    deadline = time.time() + timeout
    progress = -1
    while time.time() < deadline:
        try:
            raw = vmm.vfs.read("/forensic/progress_percent.txt", 64, 0)
            text = raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
            digits = "".join(ch if ch.isdigit() else " " for ch in text).split()
            if digits:
                progress = int(digits[0])
        except Exception:
            pass
        if progress >= 100:
            break
        time.sleep(2)
    result["progress"] = progress
    if progress < 100:
        raise RuntimeError("forensic scan did not reach 100% before timeout")
    os.makedirs(os.path.join(output_dir, "csv"), exist_ok=True)
    try:
        vfs_files = vmm.vfs.list("/forensic/csv/")
    except Exception:
        vfs_files = {}
    for name, info in vfs_files.items():
        if info.get("f_isdir"):
            continue
        vfs_path = "/forensic/csv/" + name
        target = os.path.join(output_dir, "csv", name)
        offset = 0
        size = int(info.get("size", 0))
        with open(target, "wb") as handle:
            while offset < size:
                chunk = vmm.vfs.read(vfs_path, min(1024 * 1024, size - offset), offset)
                if not chunk:
                    break
                handle.write(chunk)
                offset += len(chunk)
        result["files"].append({"name": name, "path": target, "size": os.path.getsize(target)})
    try:
        processes = []
        for process in vmm.process_list():
            processes.append({
                "pid": getattr(process, "pid", None),
                "name": getattr(process, "name", ""),
                "fullname": getattr(process, "fullname", ""),
                "path": getattr(process, "path", ""),
            })
        with open(os.path.join(output_dir, "processes.json"), "w", encoding="utf-8") as handle:
            json.dump(processes, handle, ensure_ascii=False)
        result["process_count"] = len(processes)
    except Exception as exc:
        result["process_error"] = str(exc)
    result["ok"] = True
except Exception as exc:
    result["error"] = str(exc)
    result["traceback"] = traceback.format_exc()

with open(os.path.join(output_dir, "memprocfs_result.json"), "w", encoding="utf-8") as handle:
    json.dump(result, handle, ensure_ascii=False, indent=2)
print(json.dumps(result, ensure_ascii=False))
'''


def memprocfs_install_path() -> Path:
    state_path = install_marker("memprocfs")
    if state_path.exists():
        state = json.loads(state_path.read_text(encoding="utf-8"))
        path = Path(str(state.get("install_path") or "")).expanduser()
        if (path / "memprocfs.py").exists():
            return path
    fallback = toolchain_root() / "binaries" / "memprocfs"
    if (fallback / "memprocfs.py").exists():
        return fallback
    raise RuntimeError("MemProcFS 未安装，请先在环境中心安装")


def ingest_csv_outputs(conn, case_id: int, evidence_id: int, job_id: int, output_dir: Path) -> dict[str, Any]:
    artifacts = []
    total_rows = 0
    csv_dir = output_dir / "csv"
    for table_path in sorted(csv_dir.glob("*.csv")):
        rows_path = output_dir / "ingested" / f"{table_path.stem}.jsonl"
        rows_path.parent.mkdir(parents=True, exist_ok=True)
        row_count = 0
        with table_path.open("r", encoding="utf-8-sig", errors="replace", newline="") as source, rows_path.open("w", encoding="utf-8") as target:
            reader = csv.DictReader(source)
            for row in reader:
                target.write(json.dumps(dict(row), ensure_ascii=False) + "\n")
                row_count += 1
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (
                case_id,
                evidence_id,
                job_id,
                "memprocfs_forensic",
                "memprocfs",
                table_path.stem,
                row_count,
                str(rows_path),
                utc_now(),
                json.dumps({"source_table": str(table_path)}, ensure_ascii=False),
            ),
        )
        artifacts.append({"artifact_id": int(cur.lastrowid), "name": table_path.stem, "row_count": row_count})
        total_rows += row_count
    conn.commit()
    return {"artifact_count": len(artifacts), "total_rows": total_rows, "artifacts": artifacts[:100]}


def run_forensic(case_path: str, evidence_id: int, timeout: int = 1800, yara_rules: str = "") -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    evidence_path = Path(evidence["path"]).expanduser().resolve()
    if not evidence_path.is_file():
        raise RuntimeError("MemProcFS 当前要求证据是单个 Windows 内存镜像文件")
    binary_dir = memprocfs_install_path()
    python = managed_python(toolchain_root())
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "memprocfs:forensic", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=5, message="启动 MemProcFS forensic scan")

    runner = output_dir / "memprocfs_runner.py"
    runner_source = (
        RUNNER_TEMPLATE
        .replace("__BINARY_DIR__", repr(str(binary_dir)))
        .replace("__OUTPUT_DIR__", repr(str(output_dir)))
        .replace("__EVIDENCE_PATH__", repr(str(evidence_path)))
        .replace("__TIMEOUT__", repr(max(60, int(timeout) - 60)))
        .replace("__YARA_RULES__", repr(yara_rules or None))
    )
    runner.write_text(runner_source, encoding="utf-8")
    env = os.environ.copy()
    library_path = str(binary_dir)
    if platform.system().lower() == "darwin":
        env["DYLD_LIBRARY_PATH"] = library_path + os.pathsep + env.get("DYLD_LIBRARY_PATH", "")
    else:
        env["LD_LIBRARY_PATH"] = library_path + os.pathsep + env.get("LD_LIBRARY_PATH", "")
    command = [str(python), str(runner)]
    (output_dir / "command.json").write_text(json.dumps(command, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        completed = subprocess.run(command, text=True, capture_output=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        update_job(conn, job_id, status="failed", progress=100, message="执行超时", error=f"超过 {timeout} 秒")
        return {"job_id": job_id, "status": "failed", "error": f"超过 {timeout} 秒"}
    (output_dir / "stdout.txt").write_text(completed.stdout, encoding="utf-8", errors="replace")
    (output_dir / "stderr.txt").write_text(completed.stderr, encoding="utf-8", errors="replace")
    result_path = output_dir / "memprocfs_result.json"
    result = json.loads(result_path.read_text(encoding="utf-8")) if result_path.exists() else {}
    if completed.returncode != 0 or not result.get("ok"):
        error = result.get("error") or completed.stderr.strip() or completed.stdout.strip() or f"退出码 {completed.returncode}"
        update_job(conn, job_id, status="failed", progress=100, message="MemProcFS 执行失败", error=error[-4000:])
        return {"job_id": job_id, "status": "failed", "error": error[-4000:]}

    ingestion = ingest_csv_outputs(conn, case_id, evidence_id, job_id, output_dir)
    final = {"output_dir": str(output_dir), "process_count": result.get("process_count", 0), **ingestion}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{ingestion['artifact_count']} 个 artifact，{ingestion['total_rows']} 行", result=final)
    audit(conn, "memprocfs.forensic", {"job_id": job_id, "rows": ingestion["total_rows"]})
    return {"job_id": job_id, "status": "completed", **final}

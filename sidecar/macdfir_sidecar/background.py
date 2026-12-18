from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id
from .jobs import create_job, update_job

_BACKGROUND_PROCESSES: list[subprocess.Popen] = []

BACKGROUND_METHODS = {
    "triage.run_report",
    "triage.evidence",
    "vol3.run_profile",
    "vol3.run_plugin",
    "vol2.run_plugin",
    "memprocfs.forensic",
    "memnixfs.export",
    "memory.carve",
    "midi.scan",
    "pdf.scan",
    "polyglot.scan",
    "leapp.run",
    "macapt.run",
    "unifiedlogs.run",
    "mvt.scan",
    "mvt.download_iocs",
    "mvt.decrypt_backup",
    "yara.scan",
    "ioc.extract",
    "search.rebuild",
    "timeline.build",
    "media.analyze",
    "file.carve",
    "network.analyze",
    "sqlite.extract",
    "windows.scan_artifacts",
    "detections.scan",
    "windows.behavior",
    "disk.scan",
    "disk.extract_tree",
    "archive.extract",
    "password.crack",
    "encrypted.decrypt",
    "zeek.scan",
    "mysql.scan",
    "linux.scan_artifacts",
    "reverse.scan",
    "plist.scan",
    "mobile.scan_apps",
    "android.extract_backup",
    "git.scan",
    "vol2.run_quick",
    "competition.grade",
    "vehicle.scan",
    "office.scan",
    "firmware.scan",
    "binary.scan",
    "ransomware.analyze",
    "harmonyos.scan",
    "sqldump.parse",
    "tabular.scan",
}


def start_background_task(case_path: str, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    if method not in BACKGROUND_METHODS:
        raise ValueError(f"方法不允许后台执行：{method}")
    params = dict(params or {})
    params["case_path"] = case_path
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, f"background:{method}", params.get("evidence_id"))
    root = Path(case_path).expanduser().resolve()
    log_dir = root / "background" / f"task_{job_id}"
    log_dir.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(params, ensure_ascii=False)
    stdout_path = log_dir / "stdout.log"
    stderr_path = log_dir / "stderr.log"
    env = dict(os.environ)
    package_root = str(Path(__file__).resolve().parent.parent)
    env["PYTHONPATH"] = package_root + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    command = [
        sys.executable,
        "-m",
        "macdfir_sidecar",
        "--execute-job",
        str(job_id),
        method,
    ]
    with stdout_path.open("w", encoding="utf-8") as stdout, stderr_path.open("w", encoding="utf-8") as stderr:
        process = subprocess.Popen(
            command,
            stdout=stdout,
            stderr=stderr,
            stdin=subprocess.PIPE,
            text=True,
            env=env,
            start_new_session=True,
        )
    try:
        if process.stdin:
            process.stdin.write(payload + "\n")
            process.stdin.close()
    except BrokenPipeError:
        pass
    _BACKGROUND_PROCESSES.append(process)
    _BACKGROUND_PROCESSES[:] = [item for item in _BACKGROUND_PROCESSES if item.poll() is None]
    result = {
        "job_id": job_id,
        "pid": process.pid,
        "method": method,
        "stdout_path": str(stdout_path),
        "stderr_path": str(stderr_path),
    }
    update_job(conn, job_id, status="running", progress=5, message=f"后台进程已启动 pid {process.pid}", result=result)
    audit(conn, "task.start_background", {"job_id": job_id, "method": method, "pid": process.pid})
    return result


def cancel_background_task(case_path: str, job_id: int) -> dict[str, Any]:
    conn = connect(case_path)
    row = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
    if not row:
        raise ValueError(f"任务不存在：{job_id}")
    if row["status"] not in {"queued", "running"}:
        return {"job_id": job_id, "status": row["status"], "cancelled": False, "message": "任务已结束"}
    try:
        data = json.loads(row["result_json"] or "{}")
    except json.JSONDecodeError:
        data = {}
    pid = int(data.get("pid") or 0)
    if pid <= 0:
        raise ValueError("任务没有可取消的后台 pid")
    try:
        os.killpg(pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    except PermissionError as exc:
        raise RuntimeError(f"没有权限停止进程 {pid}") from exc
    for _ in range(10):
        try:
            os.killpg(pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.1)
    else:
        try:
            os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    update_job(conn, job_id, status="cancelled", progress=100, message="后台任务已取消", error="用户取消")
    audit(conn, "task.cancel_background", {"job_id": job_id, "pid": pid})
    return {"job_id": job_id, "status": "cancelled", "cancelled": True, "pid": pid}

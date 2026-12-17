from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any

from .db import connect, get_case_id
from .evidence import import_evidence
from .jobs import create_job, update_job
from .toolchain import install_marker, tool_python, toolchain_root

UDID_RE = re.compile(r"\b(?:[0-9a-fA-F]{24,40}|[0-9a-fA-F]{8}-[0-9a-fA-F]{16})\b")


def adb_path() -> Path:
    state_path = install_marker("android-platform-tools")
    if state_path.exists():
        state = json.loads(state_path.read_text(encoding="utf-8"))
        candidate = Path(str(state.get("install_path") or "")) / "platform-tools" / "adb"
        if candidate.exists():
            return candidate
    candidate = toolchain_root() / "binaries" / "android-platform-tools" / "platform-tools" / "adb"
    if candidate.exists():
        return candidate
    raise RuntimeError("Android Platform Tools 未安装，请先在环境中心安装")


def pymobiledevice3_path() -> Path:
    python = tool_python("pymobiledevice3")
    if python:
        candidate = python.parent / "pymobiledevice3"
        if candidate.exists():
            return candidate
    raise RuntimeError("pymobiledevice3 未安装，请先在环境中心安装")


def run_capture(command: list[str], timeout: int = 60) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, text=True, capture_output=True, timeout=timeout)


def list_devices() -> dict[str, Any]:
    result: dict[str, Any] = {"android": [], "ios": [], "errors": []}
    try:
        completed = run_capture([str(adb_path()), "devices", "-l"], timeout=30)
        for line in completed.stdout.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 2 and parts[1] == "device":
                result["android"].append({"serial": parts[0], "details": " ".join(parts[2:])})
        if completed.returncode != 0:
            result["errors"].append(completed.stderr.strip() or completed.stdout.strip())
    except Exception as exc:
        result["errors"].append(f"adb: {exc}")
    try:
        completed = run_capture([str(pymobiledevice3_path()), "usbmux", "list", "--simple"], timeout=30)
        for line in completed.stdout.splitlines():
            for udid in UDID_RE.findall(line):
                if udid not in [item["udid"] for item in result["ios"]]:
                    result["ios"].append({"udid": udid})
        stderr = completed.stderr.strip()
        if stderr and "Failed to connect" not in stderr:
            result["errors"].append(stderr)
        if not result["ios"] and ("Failed to connect" in completed.stdout or "Failed to connect" in stderr):
            result["errors"].append("iOS usbmuxd 未运行或未连接设备")
    except Exception as exc:
        result["errors"].append(f"pymobiledevice3: {exc}")
    result["count"] = len(result["android"]) + len(result["ios"])
    return result


def acquire_ios_backup(case_path: str, password: str = "", full: bool = False, timeout: int = 7200) -> dict[str, Any]:
    executable = pymobiledevice3_path()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "mobile:ios_backup", None)
    root = Path(case_path).expanduser().resolve()
    target_root = root / "acquired" / f"ios-backup-job-{job_id}"
    target_root.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=5, message="等待 iOS 设备并开始逻辑备份")
    command = [str(executable), "backup2", "backup"]
    if full:
        command.append("--full")
    if password:
        command.extend(["--password", password])
    command.append(str(target_root))
    redacted = ["***" if index > 0 and command[index - 1] == "--password" else part for index, part in enumerate(command)]
    (target_root / "command.json").write_text(json.dumps(redacted, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        completed = subprocess.run(command, text=True, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        update_job(conn, job_id, status="failed", progress=100, message="采集超时", error=f"超过 {timeout} 秒")
        return {"job_id": job_id, "status": "failed", "error": f"超过 {timeout} 秒"}
    (target_root / "stdout.txt").write_text(completed.stdout, encoding="utf-8", errors="replace")
    (target_root / "stderr.txt").write_text(completed.stderr, encoding="utf-8", errors="replace")
    if completed.returncode != 0:
        error = completed.stderr.strip() or completed.stdout.strip() or f"退出码 {completed.returncode}"
        update_job(conn, job_id, status="failed", progress=100, message="iOS 备份失败", error=error[-4000:])
        return {"job_id": job_id, "status": "failed", "error": error[-4000:]}
    candidates = [path for path in target_root.iterdir() if path.is_dir()]
    if not candidates:
        update_job(conn, job_id, status="failed", progress=100, message="iOS 备份失败", error="未生成备份目录")
        return {"job_id": job_id, "status": "failed", "error": "未生成备份目录"}
    backup_dir = candidates[0]
    evidence = import_evidence(case_path, str(backup_dir), label=f"iOS备份-{backup_dir.name}")
    result = {"evidence_id": evidence["id"], "backup_path": str(backup_dir)}
    update_job(conn, job_id, status="completed", progress=100, message="iOS 备份完成并已登记证据", result=result)
    return {"job_id": job_id, "status": "completed", **result}


def acquire_android_pull(case_path: str, remote_path: str = "/sdcard", serial: str = "", timeout: int = 7200) -> dict[str, Any]:
    if not remote_path.startswith("/") or ".." in remote_path:
        raise ValueError("remote_path 必须是设备上的绝对路径且不能包含 ..")
    executable = adb_path()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "mobile:android_pull", None)
    root = Path(case_path).expanduser().resolve()
    target_root = root / "acquired" / f"android-pull-job-{job_id}"
    target_root.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=5, message=f"等待 Android 设备并拉取 {remote_path}")
    base = [str(executable)]
    if serial:
        if not re.fullmatch(r"[A-Za-z0-9._:-]+", serial):
            raise ValueError("serial 格式不合法")
        base.extend(["-s", serial])
    wait = subprocess.run([*base, "wait-for-device"], text=True, capture_output=True, timeout=min(300, timeout))
    if wait.returncode != 0:
        error = wait.stderr.strip() or wait.stdout.strip() or "等待设备失败"
        update_job(conn, job_id, status="failed", progress=100, message="Android 采集失败", error=error)
        return {"job_id": job_id, "status": "failed", "error": error}
    root_attempt = None
    if remote_path == "/data" or remote_path.startswith("/data/"):
        root_attempt = subprocess.run([*base, "root"], text=True, capture_output=True, timeout=30)
        subprocess.run([*base, "wait-for-device"], text=True, capture_output=True, timeout=60)
    content_dir = target_root / "content"
    content_dir.mkdir(parents=True, exist_ok=True)
    relative_parent = Path(remote_path).parent.relative_to("/")
    pull_destination = content_dir / relative_parent
    pull_destination.mkdir(parents=True, exist_ok=True)
    command = [*base, "pull", "-a", remote_path, str(pull_destination)]
    (target_root / "command.json").write_text(json.dumps(command, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        completed = subprocess.run(command, text=True, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        update_job(conn, job_id, status="failed", progress=100, message="采集超时", error=f"超过 {timeout} 秒")
        return {"job_id": job_id, "status": "failed", "error": f"超过 {timeout} 秒"}
    (target_root / "stdout.txt").write_text(completed.stdout, encoding="utf-8", errors="replace")
    (target_root / "stderr.txt").write_text(completed.stderr, encoding="utf-8", errors="replace")
    if root_attempt is not None:
        (target_root / "adb-root.txt").write_text(
            f"returncode={root_attempt.returncode}\nstdout:\n{root_attempt.stdout}\nstderr:\n{root_attempt.stderr}",
            encoding="utf-8",
            errors="replace",
        )
    if completed.returncode != 0:
        error = completed.stderr.strip() or completed.stdout.strip() or f"退出码 {completed.returncode}"
        update_job(conn, job_id, status="failed", progress=100, message="Android 拉取失败", error=error[-4000:])
        return {"job_id": job_id, "status": "failed", "error": error[-4000:]}
    evidence = import_evidence(case_path, str(content_dir), label=f"Android提取-{remote_path.strip('/').replace('/', '_') or 'root'}", evidence_type_override="android_extraction")
    result = {"evidence_id": evidence["id"], "output_path": str(content_dir), "acquisition_log_path": str(target_root)}
    update_job(conn, job_id, status="completed", progress=100, message="Android 拉取完成并已登记证据", result=result)
    return {"job_id": job_id, "status": "completed", **result}

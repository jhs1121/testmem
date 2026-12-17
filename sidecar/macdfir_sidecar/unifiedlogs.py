from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job
from .toolchain import install_marker, toolchain_root


def unifiedlog_executable() -> Path:
    state_path = install_marker("unifiedlogs")
    candidates = []
    if state_path.exists():
        state = json.loads(state_path.read_text(encoding="utf-8"))
        install_path = Path(str(state.get("install_path") or "")).expanduser()
        candidates.append(install_path / "unifiedlog_iterator")
    candidates.append(toolchain_root() / "binaries" / "unifiedlogs" / "unifiedlog_iterator")
    for candidate in candidates:
        if candidate.exists():
            return candidate
    raise RuntimeError("macOS Unified Logs 未安装，请先在环境中心安装")


def count_lines(path: Path) -> int:
    count = 0
    with path.open("rb") as handle:
        for _ in handle:
            count += 1
    return count


def run_unifiedlogs(case_path: str, evidence_id: int | None = None, live: bool = False, timeout: int = 1800) -> dict[str, Any]:
    if not live and evidence_id is None:
        raise ValueError("非 live 模式必须提供 evidence_id")
    evidence = get_evidence(case_path, evidence_id) if evidence_id is not None else None
    executable = unifiedlog_executable()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "macos:unifiedlogs", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    rows_path = output_dir / "rows.jsonl"
    update_job(conn, job_id, status="running", progress=5, message="解析 Unified Logs")
    command = [str(executable), "--mode", "live" if live else "", "--output", str(rows_path), "--format", "jsonl"]
    if live:
        command[2] = "live"
    else:
        if evidence is None:
            raise ValueError("非 live 模式必须提供 evidence_id")
        input_path = Path(evidence["path"]).expanduser().resolve()
        mode = "log-archive" if input_path.is_dir() or input_path.suffix == ".logarchive" else "single-file"
        command[2] = mode
        command.extend(["--input", str(input_path)])
    (output_dir / "command.json").write_text(json.dumps(command, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        completed = subprocess.run(command, text=True, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        update_job(conn, job_id, status="failed", progress=100, message="执行超时", error=f"超过 {timeout} 秒")
        return {"job_id": job_id, "status": "failed", "error": f"超过 {timeout} 秒"}
    (output_dir / "stdout.txt").write_text(completed.stdout, encoding="utf-8", errors="replace")
    (output_dir / "stderr.txt").write_text(completed.stderr, encoding="utf-8", errors="replace")
    if completed.returncode != 0:
        error = completed.stderr.strip() or completed.stdout.strip() or f"退出码 {completed.returncode}"
        update_job(conn, job_id, status="failed", progress=100, message="Unified Logs 执行失败", error=error[-4000:])
        return {"job_id": job_id, "status": "failed", "error": error[-4000:]}
    row_count = count_lines(rows_path) if rows_path.exists() else 0
    cur = conn.execute(
        """
        INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
        VALUES(?,?,?,?,?,?,?,?,?,?)
        """,
        (
            case_id,
            evidence_id,
            job_id,
            "macos_unified_log",
            "unifiedlogs",
            "Live Unified Logs" if live else "Unified Logs",
            row_count,
            str(rows_path),
            utc_now(),
            json.dumps({"live": live}, ensure_ascii=False),
        ),
    )
    conn.commit()
    result = {"artifact_id": int(cur.lastrowid), "row_count": row_count, "output_path": str(rows_path)}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{row_count} 行日志", result=result)
    audit(conn, "unifiedlogs.run", {"job_id": job_id, "rows": row_count, "live": live})
    return {"job_id": job_id, "status": "completed", **result}

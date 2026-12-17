from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any

from .db import connect, row_to_dict, utc_now


def create_job(conn: sqlite3.Connection, case_id: int, job_type: str, evidence_id: int | None = None) -> int:
    cur = conn.execute(
        """
        INSERT INTO jobs(case_id, evidence_id, job_type, status, progress, message, created_at)
        VALUES(?,?,?,?,?,?,?)
        """,
        (case_id, evidence_id, job_type, "queued", 0, None, utc_now()),
    )
    conn.commit()
    return int(cur.lastrowid)


def update_job(
    conn: sqlite3.Connection,
    job_id: int,
    status: str | None = None,
    progress: float | None = None,
    message: str | None = None,
    result: dict[str, Any] | None = None,
    error: str | None = None,
) -> None:
    current = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
    if not current:
        raise ValueError(f"任务不存在：{job_id}")
    next_status = status or current["status"]
    started_at = current["started_at"]
    finished_at = current["finished_at"]
    if next_status == "running" and not started_at:
        started_at = utc_now()
    if next_status in {"completed", "failed", "cancelled"}:
        finished_at = utc_now()
    conn.execute(
        """
        UPDATE jobs
        SET status=?, progress=?, message=?, started_at=?, finished_at=?, result_json=?, error=?
        WHERE id=?
        """,
        (
            next_status,
            current["progress"] if progress is None else progress,
            current["message"] if message is None else message,
            started_at,
            finished_at,
            current["result_json"] if result is None else json.dumps(result, ensure_ascii=False),
            current["error"] if error is None else error,
            job_id,
        ),
    )
    conn.commit()


def pid_matches_background_job(pid: int, job_id: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.killpg(pid, 0)
    except (ProcessLookupError, PermissionError, OSError):
        return False
    proc_cmdline = Path(f"/proc/{pid}/cmdline")
    if proc_cmdline.exists():
        try:
            command = proc_cmdline.read_bytes().replace(b"\x00", b" ").decode(errors="replace")
            return "macdfir_sidecar" in command and str(job_id) in command
        except OSError:
            return False
    return True


def reconcile_background_jobs(conn: sqlite3.Connection) -> int:
    rows = conn.execute("SELECT * FROM jobs WHERE status IN ('queued','running') AND job_type LIKE 'background:%'").fetchall()
    stale = 0
    for row in rows:
        try:
            data = json.loads(row["result_json"] or "{}")
        except json.JSONDecodeError:
            data = {}
        pid = int(data.get("pid") or 0)
        if pid_matches_background_job(pid, int(row["id"])):
            continue
        stale += 1
        update_job(
            conn,
            int(row["id"]),
            status="failed",
            progress=100,
            message="后台进程已退出但未正常回报结果",
            error=f"后台进程 pid {pid} 不存在或不是当前任务；可能是应用/系统重启导致",
        )
    if stale:
        conn.execute(
            "INSERT INTO audit_log(ts, action, details_json) VALUES(?,?,?)",
            (utc_now(), "tasks.reconcile_stale", json.dumps({"stale_jobs": stale}, ensure_ascii=False)),
        )
        conn.commit()
    return stale


def list_jobs(case_path: str) -> list[dict[str, Any]]:
    conn = connect(case_path)
    reconcile_background_jobs(conn)
    rows = conn.execute("SELECT * FROM jobs ORDER BY id DESC LIMIT 200").fetchall()
    return [row_to_dict(row) for row in rows]

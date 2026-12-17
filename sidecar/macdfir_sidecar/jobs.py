from __future__ import annotations

import json
import sqlite3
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


def list_jobs(case_path: str) -> list[dict[str, Any]]:
    conn = connect(case_path)
    rows = conn.execute("SELECT * FROM jobs ORDER BY id DESC LIMIT 200").fetchall()
    return [row_to_dict(row) for row in rows]

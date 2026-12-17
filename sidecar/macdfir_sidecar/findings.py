from __future__ import annotations

import json
from typing import Any

from .db import audit, connect, get_case_id, row_to_dict, utc_now


def add_finding(
    case_path: str,
    title: str,
    summary: str = "",
    severity: str = "medium",
    tags: str = "",
    artifact_id: int | None = None,
    row_index: int | None = None,
    row: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if not title.strip():
        raise ValueError("发现标题不能为空")
    if severity not in {"low", "medium", "high", "critical"}:
        raise ValueError("severity 必须是 low/medium/high/critical")
    conn = connect(case_path)
    case_id = get_case_id(conn)
    cur = conn.execute(
        """
        INSERT INTO findings(case_id, artifact_id, title, summary, severity, tags, row_index, row_json, created_at)
        VALUES(?,?,?,?,?,?,?,?,?)
        """,
        (case_id, artifact_id, title.strip(), summary, severity, tags, row_index, json.dumps(row or {}, ensure_ascii=False), utc_now()),
    )
    conn.commit()
    finding_id = int(cur.lastrowid)
    audit(conn, "finding.add", {"finding_id": finding_id, "title": title})
    row_out = conn.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
    return row_to_dict(row_out)


def list_findings(case_path: str) -> list[dict[str, Any]]:
    conn = connect(case_path)
    rows = conn.execute("SELECT * FROM findings ORDER BY id DESC").fetchall()
    return [row_to_dict(row) for row in rows]


def delete_finding(case_path: str, finding_id: int) -> dict[str, Any]:
    conn = connect(case_path)
    conn.execute("DELETE FROM findings WHERE id=?", (int(finding_id),))
    conn.commit()
    audit(conn, "finding.delete", {"finding_id": int(finding_id)})
    return {"deleted": True, "finding_id": int(finding_id)}

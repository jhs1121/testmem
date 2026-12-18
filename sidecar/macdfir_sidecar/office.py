from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from .db import connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job
from .toolchain import tool_python




def office_password_candidates(conn, limit: int = 1000) -> list[str]:
    candidates: list[str] = []
    seen = set()
    interesting_keys = {"plaintext", "answer_candidate", "password", "passwd", "credential", "decrypted_text"}
    try:
        artifact_rows = conn.execute("SELECT storage_path FROM artifacts WHERE storage_path IS NOT NULL ORDER BY id DESC LIMIT 80").fetchall()
    except Exception:
        return candidates
    for artifact in artifact_rows:
        path = Path(str(artifact["storage_path"]))
        if not path.exists() or path.suffix.lower() not in {".jsonl", ".json", ".csv", ".txt", ".log"}:
            continue
        try:
            if path.stat().st_size > 512 * 1024 * 1024:
                continue
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines[:200000]:
            values: list[str] = []
            try:
                row = json.loads(line)
                if isinstance(row, dict):
                    for key in interesting_keys:
                        value = row.get(key)
                        if isinstance(value, str):
                            values.append(value)
                    for key, value in row.items():
                        lowered = str(key).lower()
                        if isinstance(value, str) and ("password" in lowered or "pwd" in lowered or lowered in {"lock", "r_pwd", "mxt_pwd"}):
                            values.append(value)
            except json.JSONDecodeError:
                pass
            for match in re_find_password_strings(line):
                values.append(match)
            for value in values:
                value = value.strip()
                if 1 <= len(value) <= 256 and "\n" not in value and value not in seen:
                    seen.add(value)
                    candidates.append(value)
                    if len(candidates) >= limit:
                        return candidates
    return candidates


def re_find_password_strings(line: str) -> list[str]:
    import re
    output: list[str] = []
    for match in re.finditer(r"(?:password|passwd|pwd|lock|r_pwd|mxt_pwd|密码)\s*[:=：]\s*[\"']([^\"'\r\n]{1,128})[\"']", line, re.I):
        output.append(match.group(1).strip())
    return output


def run_office_scan(case_path: str, evidence_id: int, max_files: int = 1000, timeout: int = 1200) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    target = Path(evidence["path"]).expanduser().resolve()
    python = tool_python("media-tools")
    if not python:
        raise RuntimeError("Media Analysis Tools 未安装，请先在环境中心安装")
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "office:scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    rows_path = output_dir / "office_rows.jsonl"
    update_job(conn, job_id, status="running", progress=20, message="解析 Office/WPS 元数据、隐藏内容和嵌入对象")
    passwords_path = output_dir / "office_password_candidates.txt"
    candidates = office_password_candidates(conn)
    passwords_path.write_text("\n".join(candidates) + ("\n" if candidates else ""), encoding="utf-8")
    worker = Path(__file__).with_name("office_worker.py")
    command = [str(python), str(worker), str(target), str(rows_path), str(output_dir), "--max-files", str(max_files), "--password-file", str(passwords_path)]
    try:
        completed = subprocess.run(command, text=True, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            passwords_path.unlink(missing_ok=True)
        except OSError:
            pass
        update_job(conn, job_id, status="failed", progress=100, message="执行超时", error=f"超过 {timeout} 秒")
        return {"job_id": job_id, "status": "failed", "error": f"超过 {timeout} 秒"}
    (output_dir / "stdout.txt").write_text(completed.stdout, encoding="utf-8", errors="replace")
    (output_dir / "stderr.txt").write_text(completed.stderr, encoding="utf-8", errors="replace")
    try:
        passwords_path.unlink(missing_ok=True)
    except OSError:
        pass
    try:
        runner_result = json.loads(completed.stdout.strip().splitlines()[-1]) if completed.stdout.strip() else {}
    except json.JSONDecodeError:
        runner_result = {}
    if completed.returncode != 0 or not runner_result.get("ok"):
        error = completed.stderr.strip() or completed.stdout.strip() or f"退出码 {completed.returncode}"
        update_job(conn, job_id, status="failed", progress=100, message="Office/WPS 解析失败", error=error[-4000:])
        return {"job_id": job_id, "status": "failed", "error": error[-4000:]}
    row_count = int(runner_result.get("rows", 0))
    cur = conn.execute(
        """
        INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
        VALUES(?,?,?,?,?,?,?,?,?,?)
        """,
        (case_id, evidence_id, job_id, "office_document", "office-worker", "Office/WPS Metadata Hidden Content", row_count, str(rows_path), utc_now(), json.dumps({"files": runner_result.get("files", 0), "target_path": str(target)}, ensure_ascii=False)),
    )
    conn.commit()
    result = {"artifact_id": int(cur.lastrowid), "row_count": row_count, "files": runner_result.get("files", 0)}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{row_count} 行 Office/WPS 分析结果", result=result)
    return {"job_id": job_id, "status": "completed", **result}

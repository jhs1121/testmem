from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from .db import connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job
from .toolchain import tool_python


def run_ransomware_analysis(case_path: str, evidence_id: int, timeout: int = 1200) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    target = Path(evidence["path"]).expanduser().resolve()
    # Individual encrypted files are normally only one part of an incident set;
    # use the parent directory so sibling EVTX/PCAP artifacts can supply key material.
    if target.is_file() and target.name.lower().endswith((".enc", ".encrypted")):
        target = target.parent
    python = tool_python("windows-artifacts")
    if not python:
        raise RuntimeError("Windows Artifact Parsers 未安装，请先在环境中心安装")
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "ransomware:analyze", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=20, message="关联 EVTX/PCAP/C2 payload 恢复勒索加密密钥")
    worker = Path(__file__).with_name("ransomware_worker.py")
    command = [str(python), str(worker), str(target), str(output_dir)]
    try:
        completed = subprocess.run(command, text=True, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        update_job(conn, job_id, status="failed", progress=100, message="执行超时", error=f"超过 {timeout} 秒")
        return {"job_id": job_id, "status": "failed", "error": f"超过 {timeout} 秒"}
    (output_dir / "stdout.txt").write_text(completed.stdout, encoding="utf-8", errors="replace")
    (output_dir / "stderr.txt").write_text(completed.stderr, encoding="utf-8", errors="replace")
    try:
        runner_result = json.loads(completed.stdout.strip().splitlines()[-1]) if completed.stdout.strip() else {}
    except json.JSONDecodeError:
        runner_result = {}
    if completed.returncode != 0 or not runner_result.get("ok"):
        error = completed.stderr.strip() or completed.stdout.strip() or f"退出码 {completed.returncode}"
        update_job(conn, job_id, status="failed", progress=100, message="勒索加密分析失败", error=error[-4000:])
        return {"job_id": job_id, "status": "failed", "error": error[-4000:]}
    rows = runner_result.get("rows") or []
    rows_path = output_dir / "ransomware_rows.jsonl"
    with rows_path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
    summary = runner_result.get("summary") or {}
    decrypt_rows = [row for row in rows if row.get("kind") == "encrypted_file_decrypt"]
    decrypted_count = sum(bool(row.get("decrypted")) for row in decrypt_rows)
    cur = conn.execute(
        """
        INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
        VALUES(?,?,?,?,?,?,?,?,?,?)
        """,
        (case_id, evidence_id, job_id, "ransomware_analysis", "ransomware-key-recovery", "Ransomware Key Recovery", len(rows), str(rows_path), utc_now(), json.dumps(summary, ensure_ascii=False)),
    )
    conn.commit()
    result = {"artifact_id": int(cur.lastrowid), "row_count": len(rows), "decrypted_files": decrypted_count, "encrypted_files": len(decrypt_rows), "output_dir": str(output_dir), **summary}
    status = "completed" if decrypted_count or not decrypt_rows else "failed"
    update_job(conn, job_id, status=status, progress=100, message=f"完成，{decrypted_count}/{len(decrypt_rows)} 个加密文件恢复", result=result, error="未能恢复任何加密文件" if status == "failed" else None)
    return {"job_id": job_id, "status": status, **result}

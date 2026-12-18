from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job
from .toolchain import tool_python

OUTPUT_TABLES = {
    "windows_evtx_events.jsonl": ("windows_evtx", "Windows EVTX Events"),
    "windows_registry_keys.jsonl": ("windows_registry", "Windows Registry Keys"),
    "browser_history.jsonl": ("browser_history", "Browser History"),
    "browser_downloads.jsonl": ("browser_history", "Browser Downloads"),
    "windows_mft_entries.jsonl": ("windows_mft", "Windows MFT Entries"),
    "windows_usn_journal.jsonl": ("windows_usn", "Windows USN Journal"),
    "windows_registry_transaction_logs.jsonl": ("windows_registry_transaction_log", "Registry Transaction Log Strings"),
    "windows_artifact_sources.jsonl": ("windows_artifact_sources", "Windows Artifact Sources"),
}


def windows_python() -> Path:
    python = tool_python("windows-artifacts")
    if not python:
        raise RuntimeError("Windows Artifact Parsers 未安装，请先在环境中心安装 windows-artifacts")
    return python


def ingest_windows_outputs(conn, case_id: int, evidence_id: int, job_id: int, output_dir: Path) -> dict[str, Any]:
    artifacts = []
    total_rows = 0
    for filename, (artifact_type, name) in OUTPUT_TABLES.items():
        table_path = output_dir / filename
        if not table_path.exists():
            continue
        with table_path.open("r", encoding="utf-8", errors="replace") as table_file:
            row_count = sum(1 for line in table_file if line.strip())
        if not row_count and filename != "windows_artifact_sources.jsonl":
            continue
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (
                case_id,
                evidence_id,
                job_id,
                artifact_type,
                "windows-artifacts",
                name,
                row_count,
                str(table_path),
                utc_now(),
                json.dumps({"source_table": str(table_path)}, ensure_ascii=False),
            ),
        )
        artifacts.append({"artifact_id": int(cur.lastrowid), "name": name, "row_count": row_count})
        total_rows += row_count
    conn.commit()
    return {"artifact_count": len(artifacts), "total_rows": total_rows, "artifacts": artifacts}


def run_windows_artifact_scan(case_path: str, evidence_id: int, timeout: int = 1800, max_rows_per_source: int = 100000) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    evidence_path = Path(evidence["path"]).expanduser().resolve()
    if not evidence_path.exists():
        raise ValueError("证据路径不存在")
    python = windows_python()
    worker = Path(__file__).with_name("windows_worker.py")
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "windows:artifact_scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    command = [str(python), str(worker), str(evidence_path), str(output_dir), str(max(100, min(int(max_rows_per_source), 500000)))]
    (output_dir / "command.json").write_text(json.dumps(command, ensure_ascii=False, indent=2), encoding="utf-8")
    update_job(conn, job_id, status="running", progress=10, message="扫描 Windows EVTX/注册表/浏览器/$MFT artifact")
    try:
        completed = subprocess.run(command, text=True, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        update_job(conn, job_id, status="failed", progress=100, message="执行超时", error=f"超过 {timeout} 秒")
        return {"job_id": job_id, "status": "failed", "error": f"超过 {timeout} 秒"}
    (output_dir / "stdout.txt").write_text(completed.stdout, encoding="utf-8", errors="replace")
    (output_dir / "stderr.txt").write_text(completed.stderr, encoding="utf-8", errors="replace")
    if completed.returncode != 0:
        error = completed.stderr.strip() or completed.stdout.strip() or f"退出码 {completed.returncode}"
        update_job(conn, job_id, status="failed", progress=100, message="Windows artifact 解析失败", error=error[-4000:])
        return {"job_id": job_id, "status": "failed", "error": error[-4000:]}
    ingestion = ingest_windows_outputs(conn, case_id, evidence_id, job_id, output_dir)
    summary = json.loads((output_dir / "summary.json").read_text(encoding="utf-8")) if (output_dir / "summary.json").exists() else {}
    result = {"output_dir": str(output_dir), "summary": summary, **ingestion}
    if not summary.get("candidate_files"):
        message = "完成，但未发现 EVTX/注册表/浏览器 History/places.sqlite 文件"
    else:
        message = (
            f"完成，{summary.get('candidate_files', 0)} 个候选文件，"
            f"EVTX {summary.get('evtx_events', 0)} 行，注册表 {summary.get('registry_keys', 0)} 行，事务日志线索 {summary.get('registry_transaction_log_rows', 0)} 行，浏览器 {summary.get('browser_history_rows', 0)} 行，MFT {summary.get('mft_entries', 0)} 行/USN {summary.get('usn_records', 0)} 行"
        )
    update_job(conn, job_id, status="completed", progress=100, message=message, result=result)
    audit(conn, "windows.scan_artifacts", {"job_id": job_id, "candidate_files": summary.get("candidate_files", 0), "rows": ingestion["total_rows"]})
    return {"job_id": job_id, "status": "completed", **result}

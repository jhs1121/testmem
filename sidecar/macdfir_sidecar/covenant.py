from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job
from .network import network_python

OUTPUT_TABLES = {
    "covenant_messages.jsonl": "covenant_c2_messages",
}


def ingest_covenant_outputs(conn, case_id: int, evidence_id: int, job_id: int, output_dir: Path) -> dict[str, Any]:
    artifacts = []
    total_rows = 0
    for filename, artifact_type in OUTPUT_TABLES.items():
        table_path = output_dir / filename
        if not table_path.exists():
            continue
        with table_path.open("r", encoding="utf-8", errors="replace") as table_file:
            row_count = sum(1 for line in table_file if line.strip())
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (case_id, evidence_id, job_id, artifact_type, "covenant-worker", "Covenant C2 Messages", row_count, str(table_path), utc_now(), json.dumps({"source_table": str(table_path)}, ensure_ascii=False)),
        )
        artifacts.append({"artifact_id": int(cur.lastrowid), "name": "Covenant C2 Messages", "row_count": row_count})
        total_rows += row_count
    conn.commit()
    return {"artifact_count": len(artifacts), "total_rows": total_rows, "artifacts": artifacts}


def run_covenant_scan(case_path: str, evidence_id: int, timeout: int = 1800) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    evidence_path = Path(evidence["path"]).expanduser().resolve()
    python = network_python()
    worker = Path(__file__).with_name("covenant_worker.py")
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "network:covenant_scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    if evidence_path.is_dir():
        scan_root = evidence_path
    elif evidence_path.is_file():
        # Do not recursively scan an arbitrary parent such as Downloads or /tmp.
        # Stage only the capture itself plus same-directory memory/capture-looking
        # siblings as symlinks; this preserves the challenge-bundle correlation
        # without touching unrelated evidence.
        scan_root = output_dir / "covenant_input_links"
        scan_root.mkdir(parents=True, exist_ok=True)
        candidates = [evidence_path]
        memory_ext = {".dmp", ".dump", ".mdmp", ".raw", ".mem", ".lime", ".avml"}
        pcap_ext = {".pcap", ".pcapng"}
        for sibling in sorted(evidence_path.parent.iterdir()):
            if len(candidates) >= 100:
                break
            if not sibling.is_file() or sibling == evidence_path:
                continue
            lower = sibling.name.lower()
            if sibling.suffix.lower() in memory_ext | pcap_ext or "svchost" in lower or "powershell" in lower:
                candidates.append(sibling)
        for index, candidate in enumerate(candidates):
            link = scan_root / f"{index:03d}_{candidate.name}"
            try:
                if link.exists() or link.is_symlink():
                    link.unlink()
                os.symlink(candidate, link)
            except OSError:
                pass
    else:
        raise ValueError("Covenant C2 分析需要目录或可定位的邻近证据目录")
    command = [str(python), str(worker), str(scan_root), str(output_dir)]
    (output_dir / "command.json").write_text(json.dumps(command, ensure_ascii=False, indent=2), encoding="utf-8")
    update_job(conn, job_id, status="running", progress=10, message="扫描 Covenant C2 流量与内存密钥")
    try:
        completed = subprocess.run(command, text=True, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        update_job(conn, job_id, status="failed", progress=100, message="执行超时", error=f"超过 {timeout} 秒")
        return {"job_id": job_id, "status": "failed", "error": f"超过 {timeout} 秒"}
    (output_dir / "stdout.txt").write_text(completed.stdout, encoding="utf-8", errors="replace")
    (output_dir / "stderr.txt").write_text(completed.stderr, encoding="utf-8", errors="replace")
    if completed.returncode != 0:
        error = completed.stderr.strip() or completed.stdout.strip() or f"退出码 {completed.returncode}"
        update_job(conn, job_id, status="failed", progress=100, message="Covenant C2 分析失败", error=error[-4000:])
        return {"job_id": job_id, "status": "failed", "error": error[-4000:]}
    ingestion = ingest_covenant_outputs(conn, case_id, evidence_id, job_id, output_dir)
    summary = json.loads((output_dir / "summary.json").read_text(encoding="utf-8")) if (output_dir / "summary.json").exists() else {}
    result = {"output_dir": str(output_dir), "summary": summary, **ingestion}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，Covenant 消息 {summary.get('messages', 0)} 行，解密 {summary.get('decrypted_messages', 0)} 行", result=result)
    audit(conn, "network.covenant_scan", {"job_id": job_id, "messages": summary.get("messages", 0), "decrypted": summary.get("decrypted_messages", 0)})
    return {"job_id": job_id, "status": "completed", **result}

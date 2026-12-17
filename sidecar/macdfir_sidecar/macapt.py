from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job
from .toolchain import tool_python, tool_source

INPUT_TYPES = {
    ".dd": "DD",
    ".img": "DD",
    ".raw": "DD",
    ".dmg": "DMG",
    ".e01": "E01",
    ".ex01": "E01",
    ".sparseimage": "SPARSE",
    ".vmdk": "VMDK",
    ".aff4": "AFF4",
    ".zip": "UAC",
    ".tar": "UAC",
    ".gz": "UAC",
}


def macapt_paths() -> tuple[Path, Path]:
    python = tool_python("mac_apt")
    source = tool_source("mac_apt")
    if not python or not source:
        raise RuntimeError("mac_apt 未安装，请先在环境中心安装")
    script = source / "mac_apt.py"
    if not script.exists():
        raise RuntimeError(f"找不到 mac_apt 入口：{script}")
    return python, script


def input_type_for_evidence(evidence: dict[str, Any]) -> str:
    path = Path(evidence["path"])
    if path.is_dir():
        return "MOUNTED"
    return INPUT_TYPES.get(path.suffix.lower(), "DD")


def ingest_jsonl_outputs(conn, case_id: int, evidence_id: int, job_id: int, output_dir: Path) -> dict[str, Any]:
    artifacts = []
    total_rows = 0
    for table_path in sorted(output_dir.rglob("*.jsonl")):
        if "ingested" in table_path.parts:
            continue
        rows_path = output_dir / "ingested" / f"{table_path.stem}.jsonl"
        rows_path.parent.mkdir(parents=True, exist_ok=True)
        row_count = 0
        with table_path.open("r", encoding="utf-8", errors="replace") as source, rows_path.open("w", encoding="utf-8") as target:
            for line in source:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    row = {"raw": line}
                target.write(json.dumps(row, ensure_ascii=False) + "\n")
                row_count += 1
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (
                case_id,
                evidence_id,
                job_id,
                "macos_host_analysis",
                "mac_apt",
                table_path.stem,
                row_count,
                str(rows_path),
                utc_now(),
                json.dumps({"source_table": str(table_path)}, ensure_ascii=False),
            ),
        )
        artifacts.append({"artifact_id": int(cur.lastrowid), "name": table_path.stem, "row_count": row_count})
        total_rows += row_count
    conn.commit()
    return {"artifact_count": len(artifacts), "total_rows": total_rows, "artifacts": artifacts[:100]}


def run_macapt(case_path: str, evidence_id: int, plugins: str = "FAST", timeout: int = 1800) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    python, script = macapt_paths()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "mac_apt:parse", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    input_type = input_type_for_evidence(evidence)
    plugin_args = plugins.split() if plugins.strip() else ["FAST"]
    update_job(conn, job_id, status="running", progress=5, message=f"启动 mac_apt，输入类型 {input_type}")

    command = [
        str(python),
        str(script),
        input_type,
        evidence["path"],
        "-o",
        str(output_dir),
        "-j",
        *plugin_args,
    ]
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
        update_job(conn, job_id, status="failed", progress=100, message="mac_apt 执行失败", error=error[-4000:])
        return {"job_id": job_id, "status": "failed", "error": error[-4000:]}

    ingestion = ingest_jsonl_outputs(conn, case_id, evidence_id, job_id, output_dir)
    result = {"input_type": input_type, "output_dir": str(output_dir), **ingestion}
    update_job(
        conn,
        job_id,
        status="completed",
        progress=100,
        message=f"完成，{ingestion['artifact_count']} 个 artifact，{ingestion['total_rows']} 行",
        result=result,
    )
    audit(conn, "macapt.run", {"job_id": job_id, "rows": ingestion["total_rows"]})
    return {"job_id": job_id, "status": "completed", **result}

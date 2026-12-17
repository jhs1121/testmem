from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job
from .toolchain import tool_python


def mvt_command(platform_name: str, evidence: dict[str, Any]) -> tuple[Path, list[str]]:
    python = tool_python("mvt")
    if not python:
        raise RuntimeError("MVT 未安装，请先在环境中心安装")
    binary_dir = python.parent
    evidence_type = evidence.get("evidence_type", "")
    if platform_name == "ios":
        executable = binary_dir / "mvt-ios"
        command = "check-backup" if evidence_type in {"ios_backup", "ios_backup_archive"} else "check-fs"
    elif platform_name == "android":
        executable = binary_dir / "mvt-android"
        if evidence_type == "androidqf_acquisition":
            command = "check-androidqf"
        elif evidence_type == "android_backup":
            command = "check-backup"
        elif evidence_type in {"android_extraction", "android_archive"}:
            raise ValueError("MVT 不支持直接扫描 /data/data 原始提取；请使用 androidqf 采集包或 Android .ab 备份")
        else:
            command = "check-androidqf"
    else:
        raise ValueError("platform 必须是 ios 或 android")
    if not executable.exists():
        raise RuntimeError(f"找不到 MVT 命令：{executable}")
    return executable, [command]


def rows_from_json(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, list):
        return [item if isinstance(item, dict) else {"value": item} for item in value]
    if isinstance(value, dict):
        for key in ["results", "artifacts", "detections", "timeline", "data"]:
            if isinstance(value.get(key), list):
                return [item if isinstance(item, dict) else {"value": item} for item in value[key]]
        return [value]
    return [{"value": value}]


def ingest_json_outputs(conn, case_id: int, evidence_id: int, job_id: int, output_dir: Path) -> dict[str, Any]:
    artifacts = []
    total_rows = 0
    for json_path in sorted(output_dir.glob("*.json")):
        if json_path.name in {"command.json", "mvt_result.json"}:
            continue
        try:
            payload = json.loads(json_path.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError:
            continue
        rows = rows_from_json(payload)
        rows_path = output_dir / "ingested" / f"{json_path.stem}.jsonl"
        rows_path.parent.mkdir(parents=True, exist_ok=True)
        with rows_path.open("w", encoding="utf-8") as handle:
            for row in rows:
                handle.write(json.dumps(row, ensure_ascii=False) + "\n")
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (
                case_id,
                evidence_id,
                job_id,
                "mobile_mvt",
                "mvt",
                json_path.stem,
                len(rows),
                str(rows_path),
                utc_now(),
                json.dumps({"source_file": str(json_path)}, ensure_ascii=False),
            ),
        )
        artifacts.append({"artifact_id": int(cur.lastrowid), "name": json_path.stem, "row_count": len(rows)})
        total_rows += len(rows)
    conn.commit()
    return {"artifact_count": len(artifacts), "total_rows": total_rows, "artifacts": artifacts[:100]}


def run_mvt_scan(case_path: str, evidence_id: int, platform_name: str = "ios", timeout: int = 1800) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    executable, command_args = mvt_command(platform_name, evidence)
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, f"mvt:{platform_name}", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=5, message=f"启动 MVT {platform_name}")
    mode_args = ["--fast"] if platform_name == "ios" else ["--non-interactive"]
    command = [str(executable), *command_args, *mode_args, "-o", str(output_dir), evidence["path"]]
    (output_dir / "command.json").write_text(json.dumps(command, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        completed = subprocess.run(command, text=True, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        update_job(conn, job_id, status="failed", progress=100, message="执行超时", error=f"超过 {timeout} 秒")
        return {"job_id": job_id, "status": "failed", "error": f"超过 {timeout} 秒"}
    (output_dir / "stdout.txt").write_text(completed.stdout, encoding="utf-8", errors="replace")
    (output_dir / "stderr.txt").write_text(completed.stderr, encoding="utf-8", errors="replace")
    usage_error = completed.stderr.lstrip().startswith("Usage:") or "\nUsage: " in completed.stderr
    if completed.returncode != 0 or usage_error:
        error = completed.stderr.strip() or completed.stdout.strip() or f"退出码 {completed.returncode}"
        update_job(conn, job_id, status="failed", progress=100, message="MVT 执行失败", error=error[-4000:])
        return {"job_id": job_id, "status": "failed", "error": error[-4000:]}
    ingestion = ingest_json_outputs(conn, case_id, evidence_id, job_id, output_dir)
    result = {"output_dir": str(output_dir), **ingestion}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{ingestion['artifact_count']} 个 artifact，{ingestion['total_rows']} 行", result=result)
    audit(conn, "mvt.scan", {"job_id": job_id, "rows": ingestion["total_rows"]})
    return {"job_id": job_id, "status": "completed", **result}

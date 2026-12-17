from __future__ import annotations

import csv
import json
import subprocess
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job
from .toolchain import tool_python, tool_source

PARSERS = {
    "ileapp": {
        "script": "ileapp.py",
        "artifact_type": "ios_analysis",
        "display": "iLEAPP",
    },
    "aleapp": {
        "script": "aleapp.py",
        "artifact_type": "android_analysis",
        "display": "ALEAPP",
    },
}

ARCHIVE_TYPES = {
    ".zip": "zip",
    ".tar": "tar",
    ".tgz": "tar",
    ".gz": "gz",
    ".xz": "tar",
}
IMAGE_TYPES = {".img", ".dd", ".bin", ".001", ".e01", ".ex01", ".aff4", ".dmg", ".sparseimage", ".vmdk", ".vhd", ".vhdx", ".qcow2"}


def parser_paths(parser: str) -> tuple[Path, Path]:
    if parser not in PARSERS:
        raise ValueError(f"未知解析器：{parser}")
    python = tool_python(parser)
    source = tool_source(parser)
    if not python or not source:
        raise RuntimeError(f"{PARSERS[parser]['display']} 未安装，请先在环境中心安装")
    script = source / PARSERS[parser]["script"]
    if not script.exists():
        raise RuntimeError(f"找不到解析器入口：{script}")
    return python, script


def input_type_for_evidence(evidence: dict[str, Any], parser: str) -> str:
    path = Path(evidence["path"])
    evidence_type = evidence["evidence_type"]
    if path.is_dir():
        if parser == "ileapp" and evidence_type == "ios_backup":
            return "itunes"
        return "fs"
    suffix = path.suffix.lower()
    if suffix in IMAGE_TYPES:
        return "raw"
    return ARCHIVE_TYPES.get(suffix, "file")


def read_tsv_rows(path: Path, output_handle, max_cell_bytes: int = 64 * 1024) -> int:
    count = 0
    with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as handle:
        sample = handle.read(4096)
        handle.seek(0)
        delimiter = "\t" if "\t" in sample else ","
        reader = csv.DictReader(handle, delimiter=delimiter)
        for row in reader:
            clean = {
                str(key): (value[:max_cell_bytes] if isinstance(value, str) else value)
                for key, value in row.items()
                if key is not None
            }
            output_handle.write(json.dumps(clean, ensure_ascii=False) + "\n")
            count += 1
    return count


def ingest_tabular_outputs(
    conn,
    case_id: int,
    evidence_id: int,
    job_id: int,
    parser: str,
    output_dir: Path,
) -> dict[str, Any]:
    artifacts = []
    total_rows = 0
    for table_path in sorted(output_dir.rglob("*.tsv")) + sorted(output_dir.rglob("*.csv")):
        if "_TSV Exports" not in table_path.parts and table_path.suffix.lower() == ".tsv":
            continue
        rows_path = output_dir / "ingested" / f"{table_path.stem}.jsonl"
        rows_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with rows_path.open("w", encoding="utf-8") as output_handle:
                row_count = read_tsv_rows(table_path, output_handle)
        except (OSError, csv.Error) as exc:
            rows_path.write_text(json.dumps({"error": str(exc)}, ensure_ascii=False) + "\n", encoding="utf-8")
            row_count = 0
        artifact_name = table_path.stem
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (
                case_id,
                evidence_id,
                job_id,
                PARSERS[parser]["artifact_type"],
                parser,
                artifact_name,
                row_count,
                str(rows_path),
                utc_now(),
                json.dumps({"source_table": str(table_path)}, ensure_ascii=False),
            ),
        )
        artifacts.append({"artifact_id": int(cur.lastrowid), "name": artifact_name, "row_count": row_count})
        total_rows += row_count
    conn.commit()
    return {"artifact_count": len(artifacts), "total_rows": total_rows, "artifacts": artifacts[:100]}


def run_leapp_parser(case_path: str, evidence_id: int, parser: str, timeout: int = 1800) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    python, script = parser_paths(parser)
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, f"{parser}:parse", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    input_type = input_type_for_evidence(evidence, parser)
    update_job(conn, job_id, status="running", progress=5, message=f"启动 {parser}，输入类型 {input_type}")

    command = [
        str(python),
        str(script),
        "-t",
        input_type,
        "-i",
        evidence["path"],
        "-o",
        str(output_dir),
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
        update_job(conn, job_id, status="failed", progress=100, message="解析器执行失败", error=error[-4000:])
        return {"job_id": job_id, "status": "failed", "error": error[-4000:]}

    update_job(conn, job_id, status="running", progress=80, message="正在入库 TSV/CSV 结果")
    ingestion = ingest_tabular_outputs(conn, case_id, evidence_id, job_id, parser, output_dir)
    result = {
        "parser": parser,
        "input_type": input_type,
        "output_dir": str(output_dir),
        **ingestion,
    }
    update_job(
        conn,
        job_id,
        status="completed",
        progress=100,
        message=f"完成，{ingestion['artifact_count']} 个 artifact，{ingestion['total_rows']} 行",
        result=result,
    )
    audit(conn, "leapp.run", {"job_id": job_id, "parser": parser, "rows": ingestion["total_rows"]})
    return {"job_id": job_id, "status": "completed", **result}

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job
from .toolchain import tool_python

RUNNER_TEMPLATE = r'''
import json
import os
import sys
import traceback

rules_path = __RULES_PATH__
target_path = __TARGET_PATH__
rows_output = __ROWS_OUTPUT__
max_file_bytes = int(__MAX_FILE_BYTES__)

result = {"ok": False, "error": "", "scanned_files": 0, "matches": 0}
try:
    import yara
    rules = yara.compile(filepath=rules_path)
    rows = []
    seen = set()

    def scan_file(path):
        size = os.path.getsize(path)
        if size > max_file_bytes:
            return 0
        overlap = 1024 * 1024
        chunk_size = 32 * 1024 * 1024
        with open(path, "rb") as handle:
            base = 0
            while True:
                chunk = handle.read(chunk_size)
                if not chunk:
                    break
                matches = rules.match(data=chunk)
                for match in matches:
                    strings = getattr(match, "strings", [])
                    if not strings:
                        key = (match.rule, "", base, path)
                        if key not in seen:
                            seen.add(key)
                            rows.append({"rule": match.rule, "namespace": getattr(match, "namespace", ""), "offset": base, "file": path, "tags": list(getattr(match, "tags", [])), "meta": dict(getattr(match, "meta", {}))})
                    for item in strings:
                        instances = getattr(item, "instances", [])
                        if not instances:
                            instances = [item]
                        for instance in instances:
                            offset = base + int(getattr(instance, "offset", 0))
                            data = getattr(instance, "matched_data", getattr(instance, "data", b""))
                            try:
                                text = bytes(data).decode("utf-8", "replace")
                            except Exception:
                                text = repr(data)
                            key = (match.rule, getattr(item, "identifier", ""), offset, path)
                            if key in seen:
                                continue
                            seen.add(key)
                            rows.append({
                                "rule": match.rule,
                                "namespace": getattr(match, "namespace", ""),
                                "identifier": getattr(item, "identifier", ""),
                                "offset": offset,
                                "file": path,
                                "match": text[:500],
                                "tags": list(getattr(match, "tags", [])),
                                "meta": dict(getattr(match, "meta", {})),
                            })
                if len(chunk) < chunk_size:
                    break
                base += chunk_size - overlap
                handle.seek(base)
        return 1

    if os.path.isfile(target_path):
        result["scanned_files"] += scan_file(target_path)
    else:
        for root, _, files in os.walk(target_path):
            for name in files:
                result["scanned_files"] += scan_file(os.path.join(root, name))
    with open(rows_output, "w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    result["matches"] = len(rows)
    result["ok"] = True
except Exception as exc:
    result["error"] = str(exc)
    result["traceback"] = traceback.format_exc()
print(json.dumps(result, ensure_ascii=False))
'''


def run_yara_scan(case_path: str, evidence_id: int, rules_path: str = "", timeout: int = 1800, max_file_bytes: int = 1024 * 1024 * 1024) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    target_path = Path(evidence["path"]).expanduser().resolve()
    if rules_path.strip():
        rules = Path(rules_path).expanduser().resolve()
    else:
        rules = Path(__file__).resolve().parents[1] / "rules" / "default.yar"
    if not rules.is_file():
        raise ValueError(f"YARA 规则文件不存在：{rules}")
    python = tool_python("yara")
    if not python:
        raise RuntimeError("YARA 未安装，请先在环境中心安装")
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "yara:scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    rows_path = output_dir / "rows.jsonl"
    update_job(conn, job_id, status="running", progress=5, message="启动 YARA 扫描")
    runner = output_dir / "yara_runner.py"
    source = (
        RUNNER_TEMPLATE
        .replace("__RULES_PATH__", repr(str(rules)))
        .replace("__TARGET_PATH__", repr(str(target_path)))
        .replace("__ROWS_OUTPUT__", repr(str(rows_path)))
        .replace("__MAX_FILE_BYTES__", repr(int(max_file_bytes)))
    )
    runner.write_text(source, encoding="utf-8")
    command = [str(python), str(runner)]
    (output_dir / "command.json").write_text(json.dumps(command, ensure_ascii=False, indent=2), encoding="utf-8")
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
        error = runner_result.get("error") or completed.stderr.strip() or completed.stdout.strip() or f"退出码 {completed.returncode}"
        update_job(conn, job_id, status="failed", progress=100, message="YARA 执行失败", error=error[-4000:])
        return {"job_id": job_id, "status": "failed", "error": error[-4000:]}
    row_count = int(runner_result.get("matches", 0))
    cur = conn.execute(
        """
        INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
        VALUES(?,?,?,?,?,?,?,?,?,?)
        """,
        (
            case_id,
            evidence_id,
            job_id,
            "yara_scan",
            "yara",
            rules.name,
            row_count,
            str(rows_path),
            utc_now(),
            json.dumps({"rules_path": str(rules), "scanned_files": runner_result.get("scanned_files", 0)}, ensure_ascii=False),
        ),
    )
    conn.commit()
    result = {"artifact_id": int(cur.lastrowid), "row_count": row_count, "scanned_files": runner_result.get("scanned_files", 0)}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{row_count} 条命中", result=result)
    audit(conn, "yara.scan", {"job_id": job_id, "rows": row_count})
    return {"job_id": job_id, "status": "completed", **result}

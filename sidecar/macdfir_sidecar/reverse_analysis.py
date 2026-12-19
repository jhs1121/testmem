from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job
from .toolchain import tool_python

OUTPUT_TABLES = {
    "reverse_files.jsonl": ("reverse_files", "Reverse File Metadata"),
    "reverse_imports.jsonl": ("reverse_imports", "PE/APK Imports and Components"),
    "reverse_strings.jsonl": ("reverse_strings", "Interesting Binary Strings"),
    "reverse_xor_candidates.jsonl": ("reverse_xor", "XOR Decode Candidates"),
    "document_text.jsonl": ("document_text", "Document Text"),
    "document_metadata.jsonl": ("document_metadata", "Document Metadata"),
    "reverse_rsa.jsonl": ("reverse_rsa", "RSA Weak-Key Decryption"),
    "python_bytecode.jsonl": ("python_bytecode", "Python Bytecode Code Objects"),
    "reverse_dotnet.jsonl": ("reverse_dotnet", ".NET Assembly Metadata"),
    "reverse_python_transforms.jsonl": ("reverse_python_transforms", "Python Obfuscation Payloads"),
    "reverse_powershell_transforms.jsonl": ("reverse_powershell_transforms", "PowerShell Layered Loader Payloads"),
    "reverse_javascript_transforms.jsonl": ("reverse_javascript_transforms", "JavaScript Loader Transforms"),
    "reverse_dotnet_config.jsonl": ("reverse_dotnet_config", ".NET Malware Static Config"),
    "reverse_launchd_persistence.jsonl": ("reverse_launchd_persistence", "Launchd Persistence Analysis"),
    "reverse_cmd_splicing.jsonl": ("reverse_cmd_splicing", "CMD Variable Splicing Decodes"),
    "reverse_html_injection.jsonl": ("reverse_html_injection", "HTML Injection Analysis"),
    "reverse_meshagent_config.jsonl": ("reverse_meshagent_config", "MeshAgent Configuration"),
    "reverse_applescript_decode.jsonl": ("reverse_applescript_decode", "AppleScript Cipher Decodes"),
    "reverse_abused_tooling.jsonl": ("reverse_abused_tooling", "Abused Legitimate Tooling"),
    "reverse_encoded_payloads.jsonl": ("reverse_encoded_payloads", "Encoded Payload Containers"),
    "reverse_dll_sideloading.jsonl": ("reverse_dll_sideloading", "DLL Side-loading Candidates"),
    "reverse_macho.jsonl": ("reverse_macho", "Mach-O Static Analysis"),
    "reverse_script_behavior.jsonl": ("reverse_script_behavior", "Script/Dropper Behavior"),
    "reverse_shell_decoded.jsonl": ("reverse_shell_decoded", "Statically Decoded Shell Payloads"),
}


def reverse_python() -> str:
    python = tool_python("reverse-tools")
    return str(python) if python else sys.executable


def run_reverse_analysis(case_path: str, evidence_id: int, timeout: int = 1800) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    evidence_path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "reverse:static", evidence_id)
    output_dir = Path(case_path).expanduser().resolve() / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    worker = Path(__file__).with_name("reverse_worker.py")
    command = [reverse_python(), str(worker), str(evidence_path), str(output_dir)]
    update_job(conn, job_id, status="running", progress=15, message="执行程序/文档静态分析")
    try:
        completed = subprocess.run(command, text=True, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        update_job(conn, job_id, status="failed", progress=100, message="执行超时", error=f"超过 {timeout} 秒")
        return {"job_id": job_id, "status": "failed", "error": f"超过 {timeout} 秒"}
    (output_dir / "stdout.txt").write_text(completed.stdout, encoding="utf-8", errors="replace")
    (output_dir / "stderr.txt").write_text(completed.stderr, encoding="utf-8", errors="replace")
    if completed.returncode != 0:
        error = completed.stderr.strip() or completed.stdout.strip() or f"退出码 {completed.returncode}"
        update_job(conn, job_id, status="failed", progress=100, message="静态分析失败", error=error[-3000:])
        return {"job_id": job_id, "status": "failed", "error": error[-3000:]}
    artifacts = []
    total_rows = 0
    for filename, (artifact_type, name) in OUTPUT_TABLES.items():
        table_path = output_dir / filename
        if not table_path.exists():
            continue
        with table_path.open("r", encoding="utf-8", errors="replace") as handle:
            row_count = sum(1 for line in handle if line.strip())
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (case_id, evidence_id, job_id, artifact_type, "reverse-static", name, row_count, str(table_path), utc_now(), json.dumps({"source_table": str(table_path)}, ensure_ascii=False)),
        )
        artifacts.append({"artifact_id": int(cur.lastrowid), "name": name, "row_count": row_count})
        total_rows += row_count
    conn.commit()
    summary = json.loads((output_dir / "summary.json").read_text(encoding="utf-8")) if (output_dir / "summary.json").exists() else {}
    result = {"output_dir": str(output_dir), "summary": summary, "artifact_count": len(artifacts), "total_rows": total_rows, "artifacts": artifacts}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{summary.get('files', 0)} 个文件，{summary.get('interesting_strings', 0)} 条线索字符串", result=result)
    audit(conn, "reverse.static", {"job_id": job_id, "files": summary.get("files", 0), "rows": total_rows})
    return {"job_id": job_id, "status": "completed", **result}

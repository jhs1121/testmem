from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job
from .toolchain import venv_python

MAX_APK_BYTES = 800 * 1024 * 1024
MAX_FILES = 30
TABLES = [
    ("apk_summary.jsonl", "apk_summary", "APK Summary", "summary"),
    ("apk_permissions.jsonl", "apk_permissions", "APK Permissions", "permissions"),
    ("apk_components.jsonl", "apk_components", "APK Components", "components"),
    ("apk_certificates.jsonl", "apk_certificates", "APK Certificates", "certificates"),
    ("apk_interesting_strings.jsonl", "apk_interesting_strings", "APK Interesting Strings", "interesting_strings"),
    ("apk_files.jsonl", "apk_files", "APK Files", "files"),
    ("apk_disassembly.jsonl", "apk_disassembly", "APK Disassembly Index", "disassembly"),
    ("apk_native_intermediates.jsonl", "apk_native_intermediates", "APK Native Reverse Intermediates", "native_intermediates"),
]


def candidate_apks(root: Path) -> list[Path]:
    if root.is_file():
        return [root] if root.suffix.lower() == ".apk" else []
    values = []
    for path in sorted(root.rglob("*.apk")):
        try:
            if path.is_file() and path.stat().st_size <= MAX_APK_BYTES:
                values.append(path)
        except OSError:
            pass
        if len(values) >= MAX_FILES:
            break
    return values


def parse_apks(paths: list[Path], output_dir: Path, timeout: int) -> tuple[dict[str, Any], list[dict[str, str]], str]:
    if not paths:
        return {}, [], ""
    python = venv_python("apk-python")
    if not python:
        return {}, [], "apk-python 工具未安装；运行一键环境安装后可解析 APK"
    worker = Path(__file__).with_name("apk_worker.py")
    result_path = output_dir / "apk_parse_results.json"
    result_path.parent.mkdir(parents=True, exist_ok=True)
    command = [str(python), str(worker), str(result_path), *(str(path) for path in paths)]
    try:
        completed = subprocess.run(command, text=True, capture_output=True, timeout=max(120, timeout))
    except Exception as exc:
        return {}, [], str(exc)[:500]
    if completed.returncode != 0 or not result_path.exists():
        return {}, [], (completed.stderr or completed.stdout or "APK parser failed")[-1000:]
    data = json.loads(result_path.read_text(encoding="utf-8"))
    files = data.get("files") if isinstance(data.get("files"), dict) else {}
    errors = data.get("errors") if isinstance(data.get("errors"), list) else []
    return files, errors, ""


def write_apk_analyst_handoff(output_dir: Path, merged: dict[str, list[dict[str, Any]]], summary: dict[str, Any]) -> None:
    derived = [row for row in merged.get("interesting_strings", []) if row.get("decoded_value")]
    disassembly = merged.get("disassembly", [])
    native_rows = merged.get("native_intermediates", [])
    payload = {"generated_at": utc_now(), "summary": summary, "derived_candidates": derived[:200], "disassembly": disassembly[:300], "native_intermediates": native_rows[:300]}
    (output_dir / "apk_analyst_handoff.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = [
        "# APK Analyst Handoff",
        "",
        f"- APK files: {summary.get('apk_files', 0)}",
        f"- interesting strings: {summary.get('interesting_strings', 0)}",
        f"- disassembly classes: {summary.get('disassembly', 0)}",
        "",
        "APK disassembly files are exported under `apk_disassembly/`. Native libraries, `.rodata` hex, strings, key candidates, and high-entropy constant windows are exported under `apk_native/`. These preserve exact bytes and offsets so checks can be reversed manually even when automatic decoding stops.",
        "",
        "## Derived decoded candidates",
        "",
    ]
    for row in derived[:80]:
        lines.append(f"- `{row.get('decoded_value', '')}`")
        lines.append(f"  - encoded: `{str(row.get('value', ''))[:220]}`")
        if row.get("transform"):
            lines.append(f"  - transform: `{row.get('transform')}`")
    if not derived:
        lines.append("- none")
    lines.extend(["", "## Application class disassembly", ""])
    for row in disassembly[:120]:
        try:
            rel = Path(str(row.get("file", ""))).relative_to(output_dir).as_posix()
        except ValueError:
            rel = str(row.get("file", ""))
        lines.append(f"- `{rel}` — `{row.get('class_name', '')}`, {row.get('method_count', 0)} methods / {row.get('instruction_count', 0)} instructions")
    if not disassembly:
        lines.append("- none")
    if native_rows:
        lines.extend(["", "## Native reverse intermediates", ""])
        for row in native_rows[:80]:
            def rel_artifact(value: Any) -> str:
                try:
                    return Path(str(value)).relative_to(output_dir).as_posix()
                except (ValueError, TypeError):
                    return str(value or "")
            lines.append(f"- `{rel_artifact(row.get('exported_library'))}` — `{row.get('library', '')}`, sha256 `{row.get('sha256', '')}`")
            lines.append(f"  - rodata hex: `{rel_artifact(row.get('rodata_hex_file'))}`; strings: `{rel_artifact(row.get('rodata_strings_file'))}`; key candidates: `{row.get('ascii_key_candidates', [])}`")
            lines.append(f"  - manual next step: {row.get('manual_next_step', '')}")
    lines.extend(["", "Manual next steps: inspect exported class files for const-string passwords, compare input validation logic with encoded flag constants, and apply the recorded transform chain to any remaining obfuscated values.", ""])
    (output_dir / "apk_analyst_handoff.md").write_text("\n".join(lines), encoding="utf-8")


def run_apk_analysis(case_path: str, evidence_id: int, timeout: int = 600) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    root_path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "apk:static", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=10, message="扫描 APK 文件")
    candidates = candidate_apks(root_path)
    if not candidates:
        result = {"output_dir": str(output_dir), "summary": {"status": "completed", "apk_files": 0, "candidate_files": 0}, "artifact_count": 0, "total_rows": 0, "artifacts": []}
        update_job(conn, job_id, status="completed", progress=100, message="未发现 APK，跳过", result=result)
        return {"job_id": job_id, "status": "completed", **result}
    parsed, errors, worker_error = parse_apks(candidates, output_dir, timeout)
    if worker_error and not parsed:
        update_job(conn, job_id, status="failed", progress=100, message="APK 静态解析失败", error=worker_error)
        return {"job_id": job_id, "status": "failed", "error": worker_error}
    merged: dict[str, list[dict[str, Any]]] = {row[3]: [] for row in TABLES}
    for source_text, parsed_one in parsed.items():
        source_path = Path(source_text)
        try:
            relative = source_path.name if root_path.is_file() else source_path.relative_to(root_path).as_posix()
        except ValueError:
            relative = source_path.name
        for _filename, _atype, _name, key in TABLES:
            for row in parsed_one.get(key) or []:
                row["relative_path"] = relative
                merged[key].append(row)
    output_dir.mkdir(parents=True, exist_ok=True)
    row_counts: dict[str, int] = {}
    artifacts = []
    total_rows = 0
    for filename, artifact_type, name, key in TABLES:
        rows = merged.get(key) or []
        table_path = output_dir / filename
        with table_path.open("w", encoding="utf-8") as handle:
            for row in rows:
                handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
        row_counts[key] = len(rows)
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (case_id, evidence_id, job_id, artifact_type, "androguard", name, len(rows), str(table_path), utc_now(), json.dumps({"source_table": str(table_path)}, ensure_ascii=False)),
        )
        artifacts.append({"artifact_id": int(cur.lastrowid), "name": name, "row_count": len(rows)})
        total_rows += len(rows)
    conn.commit()
    summary = {"status": "completed", "apk_files": len(parsed), "candidate_files": len(candidates), "errors": len(errors), "parse_errors": errors[:100], **row_counts}
    (output_dir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    write_apk_analyst_handoff(output_dir, merged, summary)
    result = {"output_dir": str(output_dir), "summary": summary, "artifact_count": len(artifacts), "total_rows": total_rows, "artifacts": artifacts}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{len(parsed)} 个 APK，{total_rows} 行", result=result)
    audit(conn, "apk.static", {"job_id": job_id, "rows": total_rows, "files": len(parsed)})
    return {"job_id": job_id, "status": "completed", **result}

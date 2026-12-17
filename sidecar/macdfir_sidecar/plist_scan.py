from __future__ import annotations

import json
import plistlib
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

MAX_PLIST_BYTES = 20 * 1024 * 1024
MAX_FILES = 5000
SCALAR_TYPES = (str, int, float, bool, bytes)


def looks_like_plist(path: Path) -> bool:
    if path.suffix.lower() in {".plist", ".mobileconfig", ".entitlements"}:
        return True
    try:
        with path.open("rb") as handle:
            prefix = handle.read(256)
    except OSError:
        return False
    return prefix.startswith(b"bplist00") or (b"<plist" in prefix[:256] and b"<dict" in prefix[:256])


def scalar_text(value: Any) -> str:
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def flatten_plist(value: Any, prefix: str = "") -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []

    def walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            if not node:
                rows.append({"key_path": path, "value_type": "dict", "value": "", "child_count": 0})
            for key, child in node.items():
                child_path = f"{path}.{key}" if path else str(key)
                walk(child, child_path)
        elif isinstance(node, list):
            if not node:
                rows.append({"key_path": path, "value_type": "array", "value": "", "child_count": 0})
            for index, child in enumerate(node):
                walk(child, f"{path}[{index}]")
        elif isinstance(node, SCALAR_TYPES) or node is None:
            rows.append({
                "key_path": path,
                "value_type": type(node).__name__ if node is not None else "null",
                "value": scalar_text(node) if node is not None else "",
                "bool_value": node if isinstance(node, bool) else "",
                "number_value": node if isinstance(node, (int, float)) and not isinstance(node, bool) else "",
                "child_count": "",
            })
        else:
            rows.append({"key_path": path, "value_type": type(node).__name__, "value": str(node), "child_count": ""})

    walk(value, prefix)
    return rows


def scan_plist_root(root_path: Path, output_dir: Path, max_files: int = MAX_FILES) -> dict[str, Any]:
    root_path = root_path.expanduser().resolve()
    entries: list[dict[str, Any]] = []
    summaries: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    scanned = 0
    files = [root_path] if root_path.is_file() else sorted(path for path in root_path.rglob("*") if path.is_file())
    for path in files:
        if scanned >= max_files:
            break
        try:
            if path.stat().st_size > MAX_PLIST_BYTES or not looks_like_plist(path):
                continue
        except OSError:
            continue
        scanned += 1
        relative = path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
        try:
            with path.open("rb") as handle:
                value = plistlib.load(handle)
        except Exception as exc:
            errors.append({"path": relative, "error": str(exc)[:300]})
            continue
        flattened = flatten_plist(value)
        bool_rows = [row for row in flattened if row.get("value_type") == "bool"]
        number_rows = [row for row in flattened if row.get("value_type") in {"int", "float"}]
        string_rows = [row for row in flattened if row.get("value_type") == "str"]
        interesting = [row for row in string_rows if any(token in row.get("value", "").lower() for token in ["http", "flag{", "password", "token", "api", "url", "uuid"])]
        summaries.append({
            "path": relative,
            "size_bytes": path.stat().st_size,
            "root_type": type(value).__name__,
            "entry_count": len(flattened),
            "bool_true_count": sum(1 for row in bool_rows if row.get("bool_value") is True),
            "bool_false_count": sum(1 for row in bool_rows if row.get("bool_value") is False),
            "number_count": len(number_rows),
            "string_count": len(string_rows),
            "top_level_keys": list(value.keys())[:100] if isinstance(value, dict) else [],
            "interesting_strings": interesting[:100],
        })
        for row in flattened:
            row["plist_path"] = relative
        entries.extend(flattened)
    output_dir.mkdir(parents=True, exist_ok=True)
    entries_path = output_dir / "plist_entries.jsonl"
    summary_path = output_dir / "plist_files.jsonl"
    with entries_path.open("w", encoding="utf-8") as handle:
        for row in entries:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
    with summary_path.open("w", encoding="utf-8") as handle:
        for row in summaries:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
    summary = {"status": "completed", "plist_files": len(summaries), "entries": len(entries), "errors": len(errors)}
    (output_dir / "summary.json").write_text(json.dumps({**summary, "parse_errors": errors[:100]}, ensure_ascii=False, indent=2), encoding="utf-8")
    return summary


def run_plist_scan(case_path: str, evidence_id: int, timeout: int = 900) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    evidence_path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "plist:scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=20, message="扫描 plist/property list")
    try:
        summary = scan_plist_root(evidence_path, output_dir)
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="plist 扫描失败", error=str(exc)[-2000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-2000:]}
    artifacts = []
    total_rows = 0
    for filename, artifact_type, name in [
        ("plist_entries.jsonl", "plist_entries", "Plist Entries"),
        ("plist_files.jsonl", "plist_files", "Plist File Summaries"),
    ]:
        table_path = output_dir / filename
        with table_path.open("r", encoding="utf-8", errors="replace") as handle:
            row_count = sum(1 for line in handle if line.strip())
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (case_id, evidence_id, job_id, artifact_type, "plist-scan", name, row_count, str(table_path), utc_now(), json.dumps({"source_table": str(table_path)}, ensure_ascii=False)),
        )
        artifacts.append({"artifact_id": int(cur.lastrowid), "name": name, "row_count": row_count})
        total_rows += row_count
    conn.commit()
    result = {"output_dir": str(output_dir), "summary": summary, "artifact_count": len(artifacts), "total_rows": total_rows, "artifacts": artifacts}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{summary.get('plist_files', 0)} 个 plist，{summary.get('entries', 0)} 行", result=result)
    audit(conn, "plist.scan", {"job_id": job_id, "rows": total_rows, "files": summary.get("plist_files", 0)})
    return {"job_id": job_id, "status": "completed", **result}

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

from .db import connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

TEXT_RE = re.compile(rb"^[\x09\x0a\x0d\x20-\x7e\xc0-\xff]{3,}$")
FLAG_RE = re.compile(r"[A-Za-z0-9_]{2,32}\{[^\r\n}]{3,160}\}")


def safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", value)[:120]


def decode_xattr_value(data: bytes) -> dict[str, Any]:
    row: dict[str, Any] = {}
    if TEXT_RE.match(data):
        text = data.decode("utf-8", "replace")
        row["text_preview"] = text[:1000]
        row["flag_candidates"] = FLAG_RE.findall(text)
    try:
        decoded = base64.b64decode(data, validate=True)
        if decoded and decoded != data and TEXT_RE.match(decoded):
            row["base64_decoded_text"] = decoded.decode("utf-8", "replace")[:1000]
            row["base64_flag_candidates"] = FLAG_RE.findall(row["base64_decoded_text"])
    except Exception:
        pass
    try:
        decoded = bytes.fromhex(data.decode("ascii"))
        if decoded and TEXT_RE.match(decoded):
            row["hex_decoded_text"] = decoded.decode("utf-8", "replace")[:1000]
            row["hex_flag_candidates"] = FLAG_RE.findall(row["hex_decoded_text"])
    except Exception:
        pass
    return row


def scan_xattrs(target: Path, output_dir: Path, max_files: int = 1000, max_attr_bytes: int = 1024 * 1024) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    export_dir = output_dir / "xattr_exports"
    files = [target] if target.is_file() else sorted((path for path in target.rglob("*") if path.is_file() or path.is_dir()), key=str)[:max_files]
    for path in files:
        try:
            names = os.listxattr(path, follow_symlinks=False)
        except (OSError, AttributeError):
            continue
        for name in names:
            try:
                data = os.getxattr(path, name, follow_symlinks=False)
            except OSError as exc:
                rows.append({"kind": "xattr_error", "file": str(path), "attribute": name, "error": str(exc)[:300]})
                continue
            truncated = len(data) > max_attr_bytes
            payload = data[:max_attr_bytes]
            digest = hashlib.sha256(payload).hexdigest()
            export_dir.mkdir(parents=True, exist_ok=True)
            export_path = export_dir / f"{safe_name(str(path.relative_to(target) if target.is_dir() and path.is_relative_to(target) else path.name))}.{safe_name(name)}.{digest[:12]}.bin"
            export_path.write_bytes(payload)
            row = {
                "kind": "extended_attribute",
                "file": str(path),
                "attribute": name,
                "size": len(data),
                "truncated": truncated,
                "sha256": digest,
                "export_path": str(export_path),
                "manual_next_step": "Extended attributes are fragile evidence: ZIP/tar copying, cloud sync and many extraction workflows silently strip them. Validate whether this attribute came from the original filesystem extraction path before treating it as source-system evidence.",
                **decode_xattr_value(payload),
            }
            rows.append(row)
    return rows


def write_xattr_handoff(output_dir: Path, rows: list[dict[str, Any]]) -> None:
    lines = [
        "# Extended Attributes Analyst Handoff",
        "",
        f"- attributes: {len(rows)}",
        "",
        "Every non-empty attribute is exported byte-for-byte under `xattr_exports/` with its owner file, attribute name, size, truncation flag and SHA256. Text/hex/base64 decodes are hypotheses only. Most importantly, xattrs are easily stripped by extraction/copying; establish provenance before using them as evidence.",
        "",
        "| file | attribute | size | sha256 | preview | export |",
        "|---|---|---:|---|---|---|",
    ]
    for row in rows[:300]:
        preview = str(row.get("text_preview") or row.get("base64_decoded_text") or row.get("hex_decoded_text") or "").replace("|", "\\|").replace("\n", " ")[:160]
        lines.append(f"| `{row.get('file')}` | `{row.get('attribute')}` | {row.get('size', '')} | `{str(row.get('sha256', ''))[:16]}` | {preview} | `{row.get('export_path', '')}` |")
    (output_dir / "xattr_analyst_handoff.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    summary = {
        "kind": "xattr_handoff",
        "rows": len(rows),
        "attributes": sorted({str(row.get("attribute")) for row in rows if row.get("attribute")}),
        "flag_candidates": sorted({flag for row in rows for key in ("flag_candidates", "base64_flag_candidates", "hex_flag_candidates") for flag in row.get(key, [])}),
    }
    (output_dir / "xattr_analyst_handoff.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")


def run_xattr_scan(case_path: str, evidence_id: int, max_files: int = 1000) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    target = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "xattr:scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=35, message="扫描扩展属性")
    rows = scan_xattrs(target, output_dir, max_files=max_files)
    rows_path = output_dir / "rows.jsonl"
    rows_path.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows), encoding="utf-8")
    write_xattr_handoff(output_dir, rows)
    artifact_ids = []
    for artifact_type, name, path, count in [
        ("extended_attributes", "Extended File Attributes", rows_path, len(rows)),
        ("analyst_handoff", "Extended Attributes Analyst Handoff", output_dir / "xattr_analyst_handoff.md", 1),
    ]:
        cur = conn.execute(
            "INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (case_id, evidence_id, job_id, artifact_type, "os-xattr", name, count, str(path), utc_now(), json.dumps({"files_scanned": max_files}, ensure_ascii=False)),
        )
        artifact_ids.append(int(cur.lastrowid))
    conn.commit()
    result = {"job_id": job_id, "status": "completed", "artifact_ids": artifact_ids, "rows": len(rows), "output_dir": str(output_dir)}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{len(rows)} 个扩展属性", result=result)
    return result

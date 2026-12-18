from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .db import connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

ACCESS_RE = re.compile(
    r'^(?P<ip>[0-9a-fA-F:.]+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<time>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<path>[^\s"]+)[^"]*"\s+(?P<status>\d{3})\s+(?P<bytes>\S+)(?P<tail>.*)$'
)
RID_RE = re.compile(r"(?:\brid|request[_-]?id)\s*[=:]\s*([A-Za-z0-9_.:-]+)", re.I)
LOG_EXTENSIONS = {".log", ".jsonl"}


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def parse_access_time(value: str) -> tuple[str, str]:
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S %Z"):
        try:
            parsed = datetime.strptime(value, fmt)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.isoformat(), parsed.strftime("%H%M%S")
        except ValueError:
            pass
    return "", ""


def parse_json_time(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).isoformat()
    except ValueError:
        return text


def candidate_files(target: Path, max_files: int = 300) -> list[Path]:
    if target.is_file():
        return [target] if target.suffix.lower() in LOG_EXTENSIONS else []
    files = []
    for path in sorted(target.rglob("*")):
        if len(files) >= max_files:
            break
        if path.is_file() and path.suffix.lower() in LOG_EXTENSIONS and path.stat().st_size <= 100 * 1024 * 1024:
            files.append(path)
    return files


def scan_log_correlation(target: Path, max_files: int = 300, max_lines_per_file: int = 200000) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    access_events: list[dict[str, Any]] = []
    audit_events: list[dict[str, Any]] = []
    files = candidate_files(target, max_files)
    for path in files:
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()[:max_lines_per_file]
        except OSError:
            continue
        access_count = 0
        audit_count = 0
        file_text = "\n".join(lines)
        sqli_values = [int(value) for value in re.findall(r"\)\)!=(\d{1,3})", file_text)]
        if len(sqli_values) >= 12:
            decoded = bytes(value for value in sqli_values if 0 <= value <= 255).decode("utf-8", "replace")
            flag_candidates = re.findall(r"(?:flag|ctf|ctfplus|fake_flag|clag)\{[^}\r\n]{1,200}\}", decoded, re.I)
            normalized_candidates = []
            for candidate in flag_candidates:
                if candidate.lower().startswith("clag{"):
                    normalized_candidates.append("flag{" + candidate[5:])
            rows.append({
                "kind": "sqli_ascii_inference",
                "file": str(path),
                "value_count": len(sqli_values),
                "decoded_text": decoded[:20000],
                "flag_candidates": flag_candidates[:100],
                "normalized_flag_candidates": normalized_candidates[:100],
                "answer_candidate": (normalized_candidates or flag_candidates or [""])[0],
            })
        for line_number, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped:
                continue
            match = ACCESS_RE.match(stripped)
            if match:
                item = match.groupdict()
                timestamp, local_hhmmss = parse_access_time(item["time"])
                tail = item.pop("tail", "") or ""
                rid_match = RID_RE.search(tail)
                row = {
                    "kind": "access_log_event",
                    "file": str(path),
                    "line_number": line_number,
                    "timestamp": timestamp,
                    "local_hhmmss": local_hhmmss,
                    "source_ip": item["ip"],
                    "user": "" if item["user"] == "-" else item["user"],
                    "method": item["method"],
                    "path": item["path"],
                    "status": int(item["status"]),
                    "bytes_sent": int(item["bytes"]) if str(item["bytes"]).isdigit() else 0,
                    "request_id": rid_match.group(1) if rid_match else "",
                    "raw": stripped[:1000],
                }
                access_events.append(row)
                rows.append(row)
                access_count += 1
                continue
            if stripped.startswith("{"):
                try:
                    event = json.loads(stripped)
                except json.JSONDecodeError:
                    continue
                if not isinstance(event, dict):
                    continue
                request_id = str(event.get("request_id") or event.get("requestId") or event.get("rid") or "")
                row = {
                    "kind": "application_audit_event",
                    "file": str(path),
                    "line_number": line_number,
                    "timestamp": parse_json_time(event.get("timestamp") or event.get("time") or event.get("@timestamp")),
                    "event": str(event.get("event") or event.get("action") or event.get("type") or ""),
                    "user": str(event.get("user") or event.get("username") or event.get("account") or ""),
                    "client_ip": str(event.get("client_ip") or event.get("source_ip") or event.get("ip") or ""),
                    "session_id": str(event.get("session_id") or event.get("session") or ""),
                    "request_id": request_id,
                    "object_id": str(event.get("object_id") or event.get("object") or ""),
                    "file_name": str(event.get("file_name") or event.get("filename") or event.get("path") or ""),
                    "bytes_sent": event.get("bytes_sent") or event.get("bytes") or 0,
                    "raw": event,
                }
                audit_events.append(row)
                rows.append(row)
                audit_count += 1
        rows.append({"kind": "log_file_summary", "file": str(path), "access_events": access_count, "audit_events": audit_count, "lines": len(lines)})

    access_by_rid: dict[str, list[dict[str, Any]]] = {}
    audit_by_rid: dict[str, list[dict[str, Any]]] = {}
    for row in access_events:
        if row.get("request_id"):
            access_by_rid.setdefault(str(row["request_id"]), []).append(row)
    for row in audit_events:
        if row.get("request_id"):
            audit_by_rid.setdefault(str(row["request_id"]), []).append(row)

    correlated = 0
    download_candidates = 0
    for request_id in sorted(set(access_by_rid) & set(audit_by_rid)):
        web_rows = sorted(access_by_rid[request_id], key=lambda item: item.get("timestamp") or "")
        app_rows = sorted(audit_by_rid[request_id], key=lambda item: item.get("timestamp") or "")
        correlated += 1
        rows.append({
            "kind": "correlated_request",
            "request_id": request_id,
            "source_ip": (app_rows[0].get("client_ip") or web_rows[0].get("source_ip")),
            "user": (app_rows[0].get("user") or web_rows[0].get("user")),
            "web_events": [{"timestamp": row.get("timestamp"), "method": row.get("method"), "path": row.get("path"), "status": row.get("status"), "bytes_sent": row.get("bytes_sent"), "file": row.get("file"), "line_number": row.get("line_number")} for row in web_rows],
            "application_events": [{"timestamp": row.get("timestamp"), "event": row.get("event"), "file_name": row.get("file_name"), "object_id": row.get("object_id"), "file": row.get("file"), "line_number": row.get("line_number")} for row in app_rows],
        })
        for event in app_rows:
            if "download" not in str(event.get("event") or "").lower() and "export" not in str(event.get("event") or "").lower():
                continue
            web_match = web_rows[0] if web_rows else {}
            source_ip = str(event.get("client_ip") or web_match.get("source_ip") or "")
            hhmmss = str(web_match.get("local_hhmmss") or "")
            candidate = {
                "kind": "download_answer_candidate",
                "request_id": request_id,
                "user": str(event.get("user") or ""),
                "source_ip": source_ip,
                "file_name": str(event.get("file_name") or ""),
                "object_id": str(event.get("object_id") or ""),
                "event": str(event.get("event") or ""),
                "audit_timestamp": str(event.get("timestamp") or ""),
                "web_timestamp": str(web_match.get("timestamp") or ""),
                "web_path": str(web_match.get("path") or ""),
                "status": web_match.get("status"),
                "bytes_sent": event.get("bytes_sent") or web_match.get("bytes_sent"),
                "local_hhmmss": hhmmss,
                "evidence": {
                    "access_log": {"file": web_match.get("file"), "line_number": web_match.get("line_number")},
                    "audit_log": {"file": event.get("file"), "line_number": event.get("line_number")},
                },
            }
            if source_ip and re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", source_ip) and re.fullmatch(r"\d{6}", hhmmss):
                candidate["flag_format_candidate"] = f"flag{{{source_ip}_{hhmmss}}}"
                candidate["format_note"] = "common CTF substitution flag{IP_HHMMSS}; validate required timezone/format against the question"
            rows.append(candidate)
            download_candidates += 1
    summary = {
        "files": len(files),
        "sqli_ascii_inference_files": sum(1 for row in rows if row.get("kind") == "sqli_ascii_inference"),
        "access_events": len(access_events),
        "audit_events": len(audit_events),
        "correlated_requests": correlated,
        "download_answer_candidates": download_candidates,
    }
    rows.insert(0, {"kind": "log_correlation_summary", **summary})
    return rows, summary


def run_log_correlation(case_path: str, evidence_id: int, max_files: int = 300) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    target = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "logs:correlation", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=25, message="关联 Web 访问日志与应用审计事件")
    try:
        rows, summary = scan_log_correlation(target, max_files=max_files)
        rows_path = output_dir / "log_correlation_rows.jsonl"
        write_jsonl(rows_path, rows)
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (case_id, evidence_id, job_id, "log_correlation", "log-correlation", "Web/Application Log Correlation", len(rows), str(rows_path), utc_now(), json.dumps(summary, ensure_ascii=False)),
        )
        conn.commit()
        result = {"artifact_id": int(cur.lastrowid), "row_count": len(rows), "output_dir": str(output_dir), **summary}
        update_job(conn, job_id, status="completed", progress=100, message=f"完成，{summary['correlated_requests']} 个关联请求，{summary['download_answer_candidates']} 个下载线索", result=result)
        return {"job_id": job_id, "status": "completed", **result}
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="日志关联失败", error=str(exc)[-4000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-4000:]}

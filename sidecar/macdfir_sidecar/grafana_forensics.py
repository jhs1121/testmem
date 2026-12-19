from __future__ import annotations

import hashlib
import json
import re
import shutil
import sqlite3
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

FILE_READ_RE = re.compile(r"read_(?:blob|text|csv)\s*\(\s*['\"]([^'\"]+)['\"]", re.I)
TOKEN_RE = re.compile(r"User auth token created.*?tokenID=(\d+).*?userID=(\d+).*?clientIP=([^\s]+).*?userAgent=([^\s]+)", re.I)
USERID_RE = re.compile(r"\buserID=(\d+)\b", re.I)
TIME_RE = re.compile(r"t=([^\s]+)")


def looks_like_grafana_dataset(path: Path) -> bool:
    if not path.is_dir():
        return False
    names = {child.name.lower() for child in path.rglob("*") if child.is_file()}
    return "grafana.db" in names and any(name == "grafana.log" or name.endswith("/grafana.log") for name in {p.relative_to(path).as_posix().lower() for p in path.rglob("*") if p.is_file()})


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def load_users(db_path: Path, output_dir: Path) -> dict[int, dict[str, str]]:
    copy_path = output_dir / "grafana.db.copy.sqlite"
    shutil.copy2(db_path, copy_path)
    users: dict[int, dict[str, str]] = {}
    try:
        conn = sqlite3.connect(f"file:{copy_path}?mode=ro", uri=True)
        columns = [row[1] for row in conn.execute('pragma table_info("user")')]
        wanted = [column for column in ("id", "login", "email", "name") if column in columns]
        if "id" in wanted:
            for row in conn.execute(f'select {",".join(wanted)} from "user"'):
                item = dict(zip(wanted, row))
                users[int(item["id"])] = {key: str(value or "") for key, value in item.items() if key != "id"}
        conn.close()
    except Exception:
        pass
    return users


def parse_grafana_log(log_path: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    token_rows = []
    query_rows = []
    feature_rows = []
    last_user_by_line: list[tuple[int, int]] = []
    try:
        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        lines = []
    for number, line in enumerate(lines, 1):
        timestamp = (TIME_RE.search(line) or [None, ""])[1] if TIME_RE.search(line) else ""
        token_match = TOKEN_RE.search(line)
        if token_match:
            token_rows.append({
                "kind": "grafana_auth_token",
                "line_number": number,
                "timestamp": timestamp,
                "token_id": int(token_match.group(1)),
                "user_id": int(token_match.group(2)),
                "client_ip": token_match.group(3),
                "user_agent": token_match.group(4),
                "scripted_user_agent": "python-requests" in token_match.group(4).lower() or "curl/" in token_match.group(4).lower(),
                "raw_line": line[:2000],
            })
        user_match = USERID_RE.search(line)
        if user_match:
            last_user_by_line.append((number, int(user_match.group(1))))
        if "sqlExpressions" in line:
            feature_rows.append({"kind": "grafana_feature_toggle", "line_number": number, "timestamp": timestamp, "feature": "sqlExpressions", "raw_line": line[:2000]})
        for match in FILE_READ_RE.finditer(line):
            user_id = 0
            direct = USERID_RE.search(line)
            if direct:
                user_id = int(direct.group(1))
            elif last_user_by_line:
                user_id = last_user_by_line[-1][1]
            query_rows.append({
                "kind": "grafana_duckdb_file_read",
                "line_number": number,
                "timestamp": timestamp,
                "function": match.group(0).split("(", 1)[0].lower(),
                "file_path": match.group(1),
                "user_id": user_id,
                "sql_excerpt": line[max(0, match.start() - 250):match.end() + 250],
                "raw_line": line[:2000],
            })
    context = {"line_count": len(lines), "sql_expressions_enabled": bool(feature_rows), "feature_rows": feature_rows[:20]}
    return token_rows, query_rows, context


def correlate_grafana_attack(token_rows: list[dict[str, Any]], query_rows: list[dict[str, Any]], users: dict[int, dict[str, str]]) -> list[dict[str, Any]]:
    rows = []
    tokens_by_user: dict[int, list[dict[str, Any]]] = {}
    for token in token_rows:
        tokens_by_user.setdefault(int(token.get("user_id") or 0), []).append(token)
    for query in query_rows:
        user_id = int(query.get("user_id") or 0)
        candidates = tokens_by_user.get(user_id, [])
        chosen = {}
        if candidates:
            before = [token for token in candidates if str(token.get("timestamp") or "") <= str(query.get("timestamp") or "")]
            chosen = (before or candidates)[-1]
        login = users.get(user_id, {}).get("login", "")
        sensitive = bool(re.search(r"(secret|flag|password|credential|ctf|token|key)", str(query.get("file_path") or ""), re.I))
        rows.append({
            "kind": "grafana_cve_2024_9264_file_read_attack",
            "cve": "CVE-2024-9264",
            "timestamp": query.get("timestamp", ""),
            "file_path": query.get("file_path", ""),
            "user_id": user_id,
            "username": login,
            "client_ip": chosen.get("client_ip", ""),
            "user_agent": chosen.get("user_agent", ""),
            "token_id": chosen.get("token_id", ""),
            "sensitive_target": sensitive,
            "answer_candidate": f"CVE-2024-9264:{query.get('file_path', '')}:{chosen.get('client_ip', '')}:{login}" if sensitive and chosen.get("client_ip") and login else "",
            "manual_next_step": "Correlate the exact log line, auth-token row and grafana.db user row before attribution. read_blob/read_text/read_csv presence proves dangerous SQL reached DuckDB, not by itself that a particular response was exfiltrated; preserve raw lines and copied database for manual review.",
        })
    return rows


def scan_grafana_dataset_root(root_path: Path, output_dir: Path) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    db_candidates = list(root_path.rglob("grafana.db")) if root_path.is_dir() else []
    log_candidates = list(root_path.rglob("grafana.log")) if root_path.is_dir() else []
    if not db_candidates or not log_candidates:
        return {"status": "not-grafana-dataset"}
    users = load_users(db_candidates[0], output_dir)
    token_rows, query_rows, context = parse_grafana_log(log_candidates[0])
    attack_rows = correlate_grafana_attack(token_rows, query_rows, users)
    all_rows = context.get("feature_rows", []) + token_rows + query_rows + attack_rows
    write_jsonl(output_dir / "grafana_forensics.jsonl", all_rows)
    write_jsonl(output_dir / "grafana_attack_correlation.jsonl", attack_rows)
    handoff = output_dir / "grafana_analyst_handoff.md"
    handoff.write_text(
        "# Grafana forensic analyst handoff\n\n"
        f"- database copied for read-only analysis: `{output_dir / 'grafana.db.copy.sqlite'}`\n"
        f"- raw parsed rows: `{output_dir / 'grafana_forensics.jsonl'}`\n"
        f"- attack correlation rows: `{output_dir / 'grafana_attack_correlation.jsonl'}`\n"
        "- Validate userID/token timing and SQL line numbers manually before attribution; copied DB preserves original evidence.\n",
        encoding="utf-8",
    )
    return {
        "status": "completed",
        "db_path": str(db_candidates[0]),
        "log_path": str(log_candidates[0]),
        "users": len(users),
        "auth_tokens": len(token_rows),
        "file_read_queries": len(query_rows),
        "attack_rows": len(attack_rows),
        "sql_expressions_enabled": context.get("sql_expressions_enabled", False),
        "rows_path": str(output_dir / "grafana_forensics.jsonl"),
        "attack_rows_path": str(output_dir / "grafana_attack_correlation.jsonl"),
        "handoff_path": str(handoff),
    }


def run_grafana_scan(case_path: str, evidence_id: int) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    root_path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "grafana:scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    try:
        result = scan_grafana_dataset_root(root_path, output_dir)
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="Grafana 解析失败", error=str(exc)[-2000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-2000:]}
    artifact_ids = []
    if result.get("status") == "completed":
        for artifact_type, name, path, count in [
            ("grafana_forensics", "Grafana Logs/Auth/File-read Forensics", Path(result["rows_path"]), int(result.get("file_read_queries", 0)) + int(result.get("auth_tokens", 0))),
            ("grafana_attack_correlation", "Grafana CVE-2024-9264 Attack Correlation", Path(result["attack_rows_path"]), int(result.get("attack_rows", 0))),
            ("analyst_handoff", "Grafana Analyst Handoff", Path(result["handoff_path"]), 1),
        ]:
            cur = conn.execute(
                "INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (case_id, evidence_id, job_id, artifact_type, "grafana-forensics", name, count, str(path), utc_now(), json.dumps({"sql_expressions_enabled": result.get("sql_expressions_enabled")}, ensure_ascii=False)),
            )
            artifact_ids.append(int(cur.lastrowid))
        conn.commit()
    result.update({"job_id": job_id, "artifact_ids": artifact_ids})
    update_job(conn, job_id, status="completed" if result.get("status") == "completed" else "failed", progress=100, message="Grafana 取证解析完成", result=result)
    audit(conn, "grafana.scan", {"job_id": job_id, "attack_rows": result.get("attack_rows", 0)})
    return result

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, urlsplit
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
        auth_accepted_local = []
        auth_failed_local_users: dict[str, int] = {}
        for auth_line_number, auth_line in enumerate(lines, 1):
            failed_match = re.search(r"sshd\[\d+\]: Failed password for (?:invalid user )?(?P<user>[A-Za-z0-9_.-]+) from 127\.0\.0\.1", auth_line)
            if failed_match:
                user = str(failed_match.group("user"))
                auth_failed_local_users[user] = auth_failed_local_users.get(user, 0) + 1
            accepted_match = re.search(r"^(?P<month>[A-Z][a-z]{2})\s+(?:[A-Z][a-z]{2}\s+)?(?P<day>\d{1,2})\s+(?P<hhmm>\d{2}:\d{2}):\d{2}\s+\S+\s+sshd\[\d+\]: Accepted password for (?P<user>[A-Za-z0-9_.-]+) from (?P<ip>\S+)", auth_line)
            if accepted_match:
                auth_accepted_local.append((auth_line_number, accepted_match))
        access_years = sorted({str(event.get("timestamp", ""))[:4] for event in access_events if str(event.get("timestamp", ""))[:4].isdigit()})
        current_year = datetime.now().year
        candidate_years = sorted(set(access_years + [str(year) for year in range(current_year - 7, current_year + 1)]), reverse=True)
        month_numbers = {"Jan": "01", "Feb": "02", "Mar": "03", "Apr": "04", "May": "05", "Jun": "06", "Jul": "07", "Aug": "08", "Sep": "09", "Oct": "10", "Nov": "11", "Dec": "12"}
        seen_auth_candidates = set()
        for auth_line_number, match in auth_accepted_local:
            user = str(match.group("user"))
            ip = str(match.group("ip"))
            if ip != "127.0.0.1":
                continue
            month = month_numbers.get(str(match.group("month")), "01")
            day = int(match.group("day"))
            hhmm = str(match.group("hhmm"))
            archive_candidates = []
            for year in candidate_years:
                material = f"{user}_{year}.{month}.{day:02d}_{hhmm}"
                archive_candidates.append(hashlib.md5(material.encode()).hexdigest())
            key = (user, month, day, hhmm, ip)
            if key in seen_auth_candidates:
                continue
            seen_auth_candidates.add(key)
            rows.append({
                "kind": "ssh_local_pivot_login_candidate",
                "file": str(path),
                "line_number": auth_line_number,
                "ssh_username": user,
                "source_ip": ip,
                "login_month": month,
                "login_day": day,
                "login_hhmm": hhmm,
                "failed_local_attempts_for_user": auth_failed_local_users.get(user, 0),
                "password_material_format": "username_yyyy.mm.dd_hh:mm",
                "archive_password_candidates": archive_candidates,
                "answer_candidate": user,
            })
        privesc_commands = []
        backdoor_users = []
        outbound_ips = []
        for syslog_line_number, syslog_line in enumerate(lines, 1):
            sudo_match = re.search(r"sudo:\s+(?P<user>\S+)\s+:.*COMMAND=(?P<command>.*)$", syslog_line)
            if sudo_match:
                command = str(sudo_match.group("command")).strip()
                lowered_command = command.lower()
                if ("/sh" in lowered_command or "bash" in lowered_command or "python" in lowered_command or "perl" in lowered_command) and any(token in lowered_command for token in ("find ", "-exec", "sudo", "chmod", "cp ", "busybox")):
                    privesc_commands.append((syslog_line_number, str(sudo_match.group("user")), command))
            useradd_match = re.search(r"useradd\[\d+\]: new user: name=(?P<user>[^,\s]+).*UID=0", syslog_line)
            if useradd_match:
                backdoor_users.append((syslog_line_number, str(useradd_match.group("user"))))
            for ip_match in re.finditer(r"\bDST=(?P<ip>(?:\d{1,3}\.){3}\d{1,3})\b|https?://(?P<urlip>(?:\d{1,3}\.){3}\d{1,3})(?::\d+)?/", syslog_line):
                ip = ip_match.group("ip") or ip_match.group("urlip") or ""
                parts = [int(part) for part in ip.split(".")] if ip else []
                private = len(parts) == 4 and (parts[0] == 10 or parts[0] == 127 or (parts[0] == 192 and parts[1] == 168) or (parts[0] == 172 and 16 <= parts[1] <= 31))
                if ip and not private:
                    outbound_ips.append((syslog_line_number, ip))
        if privesc_commands and backdoor_users:
            privesc_line, privesc_user, privesc_command = privesc_commands[0]
            backdoor_line, backdoor_user = backdoor_users[0]
            outbound_line, outbound_ip = outbound_ips[0] if outbound_ips else (0, "")
            material = privesc_command + "_" + backdoor_user + "_" + outbound_ip
            rows.append({
                "kind": "linux_privesc_chain_candidate",
                "file": str(path),
                "privesc_line_number": privesc_line,
                "privesc_user": privesc_user,
                "privesc_command": privesc_command,
                "backdoor_user": backdoor_user,
                "backdoor_user_line_number": backdoor_line,
                "outbound_ip": outbound_ip,
                "outbound_ip_line_number": outbound_line,
                "answer_material_format": "command_backdooruser_outboundip",
                "answer_material": material,
                "answer_md5": hashlib.md5(material.encode()).hexdigest(),
                "answer_candidate": "flag{" + hashlib.md5(material.encode()).hexdigest() + "}",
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
    # Reconstruct noisy access-log attack chains: concentrated SQL injection
    # followed by admin upload/template writes and a first dynamic-template
    # command request. Besides explaining the intrusion, the triple is a common
    # competition archive key format: md5(page_shell_ip).
    attack_chain_candidates = []
    access_by_ip: dict[str, list[dict[str, Any]]] = {}
    for event in access_events:
        access_by_ip.setdefault(str(event.get("source_ip") or ""), []).append(event)
    for ip, events in access_by_ip.items():
        if not ip:
            continue
        ordered = sorted(events, key=lambda item: item.get("timestamp") or "")
        sqli_events = []
        for event in ordered:
            decoded_path = unquote(str(event.get("path") or ""))
            if re.search(r"\bunion\b.*\bselect\b|load_file\s*\(", decoded_path, re.I):
                sqli_events.append((event, decoded_path))
        if len(sqli_events) < 3:
            continue
        first_sqli = sqli_events[0][0]
        first_time = str(first_sqli.get("timestamp") or "")
        page_counts: dict[str, int] = {}
        for event, decoded_path in sqli_events:
            page = urlsplit(decoded_path).path.lstrip("/") or decoded_path.split("?", 1)[0].lstrip("/")
            page_counts[page] = page_counts.get(page, 0) + 1
        vulnerable_page = max(page_counts.items(), key=lambda item: item[1])[0] if page_counts else ""
        template_events = []
        for event in ordered:
            if str(event.get("timestamp") or "") < first_time:
                continue
            decoded_path = unquote(str(event.get("path") or ""))
            lowered = decoded_path.lower()
            status = int(event.get("status") or 0)
            if status in {200, 201, 302} and ("/admin/templates/" in lowered and lowered.endswith(".php") or ".php?" in lowered and "/admin/templates/" in lowered):
                template_events.append((event, decoded_path))
        if not template_events:
            continue
        template_event, template_path = template_events[0]
        backdoor_name = urlsplit(template_path).path.rsplit("/", 1)[-1]
        material = vulnerable_page + "_" + backdoor_name + "_" + ip
        candidate = {
            "kind": "web_attack_chain_candidate",
            "attacker_ip": ip,
            "vulnerable_page": vulnerable_page,
            "backdoor_name": backdoor_name,
            "backdoor_path": urlsplit(template_path).path,
            "sqli_event_count": len(sqli_events),
            "first_sqli_timestamp": first_time,
            "first_sqli_path": sqli_events[0][1][:1000],
            "backdoor_first_access_timestamp": str(template_event.get("timestamp") or ""),
            "password_material_format": "webpage_backdoor_attackerip",
            "password_material": material,
            "password_md5": hashlib.md5(material.encode()).hexdigest(),
            "archive_password_candidate": hashlib.md5(material.encode()).hexdigest(),
            "evidence": {
                "sqli_file": first_sqli.get("file"), "sqli_line_number": first_sqli.get("line_number"),
                "backdoor_file": template_event.get("file"), "backdoor_line_number": template_event.get("line_number"),
            },
        }
        attack_chain_candidates.append(candidate)
        rows.append(candidate)
    summary = {
        "files": len(files),
        "web_attack_chain_candidates": len(attack_chain_candidates),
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

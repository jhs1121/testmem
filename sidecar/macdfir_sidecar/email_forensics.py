from __future__ import annotations

import hashlib
import json
import mailbox
import quopri
import re
import shutil
import subprocess
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job
from .toolchain import venv_python

EMAIL_EXTENSIONS = {".eml", ".emlx", ".mbox", ".pst", ".ost", ".msg"}
MAX_EMAIL_BYTES = 1024 * 1024 * 1024
MAX_FILES = 1000
MAX_MESSAGES = 20000
BODY_PREVIEW = 4000


def safe_text(value: Any, limit: int = 1000) -> str:
    if value is None:
        return ""
    return str(value)[:limit]



def embedded_quoted_printable_decodes(text: str, limit: int = 20) -> list[str]:
    # CTF evidence often places a second quoted-printable layer inside an
    # already decoded text/html part. Decode only long contiguous triplets so
    # normal '=' punctuation is not mangled.
    candidates: list[str] = []
    for match in re.finditer(r"(?<![0-9A-Fa-f])((?:=[0-9A-Fa-f]{2}){8,})(?![0-9A-Fa-f])", text):
        token = match.group(1)
        try:
            decoded = quopri.decodestring(token).decode("utf-8", "strict")
        except Exception:
            continue
        if decoded and decoded not in candidates:
            candidates.append(decoded)
        if len(candidates) >= limit:
            break
    return candidates

def message_body_preview(message) -> str:
    plain_parts: list[str] = []
    html_parts: list[str] = []
    try:
        if message.is_multipart():
            parts = message.walk()
        else:
            parts = [message]
        for part in parts:
            content_type = part.get_content_type()
            disposition = str(part.get_content_disposition() or "")
            if disposition == "attachment" or content_type not in {"text/plain", "text/html"}:
                continue
            try:
                payload = part.get_content()
            except Exception:
                try:
                    raw = part.get_payload(decode=True) or b""
                    payload = raw.decode(part.get_content_charset() or "utf-8", "replace")
                except Exception:
                    continue
            if not isinstance(payload, str):
                payload = str(payload)
            if content_type == "text/plain":
                plain_parts.append(payload)
            else:
                html_parts.append(payload)
    except Exception:
        return ""
    fragments = plain_parts + html_parts
    decoded = []
    for fragment in fragments:
        decoded.extend(embedded_quoted_printable_decodes(fragment))
    text = "\n".join(fragments + decoded)
    return text[:BODY_PREVIEW]


def email_domain(value: str) -> str:
    address = parseaddr(value or "")[1] or value
    return address.rsplit("@", 1)[-1].lower() if "@" in address else ""


def parse_email_message(raw: bytes, source_path: str, folder: str = "", sequence: int = 0, attachment_export_dir: Path | None = None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    message = BytesParser(policy=policy.default).parsebytes(raw)
    attachments = []
    for part in message.walk() if message.is_multipart() else []:
        filename = part.get_filename()
        disposition = str(part.get_content_disposition() or "")
        if not filename and disposition != "attachment":
            continue
        try:
            payload = part.get_payload(decode=True) or b""
            size = len(payload)
        except Exception:
            payload = b""
            size = 0
        attachment_row = {
            "source_path": source_path,
            "message_id": safe_text(message.get("message-id"), 300),
            "subject": safe_text(message.get("subject"), 500),
            "file_name": filename or "",
            "content_type": part.get_content_type(),
            "disposition": disposition,
            "size_bytes": size,
        }
        if payload:
            attachment_row["sha256"] = hashlib.sha256(payload).hexdigest()
            if attachment_export_dir is not None and size <= 100 * 1024 * 1024:
                try:
                    attachment_export_dir.mkdir(parents=True, exist_ok=True)
                    safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", filename or "attachment.bin")[:120]
                    export_path = attachment_export_dir / f"{sequence:05d}_{attachment_row['sha256'][:12]}_{safe_name}"
                    if not export_path.exists():
                        export_path.write_bytes(payload)
                    attachment_row["export_path"] = str(export_path)
                    attachment_row["manual_next_step"] = "Exported attachment bytes are preserved with source message metadata and SHA256. Open the export in a controlled viewer and compare hash/type before trusting content."
                except Exception as exc:
                    attachment_row["export_error"] = str(exc)[:300]
        attachments.append(attachment_row)
    sender_name, sender_addr = parseaddr(safe_text(message.get("from"), 500))
    authentication_results = "\n".join(safe_text(value, 1200) for value in message.get_all("authentication-results", []))
    received_chain = [safe_text(value, 1200) for value in message.get_all("received", [])][:30]
    received_spf = safe_text(message.get("received-spf"), 1000)
    combined_auth = authentication_results + "\n" + received_spf
    spf_result = (re.search(r"spf\s*=\s*([a-zA-Z]+)", combined_auth) or re.search(r"^\s*(pass|fail|softfail|neutral|none|temperror|permerror)", received_spf, re.I))
    dkim_result = re.search(r"dkim\s*=\s*([a-zA-Z]+)", combined_auth)
    dmarc_result = re.search(r"dmarc\s*=\s*([a-zA-Z]+)", combined_auth)
    spf_value = spf_result.group(1).lower() if spf_result else ""
    dkim_value = dkim_result.group(1).lower() if dkim_result else ""
    dmarc_value = dmarc_result.group(1).lower() if dmarc_result else ""
    from_domain = email_domain(sender_addr)
    reply_to = safe_text(message.get("reply-to"), 500)
    return_path = safe_text(message.get("return-path"), 300)
    reply_domain = email_domain(reply_to)
    return_domain = email_domain(return_path)
    message_id_domain = email_domain(safe_text(message.get("message-id"), 300).replace("<", "").replace(">", "")) or (safe_text(message.get("message-id"), 300).rsplit("@", 1)[-1].rstrip(">").lower() if "@" in safe_text(message.get("message-id"), 300) else "")
    anomalies = []
    if spf_value in {"fail", "softfail"}:
        anomalies.append(f"SPF {spf_value}")
    if dkim_value in {"fail", "none"}:
        anomalies.append(f"DKIM {dkim_value}")
    if dmarc_value in {"fail", "none"}:
        anomalies.append(f"DMARC {dmarc_value}")
    if reply_domain and from_domain and reply_domain != from_domain:
        anomalies.append(f"Reply-To domain {reply_domain} differs from From domain {from_domain}")
    if return_domain and from_domain and return_domain != from_domain:
        anomalies.append(f"Return-Path domain {return_domain} differs from From domain {from_domain}")
    if message_id_domain and from_domain and message_id_domain != from_domain:
        anomalies.append(f"Message-ID domain {message_id_domain} differs from From domain {from_domain}")
    spoofing_assessment = "strong-spoofing-indicators" if spf_value in {"fail", "softfail"} and dmarc_value in {"fail", "none"} else "review-header-anomalies" if anomalies else "no-obvious-header-anomaly"
    row = {
        "source_path": source_path,
        "folder": folder,
        "sequence": sequence,
        "message_id": safe_text(message.get("message-id"), 300),
        "subject": safe_text(message.get("subject"), 500),
        "from": safe_text(message.get("from"), 500),
        "from_address": sender_addr,
        "sender_name": sender_name,
        "to": safe_text(message.get("to"), 1000),
        "cc": safe_text(message.get("cc"), 1000),
        "bcc": safe_text(message.get("bcc"), 1000),
        "date": safe_text(message.get("date"), 200),
        "received": safe_text(message.get("received"), 500),
        "content_type": message.get_content_type(),
        "attachment_count": len(attachments),
        "attachment_names": [item["file_name"] for item in attachments if item.get("file_name")][:50],
        "body_preview": message_body_preview(message),
        "x_originating_ip": safe_text(message.get("x-originating-ip"), 200),
        "return_path": return_path,
        "reply_to": reply_to,
        "authentication_results": authentication_results,
        "received_spf": received_spf,
        "received_chain": received_chain,
        "spf_result": spf_value,
        "dkim_result": dkim_value,
        "dmarc_result": dmarc_value,
        "header_anomalies": anomalies,
        "spoofing_assessment": spoofing_assessment,
        "manual_next_step": "Header authentication results are server-generated evidence, not standalone proof. Validate which receiving host wrote Authentication-Results, walk the Received chain bottom-up, compare Message-ID/Reply-To/Return-Path domains and correlate sender IP with sign-in/message-trace telemetry before declaring spoofing.",
    }
    return row, attachments


def parse_eml_file(path: Path, relative: str, attachment_export_dir: Path | None = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    raw = path.read_bytes()
    row, attachments = parse_email_message(raw, relative, attachment_export_dir=attachment_export_dir)
    return [row], attachments


def parse_emlx_file(path: Path, relative: str, attachment_export_dir: Path | None = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    raw = path.read_bytes()
    first_line, separator, remainder = raw.partition(b"\n")
    if not separator or not first_line.strip().isdigit():
        raise ValueError("not a length-prefixed Apple .emlx message")
    declared_length = int(first_line.strip())
    payload = remainder[:declared_length]
    row, attachments = parse_email_message(payload, relative, attachment_export_dir=attachment_export_dir)
    row["apple_emlx_declared_length"] = declared_length
    row["apple_emlx_trailer_bytes"] = max(len(remainder) - declared_length, 0)
    row["manual_next_step"] = "Apple Mail .emlx payload recovered from the length-prefixed container. The trailing plist is inventoried by length only; return to the original .emlx for message flags/account metadata."
    return [row], attachments


def parse_mbox_file(path: Path, relative: str, max_messages: int, attachment_export_dir: Path | None = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rows = []
    attachments = []
    box = mailbox.mbox(path)
    for index, message in enumerate(box):
        if len(rows) >= max_messages:
            break
        raw = message.as_bytes()
        row, message_attachments = parse_email_message(raw, relative, folder=path.stem, sequence=index, attachment_export_dir=attachment_export_dir)
        rows.append(row)
        attachments.extend(message_attachments)
    try:
        box.close()
    except Exception:
        pass
    return rows, attachments


def docker_available(image: str) -> bool:
    if not shutil.which("docker"):
        return False
    return subprocess.run(["docker", "image", "inspect", image], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


def convert_pst_with_docker(path: Path, output_dir: Path, timeout: int) -> tuple[list[Path], str]:
    image = "macdfir/email-tools:0.6.76"
    if not docker_available(image):
        return [], "email-tools Docker 镜像未安装；运行一键环境安装后可解析 PST/OST"
    converted_dir = output_dir / "converted_mail"
    converted_dir.mkdir(parents=True, exist_ok=True)
    command = [
        "docker", "run", "--rm",
        "-v", f"{path.parent}:/input:ro",
        "-v", f"{converted_dir}:/output",
        image,
        "readpst", "-r", "-o", "/output", f"/input/{path.name}",
    ]
    completed = subprocess.run(command, text=True, capture_output=True, timeout=timeout)
    if completed.returncode != 0:
        return [], (completed.stderr or completed.stdout or "readpst failed")[-1000:]
    return sorted(p for p in converted_dir.rglob("*") if p.is_file() and (p.suffix.lower() in {".eml", ".mbox"} or p.name.lower() == "mbox")), ""


def parse_msg_files(paths: list[Path], output_dir: Path, timeout: int) -> tuple[dict[str, dict[str, Any]], list[dict[str, str]], str]:
    if not paths:
        return {}, [], ""
    python = venv_python("email-python")
    if not python:
        return {}, [], "email-python 工具未安装；运行一键环境安装后可解析 Outlook MSG"
    worker = Path(__file__).with_name("email_msg_worker.py")
    result_path = output_dir / "msg_parse_results.json"
    result_path.parent.mkdir(parents=True, exist_ok=True)
    command = [str(python), str(worker), str(result_path), *(str(path) for path in paths)]
    try:
        completed = subprocess.run(command, text=True, capture_output=True, timeout=max(60, timeout))
    except Exception as exc:
        return {}, [], str(exc)[:500]
    if completed.returncode != 0 or not result_path.exists():
        return {}, [], (completed.stderr or completed.stdout or "MSG parser failed")[-1000:]
    try:
        data = json.loads(result_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return {}, [], str(exc)[:500]
    files = data.get("files") if isinstance(data.get("files"), dict) else {}
    errors = data.get("errors") if isinstance(data.get("errors"), list) else []
    return files, errors, ""


def scan_email_root(root_path: Path, output_dir: Path, timeout: int = 900, max_files: int = MAX_FILES, max_messages: int = MAX_MESSAGES) -> dict[str, Any]:
    root_path = root_path.expanduser().resolve()
    rows: list[dict[str, Any]] = []
    attachments: list[dict[str, Any]] = []
    summaries: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    scanned = 0
    conversion_errors = 0
    attachment_export_dir = output_dir / "exported_email_attachments"
    candidates = [root_path] if root_path.is_file() else sorted(path for path in root_path.rglob("*") if path.is_file())
    msg_candidates = []
    for candidate in candidates:
        try:
            if candidate.suffix.lower() == ".msg" and candidate.stat().st_size <= MAX_EMAIL_BYTES:
                msg_candidates.append(candidate)
        except OSError:
            continue
    msg_files, msg_errors, msg_error = parse_msg_files(msg_candidates[:max_files], output_dir, timeout)
    for item in msg_errors[:100]:
        errors.append({"path": str(item.get("path", "")), "error": str(item.get("error", ""))[:500]})
    if msg_error:
        errors.append({"path": "*.msg", "error": msg_error})
    for original in candidates:
        if scanned >= max_files or len(rows) >= max_messages:
            break
        try:
            if original.suffix.lower() not in EMAIL_EXTENSIONS or original.stat().st_size > MAX_EMAIL_BYTES:
                continue
        except OSError:
            continue
        scanned += 1
        relative = original.name if root_path.is_file() else original.relative_to(root_path).as_posix()
        parse_targets: list[tuple[Path, str]] = []
        conversion_error = ""
        msg_rows: list[dict[str, Any]] = []
        msg_attachments: list[dict[str, Any]] = []
        if original.suffix.lower() == ".msg":
            msg_result = msg_files.get(str(original)) or {}
            msg_rows = list(msg_result.get("rows") or [])
            msg_attachments = list(msg_result.get("attachments") or [])
            for row in msg_rows:
                row["source_path"] = relative
            for row in msg_attachments:
                row["source_path"] = relative
        elif original.suffix.lower() in {".pst", ".ost"}:
            converted, conversion_error = convert_pst_with_docker(original, output_dir, timeout)
            if conversion_error:
                conversion_errors += 1
                errors.append({"path": relative, "error": conversion_error})
            parse_targets.extend((path, f"{relative}!{path.name}") for path in converted)
        else:
            parse_targets.append((original, relative))
        file_rows_before = len(rows)
        file_attachments_before = len(attachments)
        if msg_rows:
            rows.extend(msg_rows[:max_messages - len(rows)])
            attachments.extend(msg_attachments)
        for path, source_label in parse_targets:
            try:
                if path.suffix.lower() == ".eml":
                    new_rows, new_attachments = parse_eml_file(path, source_label, attachment_export_dir)
                elif path.suffix.lower() == ".emlx":
                    new_rows, new_attachments = parse_emlx_file(path, source_label, attachment_export_dir)
                elif path.suffix.lower() == ".mbox" or path.name.lower() == "mbox":
                    new_rows, new_attachments = parse_mbox_file(path, source_label, max_messages - len(rows), attachment_export_dir)
                else:
                    continue
                rows.extend(new_rows[:max_messages - len(rows)])
                attachments.extend(new_attachments)
            except Exception as exc:
                errors.append({"path": source_label, "error": str(exc)[:500]})
        summaries.append({
            "path": relative,
            "size_bytes": original.stat().st_size,
            "format": original.suffix.lower().lstrip("."),
            "messages": len(rows) - file_rows_before,
            "attachments": len(attachments) - file_attachments_before,
            "conversion_error": conversion_error,
        })
    output_dir.mkdir(parents=True, exist_ok=True)
    messages_path = output_dir / "email_messages.jsonl"
    attachments_path = output_dir / "email_attachments.jsonl"
    files_path = output_dir / "email_files.jsonl"
    for target, values in [(messages_path, rows), (attachments_path, attachments), (files_path, summaries)]:
        with target.open("w", encoding="utf-8") as handle:
            for row in values:
                handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
    summary = {"status": "completed", "email_files": len(summaries), "messages": len(rows), "attachments": len(attachments), "exported_attachments": sum(1 for row in attachments if row.get("export_path")), "strong_spoofing_indicator_messages": sum(1 for row in rows if row.get("spoofing_assessment") == "strong-spoofing-indicators"), "header_anomaly_messages": sum(1 for row in rows if row.get("header_anomalies")), "errors": len(errors), "conversion_errors": conversion_errors}
    (output_dir / "summary.json").write_text(json.dumps({**summary, "parse_errors": errors[:100]}, ensure_ascii=False, indent=2), encoding="utf-8")
    handoff = ["# Email analyst handoff", "", f"- messages: `{messages_path}`", f"- attachments index: `{attachments_path}`", f"- exported attachment bytes: `{attachment_export_dir}`", f"- strong spoofing indicator messages: `{summary['strong_spoofing_indicator_messages']}`", "", "Rows preserve Authentication-Results, Received chains, SPF/DKIM/DMARC outcomes, Reply-To/Return-Path/Message-ID domain comparisons and attachment SHA256/export paths. Header anomalies are leads requiring validation of which receiving host wrote the results."]
    (output_dir / "email_analyst_handoff.md").write_text("\n".join(handoff) + "\n", encoding="utf-8")
    return summary


def run_email_forensics(case_path: str, evidence_id: int, timeout: int = 900) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    evidence_path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "email:scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=20, message="解析邮件证据")
    try:
        summary = scan_email_root(evidence_path, output_dir, timeout=timeout)
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="邮件解析失败", error=str(exc)[-2000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-2000:]}
    artifacts = []
    total_rows = 0
    for filename, artifact_type, name in [
        ("email_messages.jsonl", "email_messages", "Email Messages"),
        ("email_attachments.jsonl", "email_attachments", "Email Attachments"),
        ("email_files.jsonl", "email_files", "Email File Summaries"),
    ]:
        table_path = output_dir / filename
        with table_path.open("r", encoding="utf-8", errors="replace") as handle:
            row_count = sum(1 for line in handle if line.strip())
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (case_id, evidence_id, job_id, artifact_type, "email-forensics", name, row_count, str(table_path), utc_now(), json.dumps({"source_table": str(table_path)}, ensure_ascii=False)),
        )
        artifacts.append({"artifact_id": int(cur.lastrowid), "name": name, "row_count": row_count})
        total_rows += row_count
    conn.commit()
    result = {"output_dir": str(output_dir), "summary": summary, "artifact_count": len(artifacts), "total_rows": total_rows, "artifacts": artifacts}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{summary.get('messages', 0)} 封邮件", result=result)
    audit(conn, "email.scan", {"job_id": job_id, "rows": total_rows, "messages": summary.get("messages", 0)})
    return {"job_id": job_id, "status": "completed", **result}

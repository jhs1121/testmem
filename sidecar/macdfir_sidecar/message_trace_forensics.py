"""Exchange/Microsoft 365 message-trace forensic analysis."""

from __future__ import annotations

import csv
import io
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
FINANCE_TERMS = {"invoice", "payment", "bank", "swift", "beneficiary", "wire", "urgent", "confidential", "supplier"}


def domain_of(address: str) -> str:
    return address.rsplit("@", 1)[-1].lower() if "@" in address else ""


def looks_like_message_trace_file(path: Path) -> bool:
    if not path.is_file() or path.suffix.lower() not in {".csv", ".json", ".jsonl", ".ndjson"}:
        return False
    try:
        sample = path.read_text(encoding="utf-8-sig", errors="replace")[:65536]
    except Exception:
        return False
    lowered = sample.lower()
    return ("senderaddress" in lowered and ("recipientaddress" in lowered or "recipients" in lowered) and ("messageid" in lowered or "messagetraceid" in lowered or "internetmessageid" in lowered)) or ("sender" in lowered and "recipient" in lowered and "subject" in lowered and ("message_id" in lowered or "internetmessageid" in lowered))


def first_value(value: Any) -> str:
    if isinstance(value, list):
        if not value:
            return ""
        first = value[0]
        if isinstance(first, dict):
            return str(first.get("address") or first.get("email") or first.get("recipient") or first)
        return str(first)
    if isinstance(value, dict):
        return str(value.get("address") or value.get("email") or value.get("recipient") or "")
    return str(value or "")


def normalize_trace_record(row: dict[str, Any]) -> dict[str, Any]:
    recipients = row.get("RecipientAddress") or row.get("recipientAddress") or row.get("Recipients") or row.get("recipients") or row.get("recipient") or row.get("to") or ""
    recipient_list = recipients if isinstance(recipients, list) else [recipients]
    normalized_recipients = []
    for item in recipient_list:
        text = first_value(item)
        if text:
            normalized_recipients.append(text)
    recipient = normalized_recipients[0] if normalized_recipients else first_value(recipients)
    return {
        "timestamp": row.get("Received") or row.get("received") or row.get("timestamp") or row.get("Date") or row.get("date") or row.get("createdDateTime") or "",
        "sender": first_value(row.get("SenderAddress") or row.get("senderAddress") or row.get("sender") or row.get("from") or ""),
        "recipient": recipient,
        "recipients": normalized_recipients,
        "subject": row.get("Subject") or row.get("subject") or "",
        "status": row.get("Status") or row.get("status") or row.get("deliveryStatus") or "",
        "message_id": row.get("MessageId") or row.get("messageId") or row.get("message_id") or row.get("MessageTraceId") or row.get("messageTraceId") or row.get("internetMessageId") or "",
        "from_ip": row.get("FromIP") or row.get("fromIP") or row.get("from_ip") or row.get("clientIp") or row.get("ClientIP") or "",
        "raw": row,
    }


def expand_trace_records(row: dict[str, Any]) -> list[dict[str, Any]]:
    recipients = row.get("recipients") or []
    if len(recipients) <= 1:
        return [row]
    expanded = []
    for recipient in recipients:
        clone = dict(row)
        clone["recipient"] = recipient
        expanded.append(clone)
    return expanded


def parse_message_trace(path: Path, max_bytes: int = 128 * 1024 * 1024) -> tuple[list[dict[str, Any]], str]:
    try:
        if path.stat().st_size > max_bytes:
            return [], "file too large"
        text = path.read_text(encoding="utf-8-sig", errors="replace")
    except Exception as exc:
        return [], str(exc)[:300]
    records: list[dict[str, Any]] = []
    if path.suffix.lower() == ".csv" or text.lstrip().lower().startswith("received,"):
        try:
            for row in csv.DictReader(io.StringIO(text)):
                if row:
                    records.extend(expand_trace_records(normalize_trace_record(dict(row))))
            return [row for row in records if row.get("sender") or row.get("recipient")], "csv"
        except Exception:
            pass
    try:
        obj = json.loads(text)
        candidates = obj if isinstance(obj, list) else obj.get("value") if isinstance(obj, dict) and isinstance(obj.get("value"), list) else []
        for item in candidates:
            if isinstance(item, dict):
                records.extend(expand_trace_records(normalize_trace_record(item)))
        if records:
            return records, "json"
    except Exception:
        pass
    for line in text.splitlines():
        try:
            item = json.loads(line)
        except Exception:
            continue
        if isinstance(item, dict):
            records.extend(expand_trace_records(normalize_trace_record(item)))
    return records, "ndjson" if records else "unrecognized"


def analyze_message_trace_file(path: Path, root: Path) -> list[dict[str, Any]]:
    records, detected_format = parse_message_trace(path)
    if not records:
        return []
    sender_domains = Counter(domain_of(str(row.get("sender") or "")) for row in records if domain_of(str(row.get("sender") or "")))
    recipient_domains = Counter(domain_of(str(row.get("recipient") or "")) for row in records if domain_of(str(row.get("recipient") or "")))
    likely_internal = set(sender_domains) & set(recipient_domains)
    if sender_domains:
        likely_internal.add(sender_domains.most_common(1)[0][0])
    elif recipient_domains:
        likely_internal.add(recipient_domains.most_common(1)[0][0])
    rows: list[dict[str, Any]] = []
    relative = str(path.relative_to(root)) if root.is_dir() and str(path).startswith(str(root)) else path.name
    for index, row in enumerate(records, 1):
        sender = str(row.get("sender") or "")
        recipient = str(row.get("recipient") or "")
        subject = str(row.get("subject") or "")
        sender_domain = domain_of(sender)
        recipient_domain = domain_of(recipient)
        external = bool(sender_domain and recipient_domain and recipient_domain not in likely_internal and sender_domain in likely_internal)
        finance_terms = sorted(term for term in FINANCE_TERMS if term in subject.lower())
        kind = "exchange_message_trace_event"
        severity = "info"
        if external:
            kind = "exchange_external_message_trace"
            severity = "high" if finance_terms else "medium"
        result = {
            "kind": kind,
            "severity": severity,
            "timestamp": str(row.get("timestamp") or ""),
            "record_index": index,
            "source_file": str(path),
            "relative_path": relative,
            "source_format": detected_format,
            "sender": sender,
            "recipient": recipient,
            "sender_domain": sender_domain,
            "recipient_domain": recipient_domain,
            "subject": subject,
            "status": str(row.get("status") or ""),
            "message_id": str(row.get("message_id") or ""),
            "from_ip": str(row.get("from_ip") or ""),
            "external_delivery": external,
            "finance_terms": finance_terms,
            "raw_record": row.get("raw") or row,
            "answer_candidate": recipient if external else subject,
            "manual_next_step": "Message trace proves delivery metadata, not message content. Correlate MessageId with mailbox/EML headers, sign-in IP, inbox-rule forwarding address and audit timestamps before attributing manual sending versus rule forwarding/spoofing.",
        }
        rows.append(result)
    external_rows = [row for row in rows if row.get("external_delivery")]
    rows.append({
        "kind": "exchange_message_trace_summary",
        "severity": "high" if external_rows else "info",
        "timestamp": min(str(row.get("timestamp") or "") for row in rows if row.get("timestamp")) if rows else "",
        "event_count": len(records),
        "external_delivery_count": len(external_rows),
        "external_recipient_domains": sorted({str(row.get("recipient_domain") or "") for row in external_rows}),
        "external_recipients": sorted({str(row.get("recipient") or "") for row in external_rows}),
        "finance_external_subjects": [row.get("subject") for row in external_rows if row.get("finance_terms")],
        "first_external_delivery": external_rows[0] if external_rows else {},
        "source_file": str(path),
        "answer_candidate": ",".join(sorted({str(row.get("recipient") or "") for row in external_rows})),
        "manual_next_step": "Use this as an exfiltration/impersonation pivot, not proof. Validate internal-domain inference and compare exact MessageId/from IP with EML Received chains and cloud audit events.",
    })
    rows.sort(key=lambda row: row.get("timestamp", ""))
    return rows

from __future__ import annotations

import json
import sys
from pathlib import Path

import extract_msg


def clean(value, limit=1000):
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")[:limit]
    return str(value)[:limit]


def parse_one(path_text: str) -> dict:
    path = Path(path_text)
    message = extract_msg.Message(str(path))
    attachments = []
    for attachment in getattr(message, "attachments", []) or []:
        data = getattr(attachment, "data", b"") or b""
        filename = clean(getattr(attachment, "longFilename", "") or getattr(attachment, "shortFilename", ""), 500)
        attachments.append({
            "source_path": path.name,
            "message_id": clean(getattr(message, "messageId", ""), 300),
            "subject": clean(getattr(message, "subject", ""), 500),
            "file_name": filename,
            "content_type": clean(getattr(attachment, "mimeType", ""), 200),
            "disposition": "attachment",
            "size_bytes": len(data),
        })
    body = getattr(message, "body", "") or ""
    if isinstance(body, bytes):
        body = body.decode("utf-8", "replace")
    row = {
        "source_path": path.name,
        "folder": "msg",
        "sequence": 0,
        "message_id": clean(getattr(message, "messageId", ""), 300),
        "subject": clean(getattr(message, "subject", ""), 500),
        "from": clean(getattr(message, "sender", ""), 500),
        "from_address": clean(getattr(message, "senderEmail", ""), 500),
        "sender_name": clean(getattr(message, "senderName", ""), 500),
        "to": clean(getattr(message, "to", ""), 1000),
        "cc": clean(getattr(message, "cc", ""), 1000),
        "bcc": clean(getattr(message, "bcc", ""), 1000),
        "date": clean(getattr(message, "date", ""), 200),
        "received": "",
        "content_type": "application/vnd.ms-outlook",
        "attachment_count": len(attachments),
        "attachment_names": [item["file_name"] for item in attachments if item.get("file_name")][:50],
        "body_preview": str(body)[:4000],
        "x_originating_ip": "",
        "return_path": "",
    }
    return {"path": str(path), "rows": [row], "attachments": attachments}


def main() -> int:
    output_path = Path(sys.argv[1])
    files = {}
    errors = []
    for path_text in sys.argv[2:]:
        try:
            files[path_text] = parse_one(path_text)
        except Exception as exc:
            errors.append({"path": path_text, "error": str(exc)[:500]})
    output_path.write_text(json.dumps({"files": files, "errors": errors}, ensure_ascii=False), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

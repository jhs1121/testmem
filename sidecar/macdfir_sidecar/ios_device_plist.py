from __future__ import annotations

import hashlib
import plistlib
from datetime import datetime
from pathlib import Path
from typing import Any

SENSITIVE = ("password", "passphrase", "token", "secret", "privatekey", "private_key")


def parse_ios_device_plist(path: Path, source: str, max_rows: int = 1000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        plist = plistlib.loads(path.read_bytes())
    except Exception:
        return rows

    def walk(value: Any, prefix: str = "") -> None:
        if len(rows) >= max_rows:
            return
        if isinstance(value, dict):
            for key, child in value.items():
                walk(child, f"{prefix}.{key}" if prefix else str(key))
        elif isinstance(value, list):
            for index, child in enumerate(value[:100]):
                walk(child, f"{prefix}[{index}]")
        else:
            sensitive = any(token in prefix.lower().replace("-", "") for token in SENSITIVE)
            if isinstance(value, bytes):
                raw_len=len(value);display=f"<binary {raw_len} bytes sha256={hashlib.sha256(value).hexdigest()[:16]}>"
            elif isinstance(value, datetime):
                raw_len=0;display=value.isoformat()
            else:
                text=str(value);raw_len=len(text);display=text[:1000]
            row={"record_type":"ios_device_plist_value","source_file":source,"plist_key":prefix,"value":"" if sensitive else display,"value_type":type(value).__name__,"value_length":raw_len,"manual_next_step":"iOS device/lockdown plist scalar. Nested arrays are indexed textually and binary values hashed; use exact plist key to return to original evidence for structured validation."}
            if sensitive:
                text=str(value);row.update({"secret_redacted":True,"secret_length":len(text),"secret_sha256":hashlib.sha256(text.encode(errors="ignore")).hexdigest() if text else ""})
            rows.append(row)
    walk(plist)
    return rows

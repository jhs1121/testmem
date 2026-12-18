from __future__ import annotations

import csv
import hashlib
import plistlib
import sqlite3
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def readonly(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect("file:" + urllib.parse.quote(str(path), safe="/") + "?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def dt(value: Any) -> str:
    if isinstance(value, datetime):
        return value.replace(tzinfo=value.tzinfo or timezone.utc).isoformat()
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc).isoformat()
        except (OSError, OverflowError, ValueError):
            return ""
    return ""


def blob(value: Any) -> dict[str, Any]:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        return {}
    raw = bytes(value)
    out = {"metadata_blob_sha256": hashlib.sha256(raw).hexdigest(), "metadata_blob_length": len(raw)}
    try:
        meta = plistlib.loads(raw)
    except Exception:
        return out
    if isinstance(meta, dict):
        for key, target in [
            ("LastModified", "last_modified_utc"), ("LastStatusChange", "last_status_change_utc"), ("Birth", "birth_utc"),
            ("Size", "logical_size"), ("Version", "backup_metadata_version"), ("InodeNumber", "inode_number"),
            ("ProtectionClass", "protection_class"), ("EncryptionKeyClass", "encryption_key_class"), ("Flags", "metadata_flags"),
        ]:
            if key in meta:
                val = meta.get(key)
                out[target] = dt(val) if isinstance(val, datetime) else val
        if isinstance(meta.get("Hash"), (bytes, bytearray, memoryview)):
            out["content_hash_hex"] = bytes(meta["Hash"]).hex()
        out["metadata_keys"] = sorted(str(key) for key in meta.keys())
    return out


def parse_ios_backup_manifest(path: Path, source: str, max_rows: int = 50000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        conn = readonly(path)
    except Exception:
        return rows
    try:
        tables = {str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        table = "Files" if "Files" in tables else "files" if "files" in tables else ""
        if not table:
            return rows
        cols = {str(row[1]) for row in conn.execute(f'PRAGMA table_info("{table}")')}
        selected = [col for col in ["fileID", "domain", "relativePath", "flags", "file"] if col in cols]
        for item in conn.execute(f"SELECT {','.join(selected)} FROM \"{table}\" LIMIT ?", (max_rows,)):
            row = dict(item)
            out = {
                "record_type": "ios_backup_manifest_file",
                "database": source,
                "file_id": row.get("fileID") or "",
                "domain": row.get("domain") or "",
                "relative_path": row.get("relativePath") or "",
                "flags": row.get("flags"),
                "backup_storage_path": str((row.get("fileID") or "")[:2]) + "/" + str(row.get("fileID") or "") if row.get("fileID") else "",
                "manual_next_step": "iOS Manifest.db file mapping. Use file_id and backup_storage_path (<first-two-hex>/<fileID>) to copy the exact original file out of the backup for manual analysis; metadata blob values are plist-decoded where possible and encrypted-file flags do not imply plaintext availability.",
            }
            out.update(blob(row.get("file")))
            rows.append(out)
    except Exception:
        return rows
    finally:
        conn.close()
    return rows


def export_ios_backup_file_map(rows: list[dict[str, Any]], output_dir: Path) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / "ios_backup_file_map.csv"
    keys = ["file_id", "domain", "relative_path", "backup_storage_path", "flags", "logical_size", "last_modified_utc", "birth_utc", "protection_class", "encryption_key_class", "content_hash_hex"]
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=keys, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            if row.get("record_type") == "ios_backup_manifest_file":
                writer.writerow(row)
    handoff = output_dir / "ios_backup_analyst_handoff.md"
    handoff.write_text(
        "# iOS backup analyst handoff\n\n"
        f"- Manifest rows: {sum(1 for row in rows if row.get('record_type') == 'ios_backup_manifest_file')}\n"
        "- File map: `ios_backup_file_map.csv`\n"
        "- Recovery rule: for each row, locate `<backup-root>/<first two hex chars of file_id>/<file_id>` (or `<backup-root>/<file_id>` in older layouts) and copy it read-only to a working file.\n"
        "- Domain/relative_path is the forensic semantic path; do not judge a file solely by the random backup filename.\n"
        "- Flags/encryption key class are metadata only. Encrypted backup files still require correct keybag/backup-password handling before plaintext claims.\n",
        encoding="utf-8",
    )
    return {"csv": str(path), "handoff": str(handoff)}

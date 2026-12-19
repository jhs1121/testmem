#!/usr/bin/env python3
"""Controlled KeePass KDBX plaintext export helper.

Password is read from stdin. Plaintext entries are written only to the explicit
output directory; stdout carries counts, never secrets.
"""
import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path

from pykeepass import PyKeePass

FLAG_RE = re.compile(r"[A-Za-z0-9_]{2,32}\{[A-Za-z0-9_!@#$%^&*+=:;,.?/\\|-]{4,160}\}")


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


def safe_name(value: str) -> str:
    return "".join(char if char.isalnum() or char in "._-" else "_" for char in value)[:100] or "entry"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("database")
    parser.add_argument("output_dir")
    parser.add_argument("--keyfile")
    args = parser.parse_args()
    password = sys.stdin.readline().rstrip("\r\n")
    output = Path(args.output_dir)
    output.mkdir(parents=True, exist_ok=True)
    try:
        database = PyKeePass(args.database, password=password, keyfile=args.keyfile or None)
    except Exception as exc:
        print(json.dumps({"status": "failed", "error": str(exc)[:500]}))
        return 2
    entries = []
    attachment_dir = output / "attachments"
    for index, entry in enumerate(database.entries):
        row = {
            "index": index,
            "group_path": "/".join(entry.group.path or []),
            "title": entry.title or "",
            "username": entry.username or "",
            "password": entry.password or "",
            "url": entry.url or "",
            "notes": entry.notes or "",
            "uuid": str(entry.uuid),
            "attachments": [],
        }
        for attachment_index, attachment in enumerate(entry.attachments or []):
            try:
                blob = attachment.data
            except Exception:
                blob = None
            if blob is None:
                try:
                    blob = database.binaries[attachment.id]
                except Exception:
                    blob = b""
            if blob:
                attachment_dir.mkdir(parents=True, exist_ok=True)
                filename = safe_name(attachment.filename or f"attachment_{attachment_index}.bin")
                target = attachment_dir / f"{index}_{attachment_index}_{filename}"
                target.write_bytes(blob)
                row["attachments"].append({"filename": attachment.filename or "", "path": str(target), "size_bytes": len(blob), "sha256": hashlib.sha256(blob).hexdigest()})
        entries.append(row)
    plaintext_path = output / "keepass_entries_controlled_plaintext.json"
    plaintext_path.write_text(json.dumps(entries, ensure_ascii=False, indent=2), encoding="utf-8")
    os.chmod(plaintext_path, 0o600)
    rows = []
    flag_candidates = []
    for row in entries:
        combined = "\n".join(str(row.get(key) or "") for key in ("title", "username", "password", "url", "notes"))
        flags = sorted(set(FLAG_RE.findall(combined)))
        flag_candidates.extend(flags)
        rows.append({
            "kind": "keepass_entry",
            "index": row["index"],
            "group_path": row["group_path"],
            "title": row["title"],
            "username": row["username"],
            "url": row["url"],
            "notes_preview": str(row["notes"] or "")[:500],
            "password_present": bool(row["password"]),
            "password_length": len(row["password"] or ""),
            "password_sha256": sha256_text(row["password"] or "") if row["password"] else "",
            "attachment_count": len(row["attachments"]),
            "flag_candidates": flags,
            "controlled_plaintext_path": str(plaintext_path),
            "manual_next_step": "Entry passwords live only in the chmod-600 controlled plaintext export, not in this row. Use them locally to pivot into encrypted artifacts, then sanitize any report before publication.",
        })
    rows_path = output / "keepass_entries_redacted.jsonl"
    with rows_path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    print(json.dumps({"status": "completed", "entries": len(entries), "rows_path": str(rows_path), "controlled_plaintext_path": str(plaintext_path), "flag_candidates": sorted(set(flag_candidates))}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

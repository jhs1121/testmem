from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def chromium_time(value: Any) -> str:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return ""
    if number > 11644473600000000:
        try:
            return datetime.fromtimestamp((number - 11644473600000000) / 1_000_000, tz=timezone.utc).isoformat()
        except (OSError, OverflowError, ValueError):
            return ""
    if number > 10_000_000_000:
        number /= 1000
    try:
        return datetime.fromtimestamp(number, tz=timezone.utc).isoformat()
    except (OSError, OverflowError, ValueError):
        return ""


def parse_chromium_bookmarks_file(path: Path, source: str, max_rows: int = 10000) -> list[dict[str, Any]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception:
        return []
    roots = data.get("roots") if isinstance(data, dict) else {}
    if not isinstance(roots, dict):
        return []
    rows: list[dict[str, Any]] = []

    def walk(node: dict[str, Any], folder: str, root_name: str) -> None:
        if len(rows) >= max_rows or not isinstance(node, dict):
            return
        node_type = str(node.get("type") or "")
        name = str(node.get("name") or "")
        children = node.get("children") if isinstance(node.get("children"), list) else []
        if node_type == "url" or node.get("url"):
            rows.append({
                "record_type": "chromium_bookmark",
                "source_file": source,
                "bookmark_id": str(node.get("id") or ""),
                "guid": str(node.get("guid") or ""),
                "root": root_name,
                "folder": folder,
                "name": name,
                "url": str(node.get("url") or ""),
                "date_added": node.get("date_added"),
                "date_added_utc": chromium_time(node.get("date_added")),
                "date_last_used": node.get("date_last_used"),
                "date_last_used_utc": chromium_time(node.get("date_last_used")),
                "meta_info_keys": sorted(str(key) for key in (node.get("meta_info") or {}).keys()) if isinstance(node.get("meta_info"), dict) else [],
                "manual_next_step": "Chromium Bookmarks JSON row. Folder path and GUID/id are preserved; date_added is Chrome WebKit time (microseconds since 1601) while date_last_used can have version-specific semantics and should be validated.",
            })
        next_folder = (folder + "/" + name).strip("/") if node_type == "folder" and name else folder
        for child in children:
            walk(child, next_folder, root_name)

    for root_name, node in roots.items():
        if isinstance(node, dict):
            walk(node, "", str(root_name))
    return rows


def scan_chromium_bookmarks(root_path: Path, max_files: int = 200) -> list[dict[str, Any]]:
    if not root_path.is_dir():
        return parse_chromium_bookmarks_file(root_path, str(root_path)) if root_path.name.lower() in {"bookmarks", "bookmarks.json"} else []
    rows: list[dict[str, Any]] = []
    scanned_files = 0
    for path in sorted(root_path.rglob("*"))[:100000]:
        if len(rows) >= 10000 or scanned_files >= max_files:
            break
        if not path.is_file() or path.name.lower() not in {"bookmarks", "bookmarks.json"}:
            continue
        try:
            relative = path.relative_to(root_path).as_posix()
        except Exception:
            relative = path.name
        parsed = parse_chromium_bookmarks_file(path, relative)
        if parsed:
            scanned_files += 1
            rows.append({
                "record_type": "chromium_bookmark_file",
                "source_file": relative,
                "size_bytes": path.stat().st_size,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "bookmark_rows": len(parsed),
                "manual_next_step": "Chromium bookmark JSON inventoried and parsed in place; source file hash accompanies row-level GUID/folder/url extraction.",
            })
            rows.extend(parsed)
    return rows

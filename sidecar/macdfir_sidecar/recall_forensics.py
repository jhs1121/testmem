"""Windows Recall / CoreAIPlatform forensic analysis.

Reads a copied Recall SQLite store without checkpointing the original WAL,
reconstructs window/snapshot/OCR/app/web/file/search relationships, exports
referenced ImageStore JPEGs and preserves schema/version caveats. Released
encrypted stores are reported as encrypted evidence, never represented as
decoded plaintext.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import sqlite3
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PRINTABLE_RE = re.compile(rb"[ -~]{4,}")
WINDOW_PATH_RE = re.compile(r"[A-Za-z]:\\[^\r\n<>|]{3,260}")
URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sqlite_copy(db_path: Path, work_dir: Path) -> tuple[Path, list[str]]:
    work_dir.mkdir(parents=True, exist_ok=True)
    copied = work_dir / db_path.name
    shutil.copy2(db_path, copied)
    notes = []
    for suffix in ["-wal", "-shm"]:
        source = Path(str(db_path) + suffix)
        if source.exists():
            shutil.copy2(source, Path(str(copied) + suffix))
            notes.append(f"copied {suffix} before opening; original WAL was not checkpointed")
    return copied, notes


def epoch_time(value: Any) -> str:
    try:
        number = float(value)
    except Exception:
        return ""
    if number > 10_000_000_000:
        number /= 1000
    try:
        return datetime.fromtimestamp(number, tz=timezone.utc).isoformat().replace("+00:00", "Z")
    except Exception:
        return ""


def table_columns(connection: sqlite3.Connection, table: str) -> list[str]:
    try:
        return [str(row[1]) for row in connection.execute(f'PRAGMA table_info("{table}")')]
    except sqlite3.Error:
        return []


def read_table(connection: sqlite3.Connection, table: str, limit: int = 100000) -> list[dict[str, Any]]:
    columns = table_columns(connection, table)
    if not columns:
        return []
    try:
        rows = connection.execute(f'SELECT * FROM "{table}" LIMIT ?', (limit,)).fetchall()
    except sqlite3.Error:
        return []
    return [dict(zip(columns, row)) for row in rows]


def first_key(row: dict[str, Any], names: list[str]) -> Any:
    lower = {str(key).lower(): key for key in row}
    for name in names:
        key = lower.get(name.lower())
        if key is not None:
            return row.get(key)
    return None


def relation_map(rows: list[dict[str, Any]], left_names: list[str], right_names: list[str]) -> dict[str, list[dict[str, Any]]]:
    result: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        left = first_key(row, left_names)
        right = first_key(row, right_names)
        if left is not None and right is not None:
            result.setdefault(str(left), []).append({"id": right, "row": row})
    return result


def extract_makernote(image_path: Path, output_dir: Path) -> dict[str, Any]:
    result: dict[str, Any] = {}
    try:
        from PIL import Image
        with Image.open(image_path) as image:
            exif = image.getexif()
            maker = exif.get(0x927C)
    except Exception:
        maker = None
    if not maker:
        return result
    if isinstance(maker, str):
        data = maker.encode("utf-8", "replace")
    else:
        try:
            data = bytes(maker)
        except Exception:
            return result
    binary_path = output_dir / (image_path.name + ".makerNote.bin")
    binary_path.write_bytes(data)
    strings = [item.decode("utf-8", "replace") for item in PRINTABLE_RE.findall(data)[:200]]
    utf16_strings = []
    try:
        text = data.decode("utf-16le", "ignore")
        utf16_strings = re.findall(r"[ -~]{4,}", text)[:200]
    except Exception:
        pass
    result.update({
        "maker_note_path": str(binary_path),
        "maker_note_size": len(data),
        "maker_note_sha256": hashlib.sha256(data).hexdigest(),
        "maker_note_ascii_strings": strings,
        "maker_note_utf16_strings": utf16_strings,
    })
    return result


def locate_image(root: Path, db_path: Path, token: Any) -> Path | None:
    token_text = str(token or "").strip()
    if not token_text or token_text in {"0", "None"}:
        return None
    safe_token = Path(token_text).name
    bases = [db_path.parent / "ImageStore", db_path.parent.parent / "ImageStore", root / "ImageStore"]
    candidates = []
    for base in bases:
        if base.is_dir():
            direct = base / safe_token
            candidates.extend([direct, base / (safe_token + ".jpg"), base / (safe_token + ".jpeg")])
            try:
                candidates.extend(path for path in base.rglob(safe_token + "*") if path.is_file())
            except OSError:
                pass
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def schema_info(connection: sqlite3.Connection) -> dict[str, list[str]]:
    try:
        names = [str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type IN ('table','view') ORDER BY name")]
    except sqlite3.Error:
        return {}
    return {name: table_columns(connection, name) for name in names}


def scan_recall_database(db_path: Path, root: Path, output_dir: Path, max_rows: int = 100000, max_images: int = 200) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    summary: dict[str, Any] = {"database": str(db_path), "encrypted": False, "schema_tables": 0, "events": 0, "images_exported": 0}
    copy_dir = output_dir / "controlled_sqlite"
    copied, copy_notes = sqlite_copy(db_path, copy_dir)
    try:
        head = copied.read_bytes()[:100]
    except OSError:
        return [], {"database": str(db_path), "error": "read failed"}
    if not head.startswith(b"SQLite format 3"):
        rows.append({
            "kind": "windows_recall_encrypted_store",
            "severity": "medium",
            "database": str(db_path),
            "database_sha256": sha256_file(db_path),
            "database_size": db_path.stat().st_size if db_path.exists() else 0,
            "answer_candidate": str(db_path),
            "manual_next_step": "Released Recall builds may use SQLite SEE/AES-256-GCM protected by the Windows AI enclave. Do not treat this as empty or decoded: acquire enclave/key material or use a vulnerable/readable build. ImageStore files and registry policy artifacts may still be independently useful.",
        })
        summary.update({"encrypted": True, "controlled_copy": str(copied), "copy_notes": copy_notes})
        return rows, summary
    try:
        connection = sqlite3.connect(f"file:{copied}?mode=ro", uri=True)
    except sqlite3.Error as exc:
        return [], {"database": str(db_path), "error": f"sqlite open failed: {exc}", "controlled_copy": str(copied)}
    try:
        schema = schema_info(connection)
        summary["schema_tables"] = len(schema)
        (output_dir / "windows_recall_schema.json").write_text(json.dumps(schema, indent=2, ensure_ascii=False), encoding="utf-8")
        apps = {str(first_key(row, ["Id"])): row for row in read_table(connection, "App")}
        webs = {str(first_key(row, ["Id"])): row for row in read_table(connection, "Web")}
        files = {str(first_key(row, ["Id"])): row for row in read_table(connection, "File")}
        app_rel = relation_map(read_table(connection, "WindowCaptureAppRelation"), ["WindowCaptureId"], ["AppId"])
        web_rel = relation_map(read_table(connection, "WindowCaptureWebRelation"), ["WindowCaptureId"], ["WebId"])
        file_rel = relation_map(read_table(connection, "WindowCaptureFileRelation"), ["WindowCaptureId"], ["FileId"])
        text_rows = read_table(connection, "WindowCaptureTextIndex_content")
        ocr_by_capture: dict[str, list[dict[str, Any]]] = {}
        for row in text_rows:
            capture_id = first_key(row, ["c0", "WindowCaptureId", "windowcaptureid"])
            if capture_id is not None:
                ocr_by_capture.setdefault(str(capture_id), []).append(row)
        for row in read_table(connection, "ScreenRegion"):
            capture_id = first_key(row, ["WindowCaptureId"])
            if capture_id is not None:
                ocr_by_capture.setdefault(str(capture_id), []).append(row)
        image_dir = output_dir / "recall_images"
        image_dir.mkdir(parents=True, exist_ok=True)
        exported = 0
        for event in read_table(connection, "WindowCapture", limit=max_rows):
            capture_id = first_key(event, ["Id"])
            capture_key = str(capture_id)
            app_entries = []
            for rel in app_rel.get(capture_key, []):
                app = apps.get(str(rel["id"]), {})
                app_entries.append({"relation": rel["row"], "app": app})
            web_entries = []
            for rel in web_rel.get(capture_key, []):
                web = webs.get(str(rel["id"]), {})
                web_entries.append({"relation": rel["row"], "web": web})
            file_entries = []
            for rel in file_rel.get(capture_key, []):
                file_row = files.get(str(rel["id"]), {})
                file_entries.append({"relation": rel["row"], "file": file_row})
            ocr_entries = ocr_by_capture.get(capture_key, [])
            ocr_text = "\n".join(str(first_key(row, ["c2", "OcrText", "ocrText"]) or "") for row in ocr_entries if first_key(row, ["c2", "OcrText", "ocrText"]))[:20000]
            token = first_key(event, ["ImageToken"])
            image_source = locate_image(root, db_path, token)
            export_path = ""
            maker_note: dict[str, Any] = {}
            image_sha256 = ""
            if image_source and exported < max_images:
                exported += 1
                suffix = image_source.suffix if image_source.suffix else ".jpg"
                target = image_dir / (Path(str(token)).name + suffix)
                shutil.copy2(image_source, target)
                export_path = str(target)
                image_sha256 = sha256_file(target)
                maker_note = extract_makernote(target, image_dir)
            elif image_source:
                export_path = str(image_source)
                image_sha256 = sha256_file(image_source)
            event_name = str(first_key(event, ["Name"]) or "")
            title = str(first_key(event, ["WindowTitle"]) or "")
            timestamp = epoch_time(first_key(event, ["TimeStamp", "Timestamp"]))
            severity = "high" if event_name == "WindowCaptureEvent" else "medium" if event_name in {"WindowCreatedEvent", "WindowDestroyedEvent"} else "info"
            rows.append({
                "kind": "windows_recall_window_event",
                "severity": severity,
                "timestamp": timestamp,
                "database": str(db_path),
                "controlled_database_copy": str(copied),
                "window_capture_row_id": capture_id,
                "event_name": event_name,
                "window_id": first_key(event, ["WindowId"]),
                "window_title": title,
                "window_bounds": first_key(event, ["WindowBounds"]),
                "is_foreground": first_key(event, ["IsForeground"]),
                "image_token": str(token or ""),
                "image_source": str(image_source) if image_source else "",
                "exported_image": export_path,
                "image_sha256": image_sha256,
                "apps": app_entries,
                "web_entries": web_entries,
                "file_entries": file_entries,
                "ocr_text": ocr_text,
                "ocr_rows": ocr_entries[:20],
                "raw_event": event,
                "path_indicators": sorted(set(WINDOW_PATH_RE.findall(json.dumps(event, default=str) + "\n" + ocr_text)))[:30],
                "url_indicators": sorted(set(URL_RE.findall(json.dumps(web_entries + file_entries, default=str) + "\n" + ocr_text)))[:30],
                **maker_note,
                "answer_candidate": export_path or title or ocr_text[:300],
                "manual_next_step": "Open the exported screenshot and compare it with the OCR text, window title, app/web/file relations and MakerNote strings. Recall snapshots are near-time samples, not continuous video; use surrounding WindowCapture rows and USN/browser evidence for exact sequencing.",
            })
        for search in read_table(connection, "SearchHistory", limit=max_rows):
            rows.append({
                "kind": "windows_recall_search_history",
                "severity": "high",
                "timestamp": epoch_time(first_key(search, ["TimeStamp", "Timestamp"])),
                "database": str(db_path),
                "controlled_database_copy": str(copied),
                "session_id": first_key(search, ["SessionId"]),
                "correlation_id": first_key(search, ["CorrelationId"]),
                "search_kind": first_key(search, ["Kind"]),
                "text": first_key(search, ["Text"]),
                "language": first_key(search, ["Language"]),
                "raw_event": search,
                "answer_candidate": first_key(search, ["Text"]),
                "manual_next_step": "Treat this as user-entered Recall search intent. Correlate SessionId/CorrelationId with SearchFeedback and nearby snapshots before attributing the query context.",
            })
        summary.update({"controlled_copy": str(copied), "copy_notes": copy_notes, "events": sum(1 for row in rows if row["kind"] == "windows_recall_window_event"), "search_rows": sum(1 for row in rows if row["kind"] == "windows_recall_search_history"), "images_exported": exported})
    finally:
        connection.close()
    return rows, summary


def discover_recall_databases(root: Path, max_files: int = 20) -> list[Path]:
    if root.is_file():
        return [root] if root.name.lower() == "ukg.db" else []
    found: list[Path] = []
    try:
        for path in root.rglob("ukg.db"):
            if path.is_file():
                found.append(path)
                if len(found) >= max_files:
                    break
    except OSError:
        pass
    return found


def scan_recall_imagestore_files(root: Path, output_dir: Path, already_exported_sources: set[str], max_images: int = 500) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not root.is_dir():
        return rows
    image_dir = output_dir / "recall_images_inventory"
    image_dir.mkdir(parents=True, exist_ok=True)
    count = 0
    try:
        candidates = []
        for path in root.rglob("ImageStore"):
            if path.is_dir():
                for child in path.iterdir():
                    if child.is_file() and str(child) not in already_exported_sources:
                        candidates.append(child)
    except OSError:
        return rows
    for path in sorted(candidates)[:max_images]:
        count += 1
        target = image_dir / path.name
        if not target.exists():
            try:
                shutil.copy2(path, target)
            except OSError:
                continue
        maker = extract_makernote(target, image_dir)
        stat = target.stat()
        rows.append({
            "kind": "windows_recall_image_file",
            "severity": "medium",
            "timestamp": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat().replace("+00:00", "Z"),
            "image_source": str(path),
            "exported_image": str(target),
            "image_sha256": sha256_file(target),
            "image_size": stat.st_size,
            "image_token": path.name,
            **maker,
            "answer_candidate": str(target),
            "manual_next_step": "This ImageStore file was inventoried independently of ukg.db. Open the image and inspect MakerNote strings; if ukg.db is encrypted or incomplete, filename/mtime correlation may be the only available snapshot timeline.",
        })
    return rows


def scan_recall(root: Path, output_dir: Path, max_rows: int = 100000, max_images: int = 200) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    output_dir.mkdir(parents=True, exist_ok=True)
    all_rows: list[dict[str, Any]] = []
    summaries: list[dict[str, Any]] = []
    databases = discover_recall_databases(root)
    for index, db_path in enumerate(databases):
        rows, summary = scan_recall_database(db_path, root, output_dir / f"store_{index}", max_rows=max_rows, max_images=max_images)
        all_rows.extend(rows)
        summaries.append(summary)
    exported_sources = {str(row.get("image_source")) for row in all_rows if row.get("image_source")}
    all_rows.extend(scan_recall_imagestore_files(root, output_dir, exported_sources))
    all_rows.sort(key=lambda row: row.get("timestamp", ""))
    rows_path = output_dir / "windows_recall.jsonl"
    with rows_path.open("w", encoding="utf-8") as handle:
        for row in all_rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
    csv_path = output_dir / "windows_recall_timeline.csv"
    with csv_path.open("w", encoding="utf-8") as handle:
        handle.write("timestamp,event,window_title,app,url,image,ocr_preview\n")
        for row in all_rows:
            if row.get("kind") != "windows_recall_window_event":
                continue
            def esc(value: Any) -> str:
                return '"' + str(value or "").replace('"', '""').replace("\n", " ") + '"'
            app = ""
            if row.get("apps"):
                app = row["apps"][0].get("app", {}).get("Path") or row["apps"][0].get("app", {}).get("Name") or ""
            url = row.get("url_indicators", [""])[0] if row.get("url_indicators") else ""
            handle.write(",".join([esc(row.get("timestamp")), esc(row.get("event_name")), esc(row.get("window_title")), esc(app), esc(url), esc(row.get("exported_image")), esc(str(row.get("ocr_text", ""))[:300])]) + "\n")
    handoff = output_dir / "windows_recall_analyst_handoff.md"
    snapshots = [row for row in all_rows if row.get("kind") == "windows_recall_window_event" and row.get("event_name") == "WindowCaptureEvent"]
    encrypted = [row for row in all_rows if row.get("kind") == "windows_recall_encrypted_store"]
    lines = [
        "# Windows Recall analyst handoff",
        "",
        f"- JSONL rows: `{rows_path}`",
        f"- CSV timeline: `{csv_path}`",
        f"- Recall stores: `{len(databases)}`; window events: `{sum(1 for row in all_rows if row.get('kind') == 'windows_recall_window_event')}`; snapshots: `{len(snapshots)}`; independent image files: `{sum(1 for row in all_rows if row.get('kind') == 'windows_recall_image_file')}`; encrypted stores: `{len(encrypted)}`",
        "",
        "Screenshots are exported with database row id, timestamp, window title/bounds, app/web/file relations, OCR text, image SHA256 and MakerNote strings. Recall captures are periodic samples, not continuous video. Released builds may encrypt ukg.db; encrypted rows are explicitly marked rather than treated as decoded.",
        "",
        "## Snapshot exports",
    ]
    for row in snapshots[:100]:
        lines.append(f"- `{row.get('timestamp')}` `{row.get('window_title')}` image `{row.get('exported_image')}` row `{row.get('window_capture_row_id')}` sha256 `{row.get('image_sha256')}`")
    if encrypted:
        lines.extend(["", "## Encrypted stores", ""])
        for row in encrypted[:20]:
            lines.append(f"- `{row.get('database')}` sha256 `{row.get('database_sha256')}`")
    handoff.write_text("\n".join(lines) + "\n", encoding="utf-8")
    summary = {"rows": len(all_rows), "databases": len(databases), "window_events": sum(1 for row in all_rows if row.get("kind") == "windows_recall_window_event"), "snapshots": len(snapshots), "search_rows": sum(1 for row in all_rows if row.get("kind") == "windows_recall_search_history"), "image_file_rows": sum(1 for row in all_rows if row.get("kind") == "windows_recall_image_file"), "encrypted_stores": len(encrypted), "rows_path": str(rows_path), "csv_path": str(csv_path), "handoff_md": str(handoff), "store_summaries": summaries}
    return all_rows, summary

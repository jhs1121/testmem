from __future__ import annotations

import hashlib
import json
import time
import zipfile
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job
from .mobile_apps import DB_EXTENSIONS, scan_mobile_root
from .plist_scan import scan_plist_root

MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_HIGH_VALUE_MEMBER_BYTES = 256 * 1024 * 1024
MAX_WAL_BYTES = 128 * 1024 * 1024
MAX_STAGED_BYTES = 1536 * 1024 * 1024
MAX_DATABASES = 300
MAX_PLISTS = 800
MAX_PLIST_TOTAL_BYTES = 96 * 1024 * 1024
MAX_INVENTORY_ROWS = 1_000_000

HIGH_VALUE_TOKENS = (
    "sms", "message", "imessage", "callhistory", "knowledgec", "signal", "whatsapp", "telegram", "instagram", "ig-ranking", "user_bootstrap", "bootstrap", "cask", "barcelona", "threads", "facebook", "snapchat", "tiktok", "discord", "wechat", "weixin",
    "calllog", "contacts", "addressbook", "calendar", "notes", "health", "usagestats", "digital wellbeing",
    "browser", "chrome", "safari", "firefox", "brave", "mail", "gmail", "outlook", "photos", "maps",
    "location", "wallet", "bank", "pay", "password", "account", "login", "auth", "keychain", "notification",
)
LOW_VALUE_TOKENS = ("cookies", "logs/", "/tmp/", "gpu", "shader")


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def safe_member_path(name: str) -> Path:
    parts = []
    for part in name.replace("\\", "/").split("/"):
        part = part.strip().replace("\x00", "")
        if part in {"", ".", ".."}:
            continue
        parts.append(part.replace(":", "_"))
    return Path(*parts) if parts else Path("unnamed")


def path_score(name: str) -> int:
    lowered = name.lower()
    score = 0
    for token in HIGH_VALUE_TOKENS:
        if token in lowered:
            score += 4
    for token in LOW_VALUE_TOKENS:
        if token in lowered:
            score -= 2
    if "private/var/mobile/library" in lowered:
        score += 3
    if "containers/data/application" in lowered or "containers/shared/appgroup" in lowered:
        score += 8
    if "/system/library/" in lowered or "/containers/bundle/application/" in lowered or "/staged_system_apps/" in lowered:
        score -= 6
    if lowered.endswith("info.plist") and "/containers/bundle/application/" in lowered:
        score += 2
    if "/data/data/" in lowered or "/user/0/" in lowered or "userdata" in lowered:
        score += 3
    if lowered.endswith((".db", ".sqlite", ".sqlite3", ".sqlitedb")):
        score += 1
    return score


def is_database_member(name: str) -> bool:
    lowered = name.lower()
    return any(lowered.endswith(ext) for ext in DB_EXTENSIONS) or lowered.endswith((".db-wal", ".db-shm", ".sqlite-wal", ".sqlite-shm"))


def copy_member(zip_file: zipfile.ZipFile, info: zipfile.ZipInfo, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    with zip_file.open(info) as source, destination.open("wb") as target:
        while chunk := source.read(1024 * 1024):
            target.write(chunk)


def stage_mobile_zip(zip_path: Path, output_dir: Path) -> dict[str, Any]:
    staged_root = output_dir / "staged_mobile_archive"
    staged_root.mkdir(parents=True, exist_ok=True)
    inventory: list[dict[str, Any]] = []
    selected: list[tuple[zipfile.ZipInfo, int]] = []
    selected_names: set[str] = set()
    plist_selected: list[zipfile.ZipInfo] = []
    errors: list[dict[str, str]] = []
    compressed_size = 0
    uncompressed_size = 0
    database_candidates = 0
    plist_candidates = 0
    duplicate_names = 0

    with zipfile.ZipFile(zip_path) as archive:
        infos = archive.infolist()
        by_name: dict[str, zipfile.ZipInfo] = {}
        seen_names: set[str] = set()
        for info in infos:
            if info.filename in seen_names:
                duplicate_names += 1
            seen_names.add(info.filename)
            by_name.setdefault(info.filename, info)
            compressed_size += int(info.compress_size or 0)
            uncompressed_size += int(info.file_size or 0)
        for position, info in enumerate(infos[:MAX_INVENTORY_ROWS]):
            name = info.filename
            lowered = name.lower()
            suffix = Path(lowered).suffix
            is_dir = name.endswith("/")
            category = "directory" if is_dir else "other"
            if not is_dir:
                base_name = lowered[:-4] if lowered.endswith(("-wal", "-shm")) else lowered
                if any(base_name.endswith(ext) for ext in DB_EXTENSIONS):
                    category = "sqlite_pair" if lowered.endswith(("-wal", "-shm")) else "sqlite"
                    database_candidates += 1
                elif suffix in {".plist", ".mobileconfig", ".entitlements"}:
                    category = "plist"
                    plist_candidates += 1
                elif lowered.endswith((".log", ".txt", ".json", ".xml", ".csv")):
                    category = "text_data"
                elif lowered.endswith((".jpg", ".jpeg", ".png", ".heic", ".mp4", ".mov")):
                    category = "media"
            inventory.append({
                "path": name,
                "position": position,
                "category": category,
                "extension": suffix.lstrip("."),
                "size_bytes": int(info.file_size or 0),
                "compressed_size_bytes": int(info.compress_size or 0),
                "modified": "%04d-%02d-%02d %02d:%02d:%02d" % info.date_time,
                "crc32": f"{int(info.CRC or 0):08x}",
            })
            if not is_dir and category == "sqlite":
                score = path_score(name)
                member_limit = MAX_HIGH_VALUE_MEMBER_BYTES if score >= 4 else MAX_MEMBER_BYTES
                if int(info.file_size or 0) <= member_limit:
                    selected.append((info, score))
                    selected_names.add(name)
            elif not is_dir and category == "plist" and int(info.file_size or 0) <= 20 * 1024 * 1024:
                plist_selected.append(info)

        selected.sort(key=lambda item: (-item[1], item[0].filename))
        selected = selected[:MAX_DATABASES]
        high_score_selected = sum(1 for _, score in selected if score >= 4)
        plist_selected.sort(key=lambda info: (-path_score(info.filename), info.filename))
        plist_selected = plist_selected[:MAX_PLISTS]

        staged_bytes = 0
        staged_databases = 0
        for info, score in selected:
            if staged_bytes + int(info.file_size or 0) > MAX_STAGED_BYTES:
                break
            target = staged_root / safe_member_path(info.filename)
            if target.exists():
                digest = hashlib.sha1(info.filename.encode("utf-8", "replace")).hexdigest()[:8]
                target = target.with_name(target.name + "~" + digest)
            try:
                copy_member(archive, info, target)
                staged_bytes += int(info.file_size or 0)
                staged_databases += 1
            except (OSError, zipfile.BadZipFile, RuntimeError, NotImplementedError) as exc:
                errors.append({"path": info.filename, "error": f"sqlite stage failed: {exc}"[:300]})
                continue
            for suffix in ("-wal", "-shm"):
                pair = by_name.get(info.filename + suffix)
                if pair is None or int(pair.file_size or 0) > MAX_WAL_BYTES or staged_bytes + int(pair.file_size or 0) > MAX_STAGED_BYTES:
                    continue
                pair_target = Path(str(target) + suffix)
                try:
                    copy_member(archive, pair, pair_target)
                    staged_bytes += int(pair.file_size or 0)
                except (OSError, zipfile.BadZipFile, RuntimeError, NotImplementedError) as exc:
                    errors.append({"path": pair.filename, "error": f"sqlite pair stage failed: {exc}"[:300]})

        plist_bytes = 0
        staged_plists = 0
        for info in plist_selected:
            size = int(info.file_size or 0)
            if plist_bytes + size > MAX_PLIST_TOTAL_BYTES:
                break
            target = staged_root / safe_member_path(info.filename)
            if target.exists():
                digest = hashlib.sha1(("plist:" + info.filename).encode("utf-8", "replace")).hexdigest()[:8]
                target = target.with_name(target.name + "~" + digest)
            try:
                copy_member(archive, info, target)
                plist_bytes += size
                staged_plists += 1
            except (OSError, zipfile.BadZipFile, RuntimeError, NotImplementedError) as exc:
                errors.append({"path": info.filename, "error": f"plist stage failed: {exc}"[:300]})

    inventory_path = output_dir / "mobile_zip_inventory.jsonl"
    write_jsonl(inventory_path, inventory)
    summary = {
        "status": "completed",
        "zip_entries": len(inventory),
        "inventory_rows": len(inventory),
        "zip_compressed_member_bytes": compressed_size,
        "zip_uncompressed_member_bytes": uncompressed_size,
        "duplicate_member_names": duplicate_names,
        "database_candidates": database_candidates,
        "staged_databases": staged_databases,
        "high_value_staged_databases": high_score_selected,
        "staged_database_bytes": staged_bytes,
        "plist_candidates": plist_candidates,
        "staged_plists": staged_plists,
        "staged_plist_bytes": plist_bytes,
        "errors": len(errors),
        "staged_root": str(staged_root),
    }
    (output_dir / "mobile_zip_stage_summary.json").write_text(json.dumps({**summary, "error_rows": errors[:100]}, ensure_ascii=False, indent=2), encoding="utf-8")
    return summary


def insert_artifacts(conn, case_id: int, evidence_id: int, job_id: int, output_dir: Path, specs: list[tuple[str, str, str, str]]) -> tuple[list[dict[str, Any]], int]:
    artifacts = []
    total_rows = 0
    for filename, artifact_type, parser, name in specs:
        table_path = output_dir / filename
        if not table_path.exists():
            continue
        with table_path.open("r", encoding="utf-8", errors="replace") as handle:
            row_count = sum(1 for line in handle if line.strip())
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (case_id, evidence_id, job_id, artifact_type, parser, name, row_count, str(table_path), utc_now(), json.dumps({"source_table": str(table_path)}, ensure_ascii=False)),
        )
        artifacts.append({"artifact_id": int(cur.lastrowid), "name": name, "row_count": row_count})
        total_rows += row_count
    conn.commit()
    return artifacts, total_rows


def run_mobile_zip_scan(case_path: str, evidence_id: int, timeout: int = 1800, platform_label: str = "Mobile") -> dict[str, Any]:
    del timeout
    started = time.monotonic()
    evidence = get_evidence(case_path, evidence_id)
    evidence_path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "mobile:zip_surface_scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=10, message="索引大型手机压缩包文件清单")
    try:
        stage_summary = stage_mobile_zip(evidence_path, output_dir)
        update_job(conn, job_id, status="running", progress=45, message="解析暂存 SQLite/plist 高价值数据")
        staged_root = Path(stage_summary["staged_root"])
        db_summary = scan_mobile_root(staged_root, output_dir)
        update_job(conn, job_id, status="running", progress=75, message="解析 plist 与写入结构化结果")
        plist_summary = scan_plist_root(staged_root, output_dir, max_files=MAX_PLISTS)
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="手机压缩包浅层扫描失败", error=str(exc)[-2000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-2000:]}
    specs = [
        ("mobile_zip_inventory.jsonl", "mobile_zip_inventory", "archive-surface-scan", f"{platform_label} Archive File Inventory"),
        ("mobile_db_tables.jsonl", "mobile_db_tables", "archive-surface-scan", f"{platform_label} Database Tables"),
        ("mobile_app_records.jsonl", "mobile_app_records", "archive-surface-scan", f"{platform_label} Application Records"),
        ("mobile_carved_text.jsonl", "mobile_carved_text", "archive-surface-scan", f"{platform_label} Carved Compressed Text"),
        ("mobile_app_specialized.jsonl", "mobile_app_specialized", "archive-surface-scan", f"{platform_label} Application Specialized Records"),
        ("plist_entries.jsonl", "plist_entries", "archive-surface-scan", f"{platform_label} Archive Plist Entries"),
        ("plist_files.jsonl", "plist_files", "archive-surface-scan", f"{platform_label} Archive Plist Files"),
    ]
    artifacts, total_rows = insert_artifacts(conn, case_id, evidence_id, job_id, output_dir, specs)
    summary = {
        **stage_summary,
        "database_scan": db_summary,
        "plist_scan": plist_summary,
        "elapsed_seconds": round(time.monotonic() - started, 3),
    }
    result = {"output_dir": str(output_dir), "summary": summary, "artifact_count": len(artifacts), "total_rows": total_rows, "artifacts": artifacts}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{stage_summary.get('zip_entries', 0)} 个归档成员，{total_rows} 行", result=result)
    audit(conn, "mobile.zip_surface_scan", {"job_id": job_id, "rows": total_rows, "entries": stage_summary.get("zip_entries", 0)})
    return {"job_id": job_id, "status": "completed", **result}

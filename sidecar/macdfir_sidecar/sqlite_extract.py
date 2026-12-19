from __future__ import annotations

import base64
import hashlib
import json
import re
import sqlite3
import string
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job
from .mobile_apps import carve_sqlite_btree_records
from .sqlite_media_extract import extract_sqlite_embedded_media
from .sqlite_wal_forensics import analyze_sqlite_wal_if_present, stage_sqlite_with_wal


def json_value(value: Any) -> Any:
    if isinstance(value, bytes):
        try:
            return value.decode("utf-8")
        except UnicodeDecodeError:
            return {"type": "bytes", "hex": value.hex(), "length": len(value)}
    return value


def integer_ip_text(value: int) -> str:
    if not 0 <= int(value) <= 0xFFFFFFFF:
        return ""
    number = int(value)
    return ".".join(str((number >> shift) & 0xFF) for shift in (24, 16, 8, 0))


def quote_identifier(value: str) -> str:
    return '"' + value.replace('"', '""') + '"'



FLAG_TEXT_RE = re.compile(r"[\w]{2,32}\{[^\s{}]{4,160}\}")
PRINTABLE_BYTES = set(bytes(string.printable, "ascii"))


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    return sum(byte in PRINTABLE_BYTES for byte in data) / len(data)


def xor_repeating(data: bytes, key: bytes) -> bytes:
    if not key:
        return b""
    return bytes(value ^ key[index % len(key)] for index, value in enumerate(data))


def sqlite_obfuscation_keys(db_path: Path) -> list[tuple[bytes, str]]:
    keys: list[tuple[bytes, str]] = []
    seen = set()

    def add(value: str, source: str) -> None:
        value = value.strip().strip("'\"`")
        if not (2 <= len(value) <= 120):
            return
        raw = value.encode("utf-8", "ignore")
        if raw and raw not in seen:
            seen.add(raw)
            keys.append((raw, source))

    # Neighboring mobile app config files often document the exact obfuscation
    # key, as in shared-preferences XML. These files are evidence clues, not
    # product secrets.
    parents = []
    for parent in [db_path.parent, db_path.parent.parent]:
        if parent not in parents:
            parents.append(parent)
    clue_files = []
    for parent in parents:
        try:
            for child in sorted(parent.iterdir()):
                if len(clue_files) >= 40:
                    break
                if child.is_file() and child.suffix.lower() in {".xml", ".json", ".txt", ".md", ".properties", ".config"} and child.stat().st_size <= 1024 * 1024:
                    clue_files.append(child)
        except OSError:
            continue
    for clue in clue_files:
        try:
            text = clue.read_text(encoding="utf-8", errors="replace")[:500000]
        except OSError:
            continue
        for match in re.finditer(r"<string\s+name=[\"'][^\"']*(?:key|xor|obfuscat|secret)[^\"']*[\"']>([^<]{2,120})</string>", text, re.I):
            add(match.group(1), str(clue))
        for match in re.finditer(r"(?:xor|obfuscation|encryption|secret)?[_ -]?key\s*(?:is|:|=)\s*[\"']?([A-Za-z0-9_@#%+=.,!?/-]{2,120})", text, re.I):
            add(match.group(1), str(clue))
    return keys[:24]


def scan_sqlite_raw_hex_records(db_path: Path, max_rows: int = 200) -> list[dict[str, Any]]:
    try:
        data = db_path.read_bytes()
    except OSError:
        return []
    keys = sqlite_obfuscation_keys(db_path)
    rows: list[dict[str, Any]] = []
    seen_hex = set()
    for match in re.finditer(rb"(?<![0-9a-fA-F])([0-9a-fA-F]{20,2000})(?![0-9a-fA-F])", data):
        token = match.group(1)
        if len(token) % 2 or token in seen_hex:
            continue
        seen_hex.add(token)
        try:
            raw = bytes.fromhex(token.decode("ascii"))
        except ValueError:
            continue
        candidates = []
        direct_flags = FLAG_TEXT_RE.findall(raw.decode("utf-8", "ignore"))
        if direct_flags:
            candidates.append({"method": "hex-decode", "text": raw.decode("utf-8", "replace")[:4000], "flags": direct_flags})
        # Single-byte XOR is cheap and catches simple app obfuscation even when
        # no config file survives.
        for byte in range(1, 256):
            decoded = bytes(value ^ byte for value in raw)
            score = printable_ratio(decoded)
            flags = FLAG_TEXT_RE.findall(decoded.decode("utf-8", "ignore"))
            if flags or (len(decoded) >= 12 and score >= 0.96):
                candidates.append({"method": "single-byte-xor", "score": round(score, 4), "text": decoded.decode("utf-8", "replace")[:4000], "flags": flags})
        for key, source in keys:
            decoded = xor_repeating(raw, key)
            score = printable_ratio(decoded)
            flags = FLAG_TEXT_RE.findall(decoded.decode("utf-8", "ignore"))
            if flags or (len(decoded) >= 12 and score >= 0.9):
                candidates.append({"method": "repeating-xor-key", "key_length": len(key), "key_source": source, "score": round(score, 4), "text": decoded.decode("utf-8", "replace")[:4000], "flags": flags})
        if candidates:
            candidates.sort(key=lambda row: (bool(row.get("flags")), row.get("score", 1)), reverse=True)
            rows.append({"kind": "sqlite_raw_hex_blob", "offset": match.start(), "hex_length": len(token), "decoded_size": len(raw), "candidates": candidates[:8]})
        if len(rows) >= max_rows:
            break
    return rows

def extract_sqlite_database(case_path: str, evidence_id: int, max_rows_per_table: int = 100000) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    db_path = Path(evidence["path"])
    if not db_path.is_file():
        raise ValueError("SQLite 提取需要文件证据")
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "sqlite:extract", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=10, message="枚举 SQLite 表结构")
    staged_db, staged_copies = stage_sqlite_with_wal(db_path, output_dir)
    wal_summary = analyze_sqlite_wal_if_present(db_path, output_dir)

    artifacts = []
    total_rows = 0
    errors = []
    try:
        source = sqlite3.connect(str(staged_db))
        source.row_factory = sqlite3.Row
        table_rows = source.execute(
            "SELECT name,sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).fetchall()
        for table_index, table in enumerate(table_rows):
            table_name = str(table["name"])
            safe_name = "".join(char if char.isalnum() or char in "._-" else "_" for char in table_name)[:120] or "table"
            output_path = output_dir / f"sqlite_{safe_name}.jsonl"
            row_count = 0
            columns: list[str] = []
            try:
                cursor = source.execute(f"SELECT * FROM {quote_identifier(table_name)} LIMIT ?", (int(max_rows_per_table),))
                columns = [item[0] for item in cursor.description or []]
                with output_path.open("w", encoding="utf-8") as handle:
                    for row in cursor:
                        value = {columns[index]: json_value(row[index]) for index in range(len(columns))}
                        semantic_values = {}
                        for column_index, column in enumerate(columns):
                            raw = row[column_index]
                            lowered_column = column.lower()
                            if isinstance(raw, int) and (lowered_column == "ip" or lowered_column.endswith("_ip") or "ipaddr" in lowered_column or "ip_int" in lowered_column):
                                dotted = integer_ip_text(raw)
                                if dotted:
                                    semantic_values[f"{column}_inet_ntoa"] = dotted
                        value.update(semantic_values)
                        handle.write(json.dumps(value, ensure_ascii=False, default=str) + "\n")
                        row_count += 1
            except sqlite3.Error as exc:
                errors.append({"table": table_name, "error": str(exc)})
                continue
            cur = conn.execute(
                """
                INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
                VALUES(?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    case_id,
                    evidence_id,
                    job_id,
                    "database_analysis",
                    "sqlite",
                    f"sqlite_{table_name}",
                    row_count,
                    str(output_path),
                    utc_now(),
                    json.dumps({"table": table_name, "columns": columns, "schema": table["sql"] or ""}, ensure_ascii=False),
                ),
            )
            artifacts.append({"artifact_id": int(cur.lastrowid), "name": f"sqlite_{table_name}", "row_count": row_count, "columns": columns})
            total_rows += row_count
            progress = 10 + int(((table_index + 1) / max(1, len(table_rows))) * 80)
            update_job(conn, job_id, status="running", progress=progress, message=f"已提取 {table_name}")
        source.close()
    except sqlite3.Error as exc:
        update_job(conn, job_id, status="failed", progress=100, message="SQLite 打开失败", error=str(exc))
        return {"job_id": job_id, "status": "failed", "error": str(exc)}
    raw_rows = scan_sqlite_raw_hex_records(db_path)
    raw_path = output_dir / "sqlite_raw_deleted_hex.jsonl"
    with raw_path.open("w", encoding="utf-8") as handle:
        for row in raw_rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    cur = conn.execute(
        """
        INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
        VALUES(?,?,?,?,?,?,?,?,?,?)
        """,
        (case_id, evidence_id, job_id, "sqlite_raw_deleted_hex", "sqlite-raw-hex", "SQLite Raw/Deleted Hex Records", len(raw_rows), str(raw_path), utc_now(), json.dumps({"candidates": len(raw_rows)}, ensure_ascii=False)),
    )
    artifacts.append({"artifact_id": int(cur.lastrowid), "name": "sqlite_raw_deleted_hex", "row_count": len(raw_rows), "columns": []})
    btree_rows = carve_sqlite_btree_records(db_path, db_path.name, max_records=500)
    btree_path = output_dir / "sqlite_btree_record_candidates.jsonl"
    with btree_path.open("w", encoding="utf-8") as handle:
        for row in btree_rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
    cur = conn.execute(
        """
        INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
        VALUES(?,?,?,?,?,?,?,?,?,?)
        """,
        (case_id, evidence_id, job_id, "sqlite_btree_records", "sqlite-btree-carver", "SQLite B-tree/Deleted Record Candidates", len(btree_rows), str(btree_path), utc_now(), json.dumps({"candidates": len(btree_rows), "manual_next_step": "Review recovery_method=unallocated-scan rows first; page/cell_offset/rowid/values are preserved for validation against schema and WAL state."}, ensure_ascii=False)),
    )
    artifacts.append({"artifact_id": int(cur.lastrowid), "name": "sqlite_btree_record_candidates", "row_count": len(btree_rows), "columns": []})
    embedded_rows, embedded_error = extract_sqlite_embedded_media(db_path, output_dir, db_path.name)
    embedded_path = output_dir / "sqlite_embedded_media.jsonl"
    with embedded_path.open("w", encoding="utf-8") as handle:
        for row in embedded_rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
    cur = conn.execute(
        """
        INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
        VALUES(?,?,?,?,?,?,?,?,?,?)
        """,
        (case_id, evidence_id, job_id, "sqlite_embedded_media", "sqlite-embedded-media", "SQLite Embedded Media/Payloads", len(embedded_rows), str(embedded_path), utc_now(), json.dumps({"error": embedded_error, "manual_next_step": "Exported payloads live under sqlite_media_exports with table/rowid/column provenance."}, ensure_ascii=False)),
    )
    artifacts.append({"artifact_id": int(cur.lastrowid), "name": "sqlite_embedded_media", "row_count": len(embedded_rows), "columns": []})
    if wal_summary and wal_summary.get("status") == "completed":
        wal_dir = output_dir / "sqlite_wal_forensics"
        wal_frames_path = wal_dir / "sqlite_wal_frames.jsonl"
        wal_commits_path = wal_dir / "sqlite_wal_commits.jsonl"
        wal_frame_count = sum(1 for line in wal_frames_path.open(encoding="utf-8")) if wal_frames_path.exists() else 0
        wal_commit_rows = sum(1 for line in wal_commits_path.open(encoding="utf-8")) if wal_commits_path.exists() else 0
        cur = conn.execute(
            "INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (case_id, evidence_id, job_id, "sqlite_wal_frames", "sqlite-wal-forensics", "SQLite WAL Frame Forensics", wal_frame_count, str(wal_frames_path), utc_now(), json.dumps({"commits": wal_summary.get("commits", 0), "salt_mismatch_frames": wal_summary.get("wal_header", {}).get("salt_mismatch_frames", 0), "checksum_mismatch_frames": wal_summary.get("wal_header", {}).get("checksum_mismatch_frames", 0)}, ensure_ascii=False)),
        )
        artifacts.append({"artifact_id": int(cur.lastrowid), "name": "sqlite_wal_frames", "row_count": wal_frame_count, "columns": []})
        cur = conn.execute(
            "INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (case_id, evidence_id, job_id, "sqlite_wal_snapshots", "sqlite-wal-forensics", "SQLite WAL Commit Snapshots", wal_commit_rows, str(wal_commits_path), utc_now(), json.dumps({"snapshots_exported": wal_summary.get("snapshots_exported", 0), "manual_next_step": "Open only copied snapshots under wal_snapshots; never open original DB/WAL directly because sqlite may checkpoint evidence."}, ensure_ascii=False)),
        )
        artifacts.append({"artifact_id": int(cur.lastrowid), "name": "sqlite_wal_commit_snapshots", "row_count": wal_commit_rows, "columns": []})
        conn.execute(
            "INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (case_id, evidence_id, job_id, "analyst_handoff", "sqlite-wal-forensics", "SQLite WAL Analyst Handoff", 1, str(wal_dir / "sqlite_wal_analyst_handoff.md"), utc_now(), "{}"),
        )
    conn.commit()
    result = {
        "table_count": len(table_rows) if "table_rows" in locals() else 0,
        "artifact_count": len(artifacts),
        "total_rows": total_rows,
        "artifacts": artifacts,
        "errors": errors + ([{"table": "embedded-media", "error": embedded_error}] if embedded_error else []),
        "output_dir": str(output_dir),
        "staged_sqlite_copy": str(staged_db),
        "staged_wal_copy": staged_copies.get("wal", ""),
        "wal_forensics": {key: wal_summary.get(key) for key in ("status", "frames", "commits", "snapshots_exported", "image_size_cap_hit")} if wal_summary else None,
    }
    status = "completed" if artifacts or not errors else "failed"
    update_job(
        conn,
        job_id,
        status=status,
        progress=100,
        message=f"完成，{result['table_count']} 张表，{total_rows} 行",
        result=result,
        error=json.dumps(errors, ensure_ascii=False) if errors else None,
    )
    audit(conn, "sqlite.extract", {"job_id": job_id, "tables": result["table_count"], "rows": total_rows})
    return {"job_id": job_id, "status": status, **result}

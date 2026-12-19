from __future__ import annotations

import base64
import hashlib
import json
import shutil
import sqlite3
import struct
from pathlib import Path
from typing import Any

WAL_MAGIC = {0x377F0682: "little", 0x377F0683: "big"}


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def be32(data: bytes, offset: int) -> int:
    return struct.unpack_from(">I", data, offset)[0]


def wal_checksum(data: bytes, s1: int = 0, s2: int = 0, endianness: str = "little") -> tuple[int, int]:
    byteorder = "little" if endianness == "little" else "big"
    for offset in range(0, len(data) - 7, 8):
        x1 = int.from_bytes(data[offset:offset + 4], byteorder)
        x2 = int.from_bytes(data[offset + 4:offset + 8], byteorder)
        s1 = (s1 + x1 + s2) & 0xFFFFFFFF
        s2 = (s2 + x2 + s1) & 0xFFFFFFFF
    return s1, s2


def parse_wal_frames(wal_path: Path, max_frames: int = 200000) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    data = wal_path.read_bytes()
    if len(data) < 32:
        return {"error": "truncated WAL header"}, []
    magic = be32(data, 0)
    endianness = WAL_MAGIC.get(magic)
    if not endianness:
        return {"error": f"unsupported WAL magic {magic:x}"}, []
    page_size = be32(data, 8)
    if page_size == 1:
        page_size = 65536
    if page_size < 512 or page_size > 65536 or page_size & (page_size - 1):
        return {"error": f"invalid WAL page size {page_size}"}, []
    header = {
        "wal_file": str(wal_path),
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "magic": hex(magic),
        "checksum_endianness": endianness,
        "format_version": be32(data, 4),
        "page_size": page_size,
        "checkpoint_sequence": be32(data, 12),
        "salt1": be32(data, 16),
        "salt2": be32(data, 20),
        "header_checksum_stored": [be32(data, 24), be32(data, 28)],
    }
    header["header_checksum_calculated"] = list(wal_checksum(data[:24], endianness=endianness))
    header["header_checksum_match"] = header["header_checksum_stored"] == header["header_checksum_calculated"]
    frame_size = 24 + page_size
    rows: list[dict[str, Any]] = []
    checksum1, checksum2 = header["header_checksum_calculated"]
    offset = 32
    frame_index = 0
    while offset + frame_size <= len(data) and frame_index < max_frames:
        frame_index += 1
        frame_header = data[offset:offset + 24]
        page = data[offset + 24:offset + frame_size]
        pgno, commit_size, salt1, salt2, stored1, stored2 = struct.unpack(">IIIIII", frame_header)
        checksum1, checksum2 = wal_checksum(frame_header[:8] + page, checksum1, checksum2, endianness)
        rows.append({
            "kind": "sqlite_wal_frame",
            "frame_index": frame_index,
            "offset": offset,
            "page_number": pgno,
            "commit_database_pages": commit_size,
            "is_commit": bool(commit_size),
            "salt_match": salt1 == header["salt1"] and salt2 == header["salt2"],
            "checksum_stored": [stored1, stored2],
            "checksum_calculated": [checksum1, checksum2],
            "checksum_match": [stored1, stored2] == [checksum1, checksum2],
            "page_sha256": hashlib.sha256(page).hexdigest(),
        })
        offset += frame_size
    header["frames"] = len(rows)
    header["commit_frames"] = sum(1 for row in rows if row["is_commit"])
    header["trailing_bytes"] = len(data) - offset
    header["salt_mismatch_frames"] = sum(1 for row in rows if not row["salt_match"])
    header["checksum_mismatch_frames"] = sum(1 for row in rows if not row["checksum_match"])
    return header, rows


def sqlite_json_value(value: Any) -> Any:
    if isinstance(value, bytes):
        try:
            return value.decode("utf-8")
        except UnicodeDecodeError:
            return {"type": "bytes", "base64": base64.b64encode(value).decode("ascii"), "length": len(value)}
    return value


def export_snapshot_rows(conn: sqlite3.Connection, snapshot_path: Path, commit_number: int, export_dir: Path, max_tables: int = 30, max_rows_per_table: int = 300) -> list[dict[str, Any]]:
    exports: list[dict[str, Any]] = []
    export_dir.mkdir(parents=True, exist_ok=True)
    try:
        table_names = [row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name LIMIT ?", (max_tables,))]
    except sqlite3.Error:
        return exports
    for table_name in table_names:
        safe_table = "".join(char if char.isalnum() or char in "._-" else "_" for char in str(table_name))[:80] or "table"
        target = export_dir / f"commit_{commit_number:05d}_{safe_table}.jsonl"
        try:
            cursor = conn.execute('SELECT * FROM "' + str(table_name).replace('"', '""') + '" LIMIT ?', (max_rows_per_table,))
            columns = [item[0] for item in cursor.description or []]
            count = 0
            with target.open("w", encoding="utf-8") as handle:
                for row in cursor:
                    handle.write(json.dumps({"snapshot_commit": commit_number, "table": table_name, "values": {columns[index]: sqlite_json_value(row[index]) for index in range(len(columns))}}, ensure_ascii=False, default=str) + "\n")
                    count += 1
            exports.append({"table": table_name, "path": str(target), "rows_exported": count, "columns": columns})
        except sqlite3.Error:
            continue
        if len(exports) >= max_tables:
            break
    return exports


def snapshot_table_summary(path: Path, max_tables: int = 80, export_dir: Path | None = None, commit_number: int = 0) -> dict[str, Any]:
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        tables = []
        for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name LIMIT ?", (max_tables,)):
            try:
                count = conn.execute('SELECT count(*) FROM "' + str(name).replace('"', '""') + '"').fetchone()[0]
            except sqlite3.Error:
                count = None
            tables.append({"table": name, "rows": count})
        try:
            integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
        except sqlite3.Error as exc:
            integrity = f"error:{exc}"
        row_exports = export_snapshot_rows(conn, path, commit_number, export_dir) if export_dir is not None else []
        conn.close()
        return {"tables": tables, "integrity_check": integrity, "row_exports": row_exports}
    except sqlite3.Error as exc:
        return {"open_error": str(exc), "tables": [], "row_exports": []}


def selected_commit_indexes(commit_positions: list[int], limit: int) -> set[int]:
    if len(commit_positions) <= limit:
        return set(commit_positions)
    limit = max(4, limit)
    selected = set(commit_positions[: max(2, limit // 4)] + commit_positions[-max(2, limit // 2):])
    remaining = limit - len(selected)
    if remaining > 0:
        middle = [item for item in commit_positions if item not in selected]
        if middle:
            step = max(1, len(middle) // remaining)
            selected.update(middle[::step][:remaining])
    return selected


def reconstruct_wal_snapshots(db_path: Path, wal_path: Path, output_dir: Path, max_snapshots: int = 24, max_image_bytes: int = 512 * 1024 * 1024) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    header, frames = parse_wal_frames(wal_path)
    rows: list[dict[str, Any]] = []
    if header.get("error"):
        return {"status": "failed", "error": header["error"], "frames": 0, "commits": 0}
    base = db_path.read_bytes()
    page_size = int(header["page_size"])
    total_commits = sum(1 for row in frames if row["is_commit"])
    commit_positions = list(range(1, total_commits + 1))
    exported_commits = selected_commit_indexes(commit_positions, max_snapshots)
    image = bytearray(base)
    commit_number = 0
    image_too_large = False
    valid_frame_count = 0
    wal_data = wal_path.read_bytes()
    for frame_index, frame in enumerate(frames):
        row: dict[str, Any] = {
            "kind": "sqlite_wal_commit",
            "frame_index": frame["frame_index"],
            "offset": frame["offset"],
            "salt_match": frame["salt_match"],
            "checksum_match": frame["checksum_match"],
            "exported_snapshot": False,
        }
        if not frame["salt_match"]:
            row["status"] = "stale-salt-preserved-not-applied"
            rows.append(row)
            continue
        valid_frame_count += 1
        start = (int(frame["page_number"]) - 1) * page_size
        end = start + page_size
        if end > max_image_bytes:
            image_too_large = True
            row["status"] = "skipped-image-size-cap"
            rows.append(row)
            continue
        if len(image) < end:
            image.extend(b"\x00" * (end - len(image)))
        page_start = int(frame["offset"]) + 24
        image[start:end] = wal_data[page_start:page_start + page_size]
        if not frame["is_commit"]:
            continue
        commit_number += 1
        database_bytes = int(frame["commit_database_pages"]) * page_size
        row.update({"commit_number": commit_number, "database_bytes": database_bytes, "database_pages": frame["commit_database_pages"]})
        if commit_number in exported_commits and len(image) <= max_image_bytes:
            snapshot_name = f"wal_snapshot_commit_{commit_number:05d}_frame_{frame['frame_index']:05d}.sqlite"
            snapshot_path = output_dir / "wal_snapshots" / snapshot_name
            snapshot_path.parent.mkdir(parents=True, exist_ok=True)
            snapshot_path.write_bytes(bytes(image[:database_bytes]))
            summary = snapshot_table_summary(snapshot_path, export_dir=output_dir / "wal_snapshot_rows", commit_number=commit_number)
            row.update({
                "exported_snapshot": True,
                "snapshot_path": str(snapshot_path),
                "snapshot_sha256": hashlib.sha256(snapshot_path.read_bytes()).hexdigest(),
                "tables": summary.get("tables", [])[:80],
                "row_exports": summary.get("row_exports", [])[:80],
                "integrity_check": summary.get("integrity_check", ""),
                "open_error": summary.get("open_error", ""),
                "manual_next_step": "This is a forensic reconstruction made by overlaying WAL page images through exactly one commit frame onto a copy of the base database. Query this copied snapshot, never the original evidence pair; later deletes/overwrites may still exist inside this historical state.",
            })
        else:
            row["status"] = "commit-indexed-not-exported-cap"
        rows.append(row)
    manifest = {
        "database": str(db_path),
        "wal": str(wal_path),
        "base_database_sha256": hashlib.sha256(base).hexdigest(),
        "base_database_size": len(base),
        "wal_header": header,
        "valid_salt_frames_applied": valid_frame_count,
        "frames": header.get("frames", 0),
        "commits": commit_number,
        "snapshots_exported": sum(1 for row in rows if row.get("exported_snapshot")),
        "image_size_cap_hit": image_too_large,
        "manual_next_step": "Rows preserve frame index/offset/page/checksum/salt status. Snapshot selection is capped; use frame rows to reconstruct an omitted commit exactly if needed. Stale-salt or checksum-mismatch frames are forensic candidates, not trusted current commits.",
    }
    write_jsonl(output_dir / "sqlite_wal_frames.jsonl", frames)
    write_jsonl(output_dir / "sqlite_wal_commits.jsonl", rows)
    (output_dir / "sqlite_wal_manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    md = [
        "# SQLite WAL forensic handoff",
        "",
        f"- database: `{db_path}`",
        f"- WAL: `{wal_path}`",
        f"- frames: `{header.get('frames', 0)}`, commits: `{commit_number}`, exported snapshots: `{manifest['snapshots_exported']}`",
        f"- salt mismatches: `{header.get('salt_mismatch_frames', 0)}`, checksum mismatches: `{header.get('checksum_mismatch_frames', 0)}`",
        "",
        "Open files in `wal_snapshots/` copies only. Capped table-row JSONL exports are in `wal_snapshot_rows/` so historical inserted/deleted values can be compared without opening evidence. Never open the original database in sqlite3 because doing so may checkpoint/destroy the WAL. Commit rows contain exact frame offsets and salts for manual reconstruction.",
    ]
    (output_dir / "sqlite_wal_analyst_handoff.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    return {"status": "completed", **manifest, "commit_rows": len(rows)}


def stage_sqlite_with_wal(db_path: Path, output_dir: Path) -> tuple[Path, dict[str, Any]]:
    """Copy a SQLite db/wal/shm evidence triple before sqlite3 can checkpoint it."""
    staging = output_dir / "sqlite_live_staging"
    staging.mkdir(parents=True, exist_ok=True)
    staged_db = staging / db_path.name
    shutil.copy2(db_path, staged_db)
    copied = {"database": str(staged_db)}
    for suffix in ("-wal", "-shm"):
        source = Path(str(db_path) + suffix)
        if source.exists():
            target = Path(str(staged_db) + suffix)
            shutil.copy2(source, target)
            copied[suffix.lstrip("-")] = str(target)
    return staged_db, copied


def analyze_sqlite_wal_if_present(db_path: Path, output_dir: Path) -> dict[str, Any] | None:
    wal_path = Path(str(db_path) + "-wal")
    if not db_path.is_file() or not wal_path.is_file() or wal_path.stat().st_size < 32:
        return None
    wal_output = output_dir / "sqlite_wal_forensics"
    return reconstruct_wal_snapshots(db_path, wal_path, wal_output)

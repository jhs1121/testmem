from __future__ import annotations

import hashlib
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def unix_text(value: Any) -> str:
    try:
        number = int(value or 0)
    except Exception:
        return ""
    if number > 10_000_000_000:
        number //= 1000
    if not 946684800 <= number <= 4102444800:
        return ""
    return datetime.fromtimestamp(number, tz=timezone.utc).isoformat()


def qi(value: str) -> str:
    return '"' + value.replace('"', '""') + '"'


def columns(conn: sqlite3.Connection, table: str) -> list[str]:
    try:
        return [str(row[1]) for row in conn.execute(f"PRAGMA table_info({qi(table)})")]
    except Exception:
        return []


def first_column(cols: list[str], names: list[str]) -> str:
    lower = {item.lower(): item for item in cols}
    for name in names:
        if name.lower() in lower:
            return lower[name.lower()]
    return ""


def safe_text(value: Any, limit: int = 3000) -> str:
    if isinstance(value, bytes):
        try:
            text = value.decode("utf-8")
        except Exception:
            return ""
        printable = sum(1 for char in text if char.isprintable() or char in "\r\n\t")
        if printable < max(1, int(len(text) * 0.9)):
            return ""
        return text[:limit]
    return str(value or "")[:limit]


def export_blob(value: bytes, output_dir: Path, source: str, table: str, index: int) -> tuple[str, str]:
    digest = hashlib.sha256(value).hexdigest()
    output_dir.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{source}_{table}_{index}")[:100]
    path = output_dir / f"{index:05d}_{safe}_{digest[:12]}.bin"
    if not path.exists():
        path.write_bytes(value)
    return str(path), digest


def parse_qq_sqlite_database(path: Path, source: str, output_dir: Path, max_rows: int = 1000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
    except Exception:
        return rows
    try:
        tables = [str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        for table in tables:
            cols = columns(conn, table)
            lower = table.lower()
            try:
                if lower.startswith("mr_friend") or lower in {"friend", "friends", "buddy_info"}:
                    uin_col = first_column(cols, ["uin", "frienduin", "qq", "uid"])
                    name_col = first_column(cols, ["name", "nickname", "nick"])
                    remark_col = first_column(cols, ["remark", "alias", "conremark"])
                    if not uin_col:
                        continue
                    for item in conn.execute(f"SELECT * FROM {qi(table)} LIMIT 3000"):
                        data = dict(item)
                        rows.append({
                            "record_type": "qq_contact",
                            "source_database": source,
                            "source_table": table,
                            "uin": safe_text(data.get(uin_col), 100),
                            "nickname": safe_text(data.get(name_col), 300),
                            "remark": safe_text(data.get(remark_col), 300),
                            "manual_next_step": "QQ contact row. Correlate uin with mr_msg/tb_c2cMsg table suffixes, QQfile_recv files and PC c2c_msg_table sender/receiver identifiers.",
                        })
                elif lower.startswith("mr_troop") and "msg" not in lower or lower in {"group_info", "troopinfo"}:
                    uin_col = first_column(cols, ["troopuin", "uin", "groupuin", "groupid"])
                    name_col = first_column(cols, ["troopname", "name", "groupname"])
                    if not uin_col:
                        continue
                    for item in conn.execute(f"SELECT * FROM {qi(table)} LIMIT 2000"):
                        data = dict(item)
                        rows.append({
                            "record_type": "qq_group",
                            "source_database": source,
                            "source_table": table,
                            "group_uin": safe_text(data.get(uin_col), 100),
                            "group_name": safe_text(data.get(name_col), 300),
                            "manual_next_step": "QQ group metadata. Correlate group_uin with mr_troop_msg/tb_groupMsg/group_msg_table identifiers.",
                        })
                elif lower.startswith(("mr_msg", "mr_troop_msg", "tb_c2cmsg", "tb_groupmsg")) or lower in {"c2c_msg_table", "group_msg_table"}:
                    data_col = first_column(cols, ["msgData", "msgdata", "content", "msg", "body"])
                    time_col = first_column(cols, ["time", "msgtime", "createtime", "timestamp"])
                    sender_col = first_column(cols, ["senderuin", "sender", "fromuin", "uin"])
                    type_col = first_column(cols, ["msgtype", "type"])
                    if not data_col:
                        continue
                    order = f" ORDER BY {qi(time_col)} DESC" if time_col else ""
                    exported = 0
                    for index, item in enumerate(conn.execute(f"SELECT * FROM {qi(table)}{order} LIMIT {max_rows}"), 1):
                        data = dict(item)
                        raw_value = data.get(data_col)
                        blob = raw_value if isinstance(raw_value, bytes) else str(raw_value or "").encode()
                        text = safe_text(raw_value)
                        row: dict[str, Any] = {
                            "record_type": "qq_message",
                            "source_database": source,
                            "source_table": table,
                            "row_index": index,
                            "timestamp": unix_text(data.get(time_col)),
                            "sender_uin": safe_text(data.get(sender_col), 100),
                            "message_type": safe_text(data.get(type_col), 100),
                            "content_text": text,
                            "message_semantics": ("withdrawal-notice-candidate" if safe_text(data.get(type_col), 100) == "10002" else "slowtable-fallback-candidate" if lower.startswith("slowtable") else ""),
                            "content_sha256": hashlib.sha256(blob).hexdigest() if blob else "",
                            "content_length": len(blob),
                            "encrypted_or_serialized": not bool(text),
                            "recall_or_fallback_hint": ("msgtype=10002 is documented in public mobile-forensics notes as a QQ withdrawal notice; original content may survive in slowtable/free pages or paired devices" if safe_text(data.get(type_col), 100) == "10002" else ""),
                            "manual_next_step": "QQ message row. Android mr_* msgData is often RC4/XOR encrypted with version-specific uin-derived keys; exported ciphertext preserves exact bytes for manual crypto continuation. Correlate table suffix/sender with contacts and group metadata.",
                        }
                        if blob and not text and exported < 200:
                            blob_path, digest = export_blob(blob, output_dir / "qq_ciphertext_exports", source, table, index)
                            row["ciphertext_export_path"] = blob_path
                            row["ciphertext_sha256"] = digest
                            row["ciphertext_hex_preview"] = blob[:256].hex()
                            exported += 1
                        rows.append(row)
            except Exception as exc:
                rows.append({"record_type": "qq_parse_error", "source_database": source, "source_table": table, "error": str(exc)[:300]})
    finally:
        conn.close()
    return rows


def is_qq_database(path: Path, relative: str) -> bool:
    lowered = relative.lower().replace("\\", "/")
    if any(token in lowered for token in ["mobileqq", "com.tencent.mobileqq", "com.tencent.tim", "tencent files", "nt_qq", "com.tencent.mqq"]):
        return True
    return bool(re.fullmatch(r"\d{5,12}\.db", path.name.lower())) or path.name.lower() in {"qq.db", "nt_msg.db", "msg2.0.db"}


def scan_qq_media_files(files: list[Path], root_path: Path, output_dir: Path|None = None, max_files: int = 1000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    count = 0
    root_is_file = root_path.is_file()
    interesting = ["qqfile_recv", "chatpic", "chatimg", "shortvideo", "thumbs", "mobileqq", "tencent files"]
    for path in files:
        if count >= max_files or not path.is_file():
            continue
        try:
            relative = path.name if root_is_file else path.relative_to(root_path).as_posix()
        except Exception:
            relative = path.name
        lowered = relative.lower().replace("\\", "/")
        if not any(token in lowered for token in interesting):
            continue
        if path.suffix.lower() in {".db", ".sqlite", ".xml", ".crc"}:
            continue
        try:
            stat = path.stat()
            if stat.st_size > 500 * 1024 * 1024:
                continue
            data = path.read_bytes()[:1024 * 1024]
        except OSError:
            continue
        count += 1
        row={
            "record_type": "qq_media_file",
            "source_file": relative,
            "size_bytes": stat.st_size,
            "mtime": unix_text(int(stat.st_mtime)),
            "sha256_prefix_1mb": hashlib.sha256(data).hexdigest(),
            "path_category": next((token for token in interesting if token in lowered), "qq"),
            "manual_next_step": "QQ media/file evidence row. Unencrypted QQfile_recv/chatpic/shortvideo bytes are copied into the controlled export directory when small enough; correlate filename, size and timestamp with semantic chat rows before attribution.",
        }
        if output_dir is not None and stat.st_size <= 100*1024*1024:
            try:
                full=path.read_bytes();export_root=output_dir/"qq_media_exports";export_root.mkdir(parents=True,exist_ok=True)
                digest=hashlib.sha256(full).hexdigest();safe=re.sub(r"[^A-Za-z0-9_.-]+","_",relative)[-140:]
                target=export_root/(digest[:16]+"_"+safe);target.write_bytes(full)
                row.update({"exported_path":str(target),"sha256":digest,"md5":hashlib.md5(full).hexdigest()})
            except OSError as exc:row["export_error"]=str(exc)[:160]
        rows.append(row)
    return rows

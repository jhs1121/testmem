from __future__ import annotations

import base64
import hashlib
import re
import sqlite3
from pathlib import Path
from typing import Any


def quote_identifier(value: str) -> str:
    return '"' + value.replace('"', '""') + '"'


MEDIA_MAGIC = [
    (b"\xff\xd8\xff", "jpg"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
    (b"RIFF", "riff"),
    (b"%PDF-", "pdf"),
    (b"PK\x03\x04", "zip"),
    (b"SQLite format 3\x00", "sqlite"),
]


def media_extension(data: bytes) -> str:
    if len(data) >= 12 and data[4:8] == b"ftyp":
        return "mp4"
    for magic, extension in MEDIA_MAGIC:
        if data.startswith(magic):
            return extension
    return ""


def export_embedded_payload(data: bytes, export_dir: Path, label: str) -> tuple[str, str]:
    extension = media_extension(data) or "bin"
    digest = hashlib.sha256(data).hexdigest()
    export_dir.mkdir(parents=True, exist_ok=True)
    safe_label = re.sub(r"[^A-Za-z0-9_.-]+", "_", label)[:100]
    target = export_dir / f"{safe_label}_{digest[:16]}.{extension}"
    if not target.exists():
        target.write_bytes(data)
    return str(target), digest


def extract_sqlite_embedded_media(db_path: Path, output_dir: Path, relative: str, max_tables: int = 80, max_rows_per_table: int = 500, max_payload_bytes: int = 50 * 1024 * 1024) -> tuple[list[dict[str, Any]], str]:
    rows: list[dict[str, Any]] = []
    error = ""
    export_dir = output_dir / "sqlite_media_exports"
    try:
        source = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    except Exception as exc:
        return rows, str(exc)[:300]
    try:
        tables = [str(row[0]) for row in source.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name LIMIT ?", (max_tables,))]
        for table_name in tables:
            if len(rows) >= 1000:
                break
            try:
                cursor = source.execute(f"SELECT rowid,* FROM {quote_identifier(table_name)} LIMIT ?", (max_rows_per_table,))
                columns = [item[0] for item in cursor.description or []]
                for record in cursor:
                    if len(rows) >= 1000:
                        break
                    rowid = record[0]
                    for index, value in enumerate(record[1:], 1):
                        column = columns[index] if index < len(columns) else f"column_{index}"
                        payloads: list[tuple[bytes, str, str]] = []
                        if isinstance(value, bytes) and 16 <= len(value) <= max_payload_bytes and media_extension(value):
                            payloads.append((value, "blob", ""))
                        elif isinstance(value, str) and len(value) <= max_payload_bytes * 2:
                            text = value.strip()
                            data_uri = re.match(r"data:([A-Za-z0-9.+-]+/[A-Za-z0-9.+-]+);base64,([A-Za-z0-9+/=\r\n]{32,})", text)
                            candidates=[]
                            if data_uri:
                                candidates.append((data_uri.group(2), "data-uri-base64", data_uri.group(1)))
                            elif len(text) >= 200 and len(text) % 4 == 0 and re.fullmatch(r"[A-Za-z0-9+/=\r\n]+", text):
                                candidates.append((text, "base64-text", ""))
                            elif len(text) >= 200 and len(text) % 2 == 0 and re.fullmatch(r"[0-9A-Fa-f\r\n]+", text):
                                try:
                                    raw = bytes.fromhex(re.sub(r"\s+", "", text))
                                    if media_extension(raw):
                                        payloads.append((raw, "hex-text", ""))
                                except ValueError:
                                    pass
                            for encoded, method, mime in candidates:
                                try:
                                    raw = base64.b64decode(re.sub(r"\s+", "", encoded), validate=True)
                                except Exception:
                                    continue
                                if 16 <= len(raw) <= max_payload_bytes and media_extension(raw):
                                    payloads.append((raw, method, mime))
                        for raw, method, mime in payloads[:3]:
                            label = f"{Path(relative).stem}_{table_name}_{rowid}_{column}"
                            exported, digest = export_embedded_payload(raw, export_dir, label)
                            rows.append({
                                "record_type": "sqlite_embedded_media",
                                "database": relative,
                                "table": table_name,
                                "rowid": rowid,
                                "column": column,
                                "encoding_method": method,
                                "mime_type": mime,
                                "payload_size": len(raw),
                                "payload_sha256": digest,
                                "exported_file": exported,
                                "manual_next_step": "Embedded SQLite payload exported byte-for-byte from the decoded BLOB/text value. Table, rowid and column are provenance; SQLite page-level offsets are not implied. Manually inspect the exported media/container and account for application-level transcoding or thumbnail semantics.",
                            })
            except Exception:
                continue
    except Exception as exc:
        error = str(exc)[:300]
    finally:
        try:
            source.close()
        except Exception:
            pass
    return rows, error



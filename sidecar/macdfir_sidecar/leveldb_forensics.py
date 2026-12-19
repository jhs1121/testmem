from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Iterator

try:
    from ccl_chromium_reader.ccl_chromium_localstorage import LocalStoreDb
    from ccl_chromium_reader.ccl_chromium_sessionstorage import SessionStoreDb
    from ccl_chromium_reader.ccl_chromium_indexeddb import IndexedDb, WrappedIndexDB
    from ccl_chromium_reader.storage_formats.ccl_leveldb import RawLevelDb
except ImportError:
    LocalStoreDb = SessionStoreDb = IndexedDb = RawLevelDb = None


def is_leveldb_directory(path: Path) -> bool:
    if not path.is_dir() or not (path / "CURRENT").is_file():
        return False
    return any((path / name).exists() for name in ("LOCK", "LOG", "LOG.old")) or any(path.glob("MANIFEST-*")) or any(path.glob("*.log")) or any(path.glob("*.ldb")) or any(path.glob("*.sst"))


def iter_leveldb_directories(input_path: Path, max_directories: int = 80) -> Iterator[Path]:
    if input_path.is_dir() and is_leveldb_directory(input_path):
        yield input_path
        return
    if input_path.is_file():
        return
    yielded = 0
    seen: set[Path] = set()
    try:
        candidates = sorted(input_path.rglob("CURRENT"))
    except Exception:
        return
    for current in candidates:
        if yielded >= max_directories:
            break
        directory = current.parent
        if directory in seen or not is_leveldb_directory(directory):
            continue
        seen.add(directory)
        yielded += 1
        yield directory


def json_safe_value(value: Any, depth: int = 0, limit: int = 1200) -> Any:
    if depth > 5:
        return str(value)[:limit]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return value[:limit]
    if isinstance(value, (bytes, bytearray)):
        data = bytes(value)
        if len(data) <= 256:
            try:
                text = data.decode("utf-8")
                if sum(ch.isprintable() or ch in "\r\n\t" for ch in text) / max(len(text), 1) > 0.85:
                    return text[:limit]
            except Exception:
                pass
        return {"binary_sha256": hashlib.sha256(data).hexdigest(), "binary_length": len(data), "hex_preview": data[:128].hex()}
    if isinstance(value, dict):
        return {str(key)[:120]: json_safe_value(item, depth + 1, limit) for key, item in list(value.items())[:80]}
    if isinstance(value, (list, tuple, set)):
        return [json_safe_value(item, depth + 1, limit) for item in list(value)[:80]]
    if hasattr(value, "isoformat"):
        try:
            return value.isoformat()
        except Exception:
            pass
    return str(value)[:limit]


def export_leveldb_value(value: bytes, output_dir: Path, label: str, sequence: int) -> dict[str, Any]:
    digest = hashlib.sha256(value).hexdigest()
    result: dict[str, Any] = {"value_sha256": digest, "value_bytes": len(value)}
    if len(value) > 2048 or any(byte < 9 and byte not in b"\r\n\t" for byte in value[:512]):
        export_dir = output_dir / "leveldb_exports"
        export_dir.mkdir(exist_ok=True)
        safe_label = re.sub(r"[^A-Za-z0-9_.-]+", "_", label)[:80]
        target = export_dir / f"{safe_label}_{sequence}_{digest[:12]}.bin"
        if not target.exists():
            target.write_bytes(value)
        result["exported_value_path"] = str(target)
    return result


def decode_leveldb_text(value: bytes) -> str:
    if not value:
        return ""
    candidates = []
    for encoding in ("utf-8", "utf-16-le", "latin1"):
        try:
            text = value.decode(encoding)
            printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in text) / max(len(text), 1)
            candidates.append((printable, -len(text), text))
        except Exception:
            pass
    if not candidates:
        return ""
    return max(candidates)[2][:4000]


def chromium_storage_context(path: Path) -> str:
    lowered = str(path).replace("\\", "/").lower()
    name = path.name.lower()
    if name == "leveldb" and "/local storage/" in lowered:
        return "local_storage"
    if name == "session storage" or (name == "leveldb" and "/session storage/" in lowered):
        return "session_storage"
    if name.endswith(".indexeddb.leveldb"):
        return "indexeddb"
    return "raw_leveldb"


def parse_leveldb_directory(path: Path, output_dir: Path, max_rows: int = 5000) -> tuple[list[dict[str, Any]], str]:
    rows: list[dict[str, Any]] = []
    errors: list[str] = []
    context = chromium_storage_context(path)
    source_base = {
        "leveldb_path": str(path),
        "leveldb_context": context,
        "manual_next_step": "Large or opaque values are exported under leveldb_exports with SHA256 provenance. Raw LevelDB sequence numbers and deletion state are preserved so deleted/inactive versions can be compared manually.",
    }
    if RawLevelDb is None:
        return rows, "ccl_chromium_reader is unavailable in the windows-artifacts tool environment"

    semantic_rows = 0
    if context == "local_storage" and LocalStoreDb is not None:
        try:
            database = LocalStoreDb(path)
            for record in database.iter_all_records(include_deletions=True):
                if semantic_rows >= max_rows:
                    break
                value_text = record.value or ""
                rows.append({**source_base, "record_type": "chromium_local_storage", "origin": record.storage_key, "key": record.script_key, "value": value_text[:4000], "value_length": len(value_text), "sequence": record.leveldb_seq_number, "deleted": not record.is_live, "live": bool(record.is_live)})
                semantic_rows += 1
        except Exception as exc:
            errors.append(f"local storage semantic parse: {str(exc)[:240]}")
    elif context == "session_storage" and SessionStoreDb is not None:
        try:
            database = SessionStoreDb(path)
            try:
                for record in database.iter_all_records(include_deletions=True, include_orphans=True):
                    if semantic_rows >= max_rows:
                        break
                    value_text = str(getattr(record, "value", "") or "")
                    rows.append({**source_base, "record_type": "chromium_session_storage", "origin": str(getattr(record, "host", "") or getattr(record, "storage_key", "")), "key": str(getattr(record, "key", "")), "value": value_text[:4000], "value_length": len(value_text), "sequence": int(getattr(record, "leveldb_sequence_number", 0) or 0), "deleted": bool(getattr(record, "is_deleted", False)), "live": not bool(getattr(record, "is_deleted", False))})
                    semantic_rows += 1
            finally:
                try:
                    database.close()
                except Exception:
                    pass
        except Exception as exc:
            errors.append(f"session storage semantic parse: {str(exc)[:240]}")
    elif context == "indexeddb" and IndexedDb is not None:
        try:
            blob_dir = path.parent / path.name.replace(".leveldb", ".blob")
            database = WrappedIndexDB(str(path), str(blob_dir) if blob_dir.exists() else None)
            try:
                for db_info in database.database_ids:
                    if semantic_rows >= max_rows:
                        break
                    rows.append({**source_base, "record_type": "indexeddb_database", "origin": str(getattr(db_info, "origin", "")), "database_name": str(getattr(db_info, "name", "")), "database_id": getattr(db_info, "dbid_no", ""), "version": getattr(db_info, "version", "")})
                    semantic_rows += 1
                    try:
                        wrapped = database[db_info.dbid_no]
                        for object_store in wrapped:
                            if semantic_rows >= max_rows:
                                break
                            try:
                                for record in object_store.iterate_records():
                                    if semantic_rows >= max_rows:
                                        break
                                    raw_record_value = getattr(record, "value", "")
                                    value_meta = {}
                                    object_store_name = str(getattr(object_store, "name", ""))
                                    if object_store_name in {"replychains", "conversations", "people", "buddylist"} or "teams.microsoft.com" in str(path).lower():
                                        try:
                                            serialized = json.dumps(raw_record_value, ensure_ascii=False, default=repr)
                                            digest = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
                                            export_dir = output_dir / "indexeddb_full_values"
                                            export_dir.mkdir(exist_ok=True)
                                            export_path = export_dir / f"{object_store_name}_{getattr(record, 'ldb_seq_no', getattr(record, 'sequence', 0))}_{digest[:12]}.json"
                                            if not export_path.exists():
                                                export_path.write_text(serialized, encoding="utf-8")
                                            value_meta = {"full_value_export_path": str(export_path), "full_value_sha256": digest, "full_value_json_bytes": len(serialized.encode('utf-8'))}
                                        except Exception:
                                            value_meta = {}
                                    rows.append({**source_base, "record_type": "indexeddb_entry", "origin": str(getattr(db_info, "origin", "")), "database_name": str(getattr(db_info, "name", "")), "object_store": object_store_name, "key": json_safe_value(getattr(record, "key", "")), "value": json_safe_value(raw_record_value), **value_meta, "sequence": getattr(record, "ldb_seq_no", getattr(record, "sequence", ""))})
                                    semantic_rows += 1
                            except Exception as exc:
                                errors.append(f"indexeddb object store {getattr(object_store, 'name', '')}: {str(exc)[:180]}")
                    except Exception as exc:
                        errors.append(f"indexeddb database {getattr(db_info, 'name', '')}: {str(exc)[:180]}")
            finally:
                try:
                    database.close()
                except Exception:
                    pass
        except Exception as exc:
            errors.append(f"indexeddb semantic parse: {str(exc)[:240]}")

    raw_rows = 0
    if context == "raw_leveldb" or semantic_rows == 0:
        try:
            raw_database = RawLevelDb(path)
            label = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(path).strip("/").replace("/", "_"))[:100]
            for record in raw_database.iterate_records_raw():
                if raw_rows >= max_rows:
                    break
                key = bytes(getattr(record, "user_key", getattr(record, "key", b"")))
                value = bytes(getattr(record, "value", b""))
                value_meta = export_leveldb_value(value, output_dir, label, int(getattr(record, "seq", 0) or 0)) if value else {}
                rows.append({**source_base, "record_type": "raw_leveldb_record", "key_text": decode_leveldb_text(key), "key_hex": key[:256].hex(), "value_text": decode_leveldb_text(value), **value_meta, "sequence": int(getattr(record, "seq", 0) or 0), "deleted": "Deleted" in str(getattr(record, "state", "")), "state": str(getattr(record, "state", "")).split(".")[-1], "origin_file": str(getattr(record, "origin_file", "")), "origin_offset": getattr(record, "offset", "")})
                raw_rows += 1
        except Exception as exc:
            errors.append(f"raw leveldb parse: {str(exc)[:240]}")
    return rows, "; ".join(errors)

"""Windows Data Deduplication chunkstore reconstruction.

Implements read-only parsing of exported NTFS `$MFT` files plus Dedup Stream/Data
`.ccc` containers. Recovered files are analyst handoff artifacts: every output row
preserves the reparse record, stream offset, chunk offsets and compression mode so
an examiner can validate or continue manually.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import struct
from pathlib import Path
from typing import Any

try:
    from .xpress_codec import xpress_decompress, xpress_huffman_decompress
except ImportError:
    from xpress_codec import xpress_decompress, xpress_huffman_decompress

DEDUP_REPARSE_TAG = 0x80000013
END_MARKER = 0xFFFFFFFF


def u16(data: bytes | bytearray, offset: int) -> int:
    return int.from_bytes(data[offset:offset + 2], "little")


def u32(data: bytes | bytearray, offset: int) -> int:
    return int.from_bytes(data[offset:offset + 4], "little")


def u64(data: bytes | bytearray, offset: int) -> int:
    return int.from_bytes(data[offset:offset + 8], "little")


def filetime_iso(value: int) -> str:
    if not value:
        return ""
    try:
        from datetime import datetime, timezone, timedelta
        return (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=value / 10)).isoformat()
    except Exception:
        return ""


def apply_fixup(record: bytes) -> bytearray:
    result = bytearray(record)
    usa_offset = u16(result, 4)
    usa_count = u16(result, 6)
    if not usa_offset or not usa_count:
        return result
    for index in range(usa_count - 1):
        sector_end = (index + 1) * 512 - 2
        replacement = usa_offset + 2 + index * 2
        if sector_end + 2 <= len(result) and replacement + 2 <= len(result):
            result[sector_end:sector_end + 2] = result[replacement:replacement + 2]
    return result


def windows_guid(raw: bytes) -> str:
    if len(raw) < 16:
        return ""
    a, b, c = struct.unpack("<IHH", raw[:8])
    rest = raw[8:16]
    return "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}" % (
        a, b, c, rest[0], rest[1], *rest[2:]
    )


def parse_mft_dedup_records(mft_path: Path, record_size: int = 1024, max_records: int = 200000) -> tuple[list[dict[str, Any]], dict[int, dict[str, Any]], str]:
    data = mft_path.read_bytes()
    if len(data) >= 64 and data[:4] == b"FILE":
        allocated = u32(data, 0x1C)
        if allocated in {512, 1024, 2048, 4096}:
            record_size = allocated
    records: list[dict[str, Any]] = []
    names: dict[int, dict[str, Any]] = {}
    error = ""
    total = min(len(data) // record_size, max_records)
    for record_number in range(total):
        raw = data[record_number * record_size:(record_number + 1) * record_size]
        if len(raw) < 64 or raw[:4] != b"FILE":
            continue
        try:
            record = apply_fixup(raw)
            flags = u16(record, 0x16)
            item: dict[str, Any] = {
                "record_number": record_number,
                "is_directory": bool(flags & 2),
                "allocated": bool(flags & 1),
                "name": "",
                "parent_record": 0,
                "logical_size": 0,
                "reparse_data": b"",
            }
            offset = u16(record, 0x14)
            guard = 0
            while offset + 24 <= len(record) and guard < 128:
                guard += 1
                attr_type = u32(record, offset)
                attr_length = u32(record, offset + 4)
                if attr_type == END_MARKER or not attr_length or offset + attr_length > len(record):
                    break
                if record[offset + 8] == 0:  # resident
                    value_length = u32(record, offset + 16)
                    value_offset = u16(record, offset + 20)
                    value = bytes(record[offset + value_offset:offset + value_offset + value_length])
                    if attr_type == 0x30 and len(value) >= 66:
                        name_length = value[64]
                        namespace = value[65]
                        if not item["name"] or namespace != 2:
                            item["name"] = value[66:66 + name_length * 2].decode("utf-16le", "replace")
                            item["parent_record"] = u64(value, 0) & 0x0000FFFFFFFFFFFF
                        item["logical_size"] = u64(value, 48)
                        item["created"] = filetime_iso(u64(value, 8))
                        item["modified"] = filetime_iso(u64(value, 16))
                        item["mft_modified"] = filetime_iso(u64(value, 24))
                        item["accessed"] = filetime_iso(u64(value, 32))
                    elif attr_type == 0xC0:
                        item["reparse_data"] = value
                offset += attr_length
            if item["name"]:
                names[record_number] = item
            if item["reparse_data"] and item["name"]:
                records.append(item)
        except Exception as exc:
            error = str(exc)[-300:]
    return records, names, error


def resolve_record_path(record: dict[str, Any], names: dict[int, dict[str, Any]]) -> str:
    parts = [str(record.get("name") or f"record_{record.get('record_number')}")]
    parent = int(record.get("parent_record") or 0)
    seen = set()
    while parent and parent not in seen and len(seen) < 64:
        seen.add(parent)
        parent_record = names.get(parent)
        if not parent_record:
            break
        name = str(parent_record.get("name") or "")
        if not name or name == ".":
            break
        parts.append(name)
        next_parent = int(parent_record.get("parent_record") or 0)
        if next_parent == parent:
            break
        parent = next_parent
    return "\\".join(reversed(parts))


def parse_dedup_reparse(reparse_data: bytes) -> dict[str, Any] | None:
    if len(reparse_data) < 0x80 or u32(reparse_data, 0) != DEDUP_REPARSE_TAG:
        return None
    buffer = reparse_data[8:]
    if len(buffer) < 0x78:
        return None
    return {
        "original_size": u64(buffer, 0x08),
        "chunkstore_guid": windows_guid(buffer[0x18:0x28]),
        "stream_offset": u32(buffer, 0x40),
        "stream_header_hash": buffer[0x58:0x78].hex(),
    }


def parse_stream_ckhr(stream_data: bytes, stream_offset: int) -> tuple[list[dict[str, Any]], dict[str, Any], str]:
    if stream_offset < 0 or stream_offset + 0x70 > len(stream_data) or stream_data[stream_offset:stream_offset + 4] not in {b"Ckhr", b"CKHR"}:
        return [], {}, "stream container does not have Ckhr magic at reparse stream_offset"
    chunk_data_len = u32(stream_data, stream_offset + 0x0C)
    entry_count = max(0, (chunk_data_len - 8) // 0x40)
    header = {
        "magic": stream_data[stream_offset:stream_offset + 4].decode("ascii", "replace"),
        "chunk_data_len": chunk_data_len,
        "stream_header_hash": stream_data[stream_offset + 0x38:stream_offset + 0x58].hex(),
        "secondary_hash": stream_data[stream_offset + 0x58:stream_offset + 0x68].hex() if stream_offset + 0x68 <= len(stream_data) else "",
        "entry_count": entry_count,
    }
    entries: list[dict[str, Any]] = []
    previous_end = 0
    for index in range(entry_count):
        offset = stream_offset + 0x70 + index * 0x40
        if offset + 0x40 > len(stream_data):
            break
        logical_end = u32(stream_data, offset + 0x10)
        if not logical_end:
            continue
        entry = {
            "index": index,
            "sequence": u32(stream_data, offset),
            "data_container_index": u32(stream_data, offset + 0x0C),
            "data_offset": u32(stream_data, offset + 0x08),
            "logical_end": logical_end,
            "logical_start": previous_end,
            "uncompressed_length": max(0, logical_end - previous_end),
            "chunk_hash": stream_data[offset + 0x18:offset + 0x38].hex(),
            "stored_length": u32(stream_data, offset + 0x38),
        }
        previous_end = max(previous_end, logical_end)
        entries.append(entry)
    return entries, header, ""


def find_case_insensitive(root: Path, name: str) -> Path | None:
    candidate = root / name
    if candidate.exists():
        return candidate
    lowered = name.lower()
    try:
        for path in root.iterdir():
            if path.name.lower() == lowered:
                return path
    except OSError:
        pass
    return None


def find_mft(root: Path) -> Path | None:
    if root.is_file() and root.name.lower() in {"$mft", "mft"}:
        return root
    if root.is_dir():
        direct = find_case_insensitive(root, "$MFT")
        if direct:
            return direct
        for path in root.rglob("*"):
            if path.is_file() and path.name.lower() in {"$mft", "mft"} and path.stat().st_size >= 1024:
                return path
    return None


def container_candidates(root: Path, kind: str) -> list[Path]:
    paths: list[Path] = []
    for path in root.rglob("*.ccc") if root.is_dir() else []:
        parts = [part.lower() for part in path.parts]
        if kind in parts:
            paths.append(path)
    return sorted(paths)


def matching_data_containers(root: Path, container_index: int) -> list[Path]:
    candidates = container_candidates(root, "data")
    preferred = [path for path in candidates if path.name.lower().startswith(f"{container_index:08x}.")]
    return preferred or candidates


def decompress_dedup_chunk(payload: bytes, target_size: int) -> tuple[bytes, str, str]:
    if target_size <= 0:
        return b"", "empty", ""
    if len(payload) == target_size:
        return payload, "stored_raw", ""
    errors = []
    for name, decoder in [("xpress_huff", xpress_huffman_decompress), ("xpress", xpress_decompress)]:
        try:
            decoded = decoder(payload, target_size)
            if len(decoded) == target_size:
                return decoded, name, ""
            errors.append(f"{name} produced {len(decoded)}/{target_size} bytes")
        except Exception as exc:
            errors.append(f"{name}: {str(exc)[:160]}")
    if len(payload) == target_size:
        return payload, "stored_raw_fallback", ""
    return payload[:target_size], "unresolved_partial_raw", "; ".join(errors)


def safe_output_name(path: str) -> str:
    name = re.sub(r"[^A-Za-z0-9._ -]", "_", path.replace("\\", "/").strip("/"))
    return name[:180] or "dedup_file"


def scan_dedup_chunkstore(root: Path, output_dir: Path, max_files: int = 500) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    output_dir.mkdir(parents=True, exist_ok=True)
    export_dir = output_dir / "dedup_reconstructed_files"
    export_dir.mkdir(exist_ok=True)
    rows: list[dict[str, Any]] = []
    errors: list[str] = []
    mft_path = find_mft(root)
    if not mft_path:
        return rows, {"error": "no exported $MFT found beside Dedup chunkstore", "reparse_records": 0, "recovered_files": 0}
    reparse_records, names, parse_error = parse_mft_dedup_records(mft_path)
    if parse_error:
        errors.append(parse_error)
    stream_containers = container_candidates(root, "stream")
    data_containers_all = container_candidates(root, "data")
    if not stream_containers or not data_containers_all:
        return rows, {"error": "Dedup Stream/Data .ccc containers not found", "reparse_records": len(reparse_records), "recovered_files": 0}
    stream_cache: dict[Path, bytes] = {}
    recovered = 0
    for record in reparse_records[:max_files]:
        reparse = parse_dedup_reparse(record.get("reparse_data") or b"")
        if not reparse:
            continue
        full_path = resolve_record_path(record, names)
        base_row: dict[str, Any] = {
            "record_type": "windows_dedup_reparse_file",
            "path": full_path,
            "name": record.get("name"),
            "mft_record_number": record.get("record_number"),
            "mft_source": str(mft_path),
            "created": record.get("created", ""),
            "modified": record.get("modified", ""),
            **reparse,
        }
        stream_data = b""
        stream_path = None
        entries: list[dict[str, Any]] = []
        stream_header: dict[str, Any] = {}
        stream_error = ""
        for candidate in stream_containers:
            try:
                if candidate not in stream_cache:
                    stream_cache[candidate] = candidate.read_bytes()
                parsed_entries, parsed_header, parsed_error = parse_stream_ckhr(stream_cache[candidate], int(reparse["stream_offset"]))
                if parsed_entries:
                    stream_path = candidate
                    stream_data = stream_cache[candidate]
                    entries = parsed_entries
                    stream_header = parsed_header
                    stream_error = ""
                    break
                stream_error = parsed_error
            except Exception as exc:
                stream_error = str(exc)[:300]
        if not entries:
            rows.append({**base_row, "kind": "dedup_unresolved_stream", "severity": "high", "error": stream_error or "no stream entries", "manual_next_step": "Locate the correct Stream/*.ccc chunk map container and verify the reparse stream offset; this file cannot yet be reconstructed."})
            continue
        combined = bytearray()
        chunk_rows = []
        transform_errors = []
        previous_end = 0
        for entry in entries:
            target_size = int(entry["uncompressed_length"])
            stored_length = int(entry["stored_length"])
            data_paths = matching_data_containers(root, int(entry["data_container_index"]))
            payload = b""
            data_path = None
            data_header_sha256 = ""
            for candidate in data_paths:
                try:
                    start = int(entry["data_offset"])
                    with candidate.open("rb") as handle:
                        handle.seek(start)
                        header = handle.read(0x58)
                        if header[:4] not in {b"Ckhr", b"CKHR"}:
                            continue
                        payload = handle.read(stored_length)
                    data_path = candidate
                    data_header_sha256 = hashlib.sha256(header).hexdigest()
                    break
                except Exception as exc:
                    transform_errors.append(f"{candidate}: {exc}"[:200])
            if data_path is None:
                transform_errors.append(f"chunk {entry['index']} data container/offset not found")
                continue
            decoded, mode, decode_error = decompress_dedup_chunk(payload, target_size)
            if decode_error:
                transform_errors.append(decode_error[:500])
            combined.extend(decoded[:target_size])
            chunk_rows.append({
                **entry,
                "data_container": str(data_path),
                "payload_file_offset": int(entry["data_offset"]) + 0x58,
                "payload_sha256": hashlib.sha256(payload).hexdigest(),
                "decoded_sha256": hashlib.sha256(decoded[:target_size]).hexdigest() if decoded else "",
                "compression_mode": mode,
                "decode_error": decode_error,
                "data_header_sha256": data_header_sha256,
            })
            previous_end = max(previous_end, int(entry["logical_end"]))
        expected_size = int(reparse["original_size"] or 0)
        content = bytes(combined[:expected_size]) if expected_size else bytes(combined)
        output_path = export_dir / f"{record.get('record_number')}_{safe_output_name(full_path)}"
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_bytes(content)
        sha256 = hashlib.sha256(content).hexdigest()
        size_match = not expected_size or len(content) == expected_size
        if size_match and content:
            recovered += 1
        row = {
            **base_row,
            "kind": "dedup_reconstructed_file" if size_match and content else "dedup_partial_reconstruction",
            "severity": "medium" if size_match and content else "high",
            "stream_container": str(stream_path),
            "stream_header": stream_header,
            "chunk_count": len(entries),
            "chunks": chunk_rows[:200],
            "reconstructed_path": str(output_path),
            "reconstructed_size": len(content),
            "expected_size": expected_size,
            "reconstructed_sha256": sha256,
            "size_match": size_match,
            "transform_errors": transform_errors[:20],
            "answer_candidate": str(output_path),
            "manual_next_step": "Open the reconstructed file directly. Validate size/hash, then recursively analyze Office/PDF/archive content; chunk offsets, container paths and compression modes are preserved in this row for manual verification.",
        }
        rows.append(row)
    handoff = {
        "schema": "macdfir_dedup_analyst_handoff_v1",
        "mft_source": str(mft_path),
        "reparse_records": len(reparse_records),
        "recovered_files": recovered,
        "stream_containers": [str(path) for path in stream_containers],
        "data_containers": [str(path) for path in data_containers_all],
        "export_directory": str(export_dir),
        "manual_next_steps": [
            "Review reconstructed files in dedup_reconstructed_files and open promising Office/PDF/archive outputs directly.",
            "If a row is partial, validate chunk container index/data offsets and compression mode against the preserved chunks array.",
            "Use the original file size and SHA256 in each row before treating reconstructed content as evidence.",
        ],
        "errors": errors,
    }
    (output_dir / "windows_dedup_handoff.json").write_text(json.dumps(handoff, indent=2, ensure_ascii=False), encoding="utf-8")
    md_lines = [
        "# Windows Data Deduplication analyst handoff",
        "",
        f"- MFT: `{mft_path}`",
        f"- Dedup reparse records: `{len(reparse_records)}`",
        f"- Reconstructed files: `{recovered}`",
        f"- Export directory: `{export_dir}`",
        "",
        "Rows in `windows_dedup_reconstruction.jsonl` preserve MFT record, stream offset, chunk offsets, compression mode, payload/decoded hashes, and partial errors. Open reconstructed files manually and recursively analyze relevant documents or archives.",
    ]
    (output_dir / "windows_dedup_handoff.md").write_text("\n".join(md_lines), encoding="utf-8")
    summary = {
        "mft_source": str(mft_path),
        "reparse_records": len(reparse_records),
        "recovered_files": recovered,
        "reconstruction_rows": len(rows),
        "stream_containers": len(stream_containers),
        "data_containers": len(data_containers_all),
        "handoff_json": str(output_dir / "windows_dedup_handoff.json"),
        "handoff_md": str(output_dir / "windows_dedup_handoff.md"),
        "errors": errors,
    }
    return rows, summary

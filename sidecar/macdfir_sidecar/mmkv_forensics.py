from __future__ import annotations

import json
import struct
import zlib
from pathlib import Path
from typing import Any


def read_varint(data: bytes, offset: int, end: int) -> tuple[int, int]:
    value = 0
    shift = 0
    pos = offset
    while pos < end and shift < 35:
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7
    raise ValueError("truncated-varint")


def printable_text(data: bytes) -> str:
    if not data:
        return ""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return ""
    printable = sum(1 for char in text if char.isprintable() or char in "\r\n\t")
    if printable >= max(1, int(len(text) * 0.9)):
        return text
    return ""


def parse_entries(data: bytes, start: int, end: int, max_entries: int = 5000) -> tuple[list[dict[str, Any]], int, str]:
    rows: list[dict[str, Any]] = []
    pos = start
    error = ""
    while pos < end and len(rows) < max_entries:
        record_offset = pos
        try:
            key_len, key_start = read_varint(data, pos, end)
            if not 0 < key_len <= 4096 or key_start + key_len > end:
                raise ValueError("bad-key-length")
            key = data[key_start:key_start + key_len]
            value_len, value_start = read_varint(data, key_start + key_len, end)
            if value_len > 8 * 1024 * 1024 or value_start + value_len > end:
                raise ValueError("bad-value-length")
            value = data[value_start:value_start + value_len]
            pos = value_start + value_len
        except Exception as exc:
            error = f"{exc} at offset {record_offset}"
            break
        key_text = printable_text(key)
        if not key_text:
            error = f"non-text-key at offset {record_offset}"
            break
        rows.append({
            "offset": record_offset,
            "key": key_text,
            "key_hex": key.hex(),
            "value": value,
            "key_range": [key_start, key_start + key_len],
            "value_range": [value_start, value_start + value_len],
        })
    return rows, pos, error


def choose_framing(data: bytes, end: int) -> tuple[int, list[dict[str, Any]], str, dict[str, Any]]:
    direct, direct_pos, direct_error = parse_entries(data, 4, end)
    candidates = [(4, direct, direct_error, {"framing": "direct-append-stream"})]
    try:
        holder, holder_end = read_varint(data, 4, end)
        if holder_end > 4 and holder_end < min(end, 32):
            indirect, indirect_pos, indirect_error = parse_entries(data, holder_end, end)
            candidates.append((holder_end, indirect, indirect_error, {"framing": "mini-pb-size-holder", "holder_value": holder, "holder_range": [4, holder_end], "holder_end_offset": holder_end}))
    except Exception:
        pass
    def score(item):
        start, rows, error, meta = item
        complete = bool(rows) and not error
        return (complete, len(rows), -len(error or ""))
    return max(candidates, key=score)


def decode_value(value: bytes) -> dict[str, Any]:
    output: dict[str, Any] = {"value_length": len(value)}
    if not value:
        output["value_state"] = "empty"
        return output
    text = printable_text(value)
    if text:
        output["value_text"] = text[:4000]
        stripped = text.strip()
        if stripped.startswith(("{", "[")):
            try:
                output["value_json"] = json.loads(stripped)
            except Exception:
                pass
    else:
        output["value_hex_preview"] = value[:256].hex()
        if len(value) in {4, 8}:
            output["value_uint64_le"] = int.from_bytes(value, "little")
    # MMKV does not store a type tag. Preserve exact bytes and mark semantics as heuristic.
    output["semantic_type"] = "text" if text else "binary-or-scalar-heuristic"
    return output


def parse_crc_sidecar(path: Path) -> dict[str, Any]:
    crc_path = path.with_name(path.name + ".crc")
    if not crc_path.is_file():
        return {"crc_status": "no-crc-sidecar"}
    try:
        raw = crc_path.read_bytes()[:64]
    except OSError:
        return {"crc_status": "crc-read-error"}
    output: dict[str, Any] = {"crc_status": "sidecar-present", "crc_path": str(crc_path)}
    if len(raw) >= 8:
        output["recorded_crc32"] = struct.unpack_from("<I", raw, 0)[0]
        output["crc_version"] = struct.unpack_from("<I", raw, 4)[0]
    if len(raw) >= 12 and output.get("crc_version", 0) >= 1:
        output["crc_sequence"] = struct.unpack_from("<I", raw, 8)[0]
    if len(raw) >= 32 and output.get("crc_version", 0) >= 3:
        output["recorded_size"] = struct.unpack_from("<I", raw, 28)[0]
    return output


def parse_mmkv_file(path: Path, source: str, max_entries: int = 5000) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    try:
        data = path.read_bytes()
    except OSError as exc:
        return [], {"source_file": source, "error": str(exc)[:300]}
    base: dict[str, Any] = {"record_type": "mmkv_file", "source_file": source, "file_size": len(data)}
    if len(data) < 8:
        return [{**base, "error": "file too short for MMKV length header"}], base
    declared = struct.unpack_from("<I", data, 0)[0]
    end = min(len(data), 4 + declared)
    sidecar = parse_crc_sidecar(path)
    computed_crc = zlib.crc32(data[4:end]) if end > 4 else 0
    if sidecar.get("recorded_crc32") is not None:
        if "recorded_size" in sidecar and sidecar["recorded_size"] != declared:
            sidecar["crc_status"] = "size-mismatch"
        elif declared <= len(data) - 4:
            sidecar["crc_status"] = "verified" if int(sidecar["recorded_crc32"]) == computed_crc else "crc-mismatch"
    start, entries, parse_error, framing = choose_framing(data, end)
    previous: dict[str, int] = {}
    rows: list[dict[str, Any]] = [{
        **base,
        "declared_payload_size": declared,
        "readable_payload_end": end,
        "computed_crc32": computed_crc,
        **sidecar,
        **framing,
        "entry_count": len(entries),
        "parse_error": parse_error,
        "manual_next_step": "MMKV rows preserve physical write order and offsets. Empty values are deletion markers; compare previous_write_index history to recover overwritten/deleted app settings or key material.",
    }]
    for index, entry in enumerate(entries):
        value = entry.pop("value")
        key = entry["key"]
        value_meta = decode_value(value)
        rows.append({
            "record_type": "mmkv_entry",
            "source_file": source,
            "write_index": index,
            "previous_write_index": previous.get(key),
            "operation": "delete" if not value else "put",
            **entry,
            **value_meta,
            **{key2: sidecar[key2] for key2 in ["crc_status"] if key2 in sidecar},
            "manual_next_step": "Physical MMKV write. Value typing is heuristic because MMKV stores typed payloads without protobuf field tags; use key names from the owning app before treating scalar bytes as integers.",
        })
        previous[key] = index
    return rows, {"entries": len(entries), "parse_error": parse_error, "crc_status": sidecar.get("crc_status", ""), "declared_payload_size": declared}


def iter_mmkv_candidates(files: list[Path], root_path: Path, max_files: int = 200):
    count = 0
    for path in files:
        if count >= max_files or not path.is_file() or path.name.endswith(".crc"):
            continue
        lowered = str(path).lower().replace("\\", "/")
        has_crc = path.with_name(path.name + ".crc").exists()
        if path.suffix.lower() == ".mmkv" or "mmkv" in lowered or "mmappedkv" in lowered or has_crc:
            try:
                if path.stat().st_size > 128 * 1024 * 1024:
                    continue
            except OSError:
                continue
            count += 1
            yield path

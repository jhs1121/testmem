from __future__ import annotations

import json
import math
import re
import struct
from collections import Counter
from pathlib import Path
from typing import Any

from .db import connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

UF2_MAGIC_START0 = 0x0A324655
UF2_MAGIC_START1 = 0x9E5D5157
UF2_MAGIC_END = 0x0AB16F30
MAGICS = [
    (b"PK\x03\x04", "zip"),
    (b"\x1f\x8b\x08", "gzip"),
    (b"hsqs", "squashfs-le"),
    (b"sqsh", "squashfs-be"),
    (b"\x7fELF", "elf"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"ustar\x00", "tar"),
    (b"\x27\x05\x19\x56", "uimage"),
    (b"ANDROID!", "android_boot"),
    (b"OPENSUSE", "fit-image-candidate"),
]
CRYPTO_CONSTANTS = {
    b"\x67\x45\x23\x01": "MD5 initial state",
    b"\x98\xba\xdc\xfe": "MD5 initial state",
    b"\x67\xe6\x09\x6a": "SHA256 initial state",
    b"\x85\xae\x67\xbb": "SHA256 initial state",
    b"\x63\x7c\x77\x7b": "AES S-box prefix",
    b"\xf4\x50\x51\x57": "AES S-box continuation",
}


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    return round(-sum((count / len(data)) * math.log2(count / len(data)) for count in counts.values()), 4)


def ascii_strings(data: bytes, minimum: int = 5, limit: int = 200000) -> list[str]:
    rows = []
    current = bytearray()
    for byte in data:
        if byte in range(32, 127) or byte == 9:
            current.append(byte)
        else:
            if len(current) >= minimum:
                rows.append(bytes(current).decode("ascii", "replace"))
                if len(rows) >= limit:
                    return rows
            current.clear()
    if len(current) >= minimum and len(rows) < limit:
        rows.append(bytes(current).decode("ascii", "replace"))
    return rows


def looks_like_uf2(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            block = handle.read(512)
    except OSError:
        return False
    if len(block) != 512:
        return False
    start0, start1 = struct.unpack_from("<II", block, 0)
    end = struct.unpack_from("<I", block, 508)[0]
    return start0 == UF2_MAGIC_START0 and start1 == UF2_MAGIC_START1 and end == UF2_MAGIC_END


def parse_uf2(path: Path, output_dir: Path, max_output: int = 256 * 1024 * 1024) -> tuple[bytes, list[dict[str, Any]], dict[str, Any], str]:
    blocks = []
    data = path.read_bytes()
    for offset in range(0, len(data) - 511, 512):
        block = data[offset:offset + 512]
        start0, start1, flags, target, payload_size, block_no, num_blocks, family = struct.unpack_from("<IIIIIIII", block, 0)
        end = struct.unpack_from("<I", block, 508)[0]
        if (start0, start1, end) != (UF2_MAGIC_START0, UF2_MAGIC_START1, UF2_MAGIC_END):
            continue
        payload_size = min(payload_size, 476)
        blocks.append({"offset": offset, "target_address": target, "payload_size": payload_size, "block_number": block_no, "num_blocks": num_blocks, "family_id": family, "flags": flags, "payload": block[32:32 + payload_size]})
    if not blocks:
        return b"", [], {}, ""
    min_addr = min(block["target_address"] for block in blocks)
    max_addr = max(block["target_address"] + block["payload_size"] for block in blocks)
    if max_addr - min_addr > max_output:
        return b"", [], {"error": f"UF2 address span too large: {max_addr-min_addr}"}, ""
    image = bytearray(b"\xff" * (max_addr - min_addr))
    for block in blocks:
        start = block["target_address"] - min_addr
        image[start:start + block["payload_size"]] = block["payload"]
    output_path = output_dir / f"{path.stem}.uf2.extracted.bin"
    output_path.write_bytes(bytes(image))
    meta = {"base_address": hex(min_addr), "end_address": hex(max_addr), "blocks": len(blocks), "span_bytes": len(image), "family_ids": sorted({hex(block["family_id"]) for block in blocks}), "extracted_path": str(output_path)}
    rows = [{key: (hex(value) if key in {"target_address", "family_id"} else value) for key, value in block.items() if key != "payload"} for block in blocks[:100000]]
    return bytes(image), rows, meta, str(output_path)


def parse_intel_hex(path: Path, output_dir: Path) -> tuple[bytes, list[dict[str, Any]], dict[str, Any], str]:
    memory: dict[int, int] = {}
    upper = 0
    rows = []
    errors = 0
    for line_number, raw in enumerate(path.read_text(encoding="ascii", errors="replace").splitlines(), 1):
        line = raw.strip()
        if not line.startswith(":") or len(line) < 11:
            errors += 1
            continue
        try:
            count = int(line[1:3], 16)
            address = int(line[3:7], 16)
            record_type = int(line[7:9], 16)
            data = bytes.fromhex(line[9:9 + count * 2])
        except ValueError:
            errors += 1
            continue
        rows.append({"line_number": line_number, "record_type": record_type, "address": hex(address), "byte_count": count})
        if record_type == 0:
            base = upper + address
            for index, byte in enumerate(data):
                memory[base + index] = byte
        elif record_type == 4 and len(data) == 2:
            upper = int.from_bytes(data, "big") << 16
        elif record_type == 2 and len(data) == 2:
            upper = int.from_bytes(data, "big") << 4
    if not memory:
        return b"", rows, {"parse_errors": errors}, ""
    min_addr = min(memory)
    max_addr = max(memory) + 1
    image = bytearray(b"\xff" * (max_addr - min_addr))
    for address, byte in memory.items():
        image[address - min_addr] = byte
    output_path = output_dir / f"{path.stem}.hex.extracted.bin"
    output_path.write_bytes(bytes(image))
    return bytes(image), rows, {"base_address": hex(min_addr), "end_address": hex(max_addr), "records": len(rows), "span_bytes": len(image), "parse_errors": errors, "extracted_path": str(output_path)}, str(output_path)


def scan_firmware_bytes(data: bytes, source_name: str, max_strings: int = 2000) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    artifact_rows = []
    for magic, kind in MAGICS:
        start = 0
        count = 0
        while count < 500:
            offset = data.find(magic, start)
            if offset < 0:
                break
            artifact_rows.append({"source": source_name, "kind": "embedded_magic", "file_type": kind, "offset": offset, "offset_hex": hex(offset), "magic_hex": magic.hex()})
            start = offset + 1
            count += 1
    for constant, meaning in CRYPTO_CONSTANTS.items():
        offsets = []
        start = 0
        while len(offsets) < 100:
            offset = data.find(constant, start)
            if offset < 0:
                break
            offsets.append(hex(offset))
            start = offset + 1
        if offsets:
            artifact_rows.append({"source": source_name, "kind": "crypto_constant", "meaning": meaning, "constant_hex": constant.hex(), "offsets": offsets})
    strings = ascii_strings(data, limit=max_strings)
    interesting = []
    url_count = 0
    token_count = 0
    for text in strings:
        lowered = text.lower()
        if re.search(r"https?://", text) or re.search(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b", text):
            url_count += 1
        if any(token in lowered for token in ["password", "passwd", "secret", "token", "apikey", "api_key", "private key", "flag{", "uart", "jtag", "swd", "bootloader", "version", "build"]):
            token_count += 1
        if len(interesting) < 500 and (url_count or token_count) and (re.search(r"https?://|\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b", text) or any(token in lowered for token in ["password", "passwd", "secret", "token", "apikey", "api_key", "private key", "flag{", "uart", "jtag", "swd", "bootloader", "version", "build"])):
            interesting.append(text[:1000])
    string_rows = [{"source": source_name, "kind": "interesting_string", "text": text} for text in interesting]
    chunk_rows = []
    chunk_size = 4096
    for offset in range(0, min(len(data), 16 * 1024 * 1024), chunk_size):
        chunk = data[offset:offset + chunk_size]
        value = entropy(chunk)
        if len(chunk) >= 1024 and (value >= 7.85 or value <= 2.0):
            chunk_rows.append({"source": source_name, "kind": "entropy_region", "offset": offset, "offset_hex": hex(offset), "size": len(chunk), "entropy": value, "interpretation": "compressed/encrypted or dense random" if value >= 7.85 else "padding/unused or repeated data"})
    summary = {"bytes": len(data), "entropy": entropy(data[:1024 * 1024]), "strings": len(strings), "interesting_strings": len(interesting), "network_or_secret_string_hits": url_count + token_count, "embedded_magic_hits": len(artifact_rows), "entropy_regions": len(chunk_rows)}
    return artifact_rows + chunk_rows, string_rows, summary


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def run_firmware_scan(case_path: str, evidence_id: int) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "firmware:scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=20, message="解析固件容器、熵、内嵌文件和敏感字符串")
    suffix = path.suffix.lower()
    container_rows = []
    metadata: dict[str, Any] = {}
    extracted_path = ""
    data = b""
    source_name = path.name
    try:
        if looks_like_uf2(path):
            data, container_rows, metadata, extracted_path = parse_uf2(path, output_dir)
            source_name += ":uf2"
        elif suffix == ".hex":
            data, container_rows, metadata, extracted_path = parse_intel_hex(path, output_dir)
            source_name += ":intelhex"
        else:
            data = path.read_bytes()
            metadata = {"container": "raw-binary", "bytes": len(data)}
        if not data:
            raise ValueError(metadata.get("error") or "未能提取固件数据")
        structure_rows, string_rows, scan_summary = scan_firmware_bytes(data, source_name)
        metadata.update(scan_summary)
        outputs = [
            ("firmware_structure.jsonl", structure_rows, "Firmware Embedded Structure"),
            ("firmware_strings.jsonl", string_rows, "Firmware Interesting Strings"),
            ("firmware_container.jsonl", container_rows, "Firmware Container Records"),
        ]
        artifacts = []
        total_rows = 0
        for filename, rows, name in outputs:
            output_path = output_dir / filename
            write_jsonl(output_path, rows)
            cur = conn.execute(
                """
                INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json)
                VALUES(?,?,?,?,?,?,?,?,?,?)
                """,
                (case_id, evidence_id, job_id, "firmware_analysis", "firmware-static", name, len(rows), str(output_path), utc_now(), json.dumps(metadata, ensure_ascii=False)),
            )
            artifacts.append({"artifact_id": int(cur.lastrowid), "name": name, "row_count": len(rows)})
            total_rows += len(rows)
        conn.commit()
        final = {"output_dir": str(output_dir), "artifacts": artifacts, "total_rows": total_rows, "extracted_path": extracted_path, **metadata}
        update_job(conn, job_id, status="completed", progress=100, message=f"完成，{metadata.get('bytes', 0)} 字节，{total_rows} 行", result=final)
        return {"job_id": job_id, "status": "completed", **final}
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="固件分析失败", error=str(exc)[-4000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-4000:]}

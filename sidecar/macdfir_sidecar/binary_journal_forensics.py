from __future__ import annotations

import hashlib
import json
import re
import string
from collections import Counter
from pathlib import Path
from typing import Any

from .db import connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job
from .xor_encoding import xor_embedded_string_candidates

PRINTABLE = set(bytes(string.printable, "ascii")) - set(b"\x0b\x0c")


def printable_strings(data: bytes, min_length: int = 8) -> list[str]:
    output = []
    for match in re.finditer(rb"[\x20-\x7e]{%d,160}" % min_length, data):
        output.append(match.group(0).decode("ascii", "replace"))
    return output


def trailing_uniform_byte(record: bytes) -> int | None:
    if len(record) < 8:
        return None
    tail = record[-1]
    count = 1
    for byte in reversed(record[:-1]):
        if byte != tail:
            break
        count += 1
    return tail if count >= 4 else None


def infer_fixed_layout(data: bytes) -> dict[str, Any] | None:
    best = None
    for record_size in (32, 48, 64, 80, 96, 128, 256):
        if len(data) % record_size or len(data) // record_size < 5 or len(data) // record_size > 100000:
            continue
        records = [data[index:index + record_size] for index in range(0, len(data), record_size)]
        for endian in ("big", "little"):
            for seq_offset in range(0, min(28, record_size - 4), 4):
                values = [int.from_bytes(record[seq_offset:seq_offset + 4], endian) for record in records]
                if len(set(values)) < len(values) * 0.8 or max(values) > 2**31:
                    continue
                increments = sum(1 for left, right in zip(values, values[1:]) if right - left == 1)
                ratio = increments / max(1, len(values) - 1)
                if ratio < 0.65:
                    continue
                prefix = [record[:seq_offset] for record in records]
                prefix_constant = bool(seq_offset) and len(set(prefix)) == 1
                if not prefix_constant:
                    continue
                score = ratio * 100 + seq_offset + min(record_size, 128) / 128
                if best is None or score > best["score"]:
                    best = {
                        "score": score,
                        "record_size": record_size,
                        "record_count": len(records),
                        "sequence_offset": seq_offset,
                        "endianness": endian,
                        "increment_ratio": ratio,
                        "magic_hex": prefix[0].hex(),
                        "sequences": values,
                        "records": records,
                    }
    return best


def text_log_missing_sequences(directory: Path, binary_sequences: set[int], max_files: int = 80) -> tuple[set[int], list[str]]:
    observed: set[int] = set()
    sources: list[str] = []
    candidates = []
    if directory.is_file():
        candidates = list(directory.parent.glob("*.log")) + list(directory.parent.glob("*.txt"))
    elif directory.is_dir():
        candidates = list(directory.rglob("*.log")) + list(directory.rglob("*.txt"))
    for path in sorted(set(candidates))[:max_files]:
        try:
            if path.stat().st_size > 20 * 1024 * 1024:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        found = {int(value) for value in re.findall(r"(?i)(?:tx|seq|sequence|transaction)[_#:-]?\s*0*(\d{1,10})", text)}
        if len(found) >= 5:
            observed.update(found)
            sources.append(str(path))
    missing = set()
    if observed:
        relevant = set(range(min(binary_sequences), max(binary_sequences) + 1)) & binary_sequences
        for sequence in sorted(binary_sequences - observed):
            if min(observed) <= sequence <= max(observed) or sequence in relevant:
                missing.add(sequence)
    return missing, sources


def analyze_binary_journal_file(path: Path, output_dir: Path) -> list[dict[str, Any]]:
    try:
        data = path.read_bytes()
    except OSError:
        return []
    if len(data) < 160 or len(data) > 256 * 1024 * 1024:
        return []
    layout = infer_fixed_layout(data)
    if not layout:
        return []
    records = layout.pop("records")
    sequences = layout.pop("sequences")
    layout.pop("score", None)
    record_size = int(layout["record_size"])
    seq_offset = int(layout["sequence_offset"])
    sequence_set = set(sequences)
    full_range = set(range(min(sequences), max(sequences) + 1)) if sequences else set()
    internal_missing = sorted(full_range - sequence_set)
    text_missing, text_sources = text_log_missing_sequences(path, sequence_set)
    padding_values = [trailing_uniform_byte(record) for record in records]
    padding_mode = next((value for value, _ in Counter(item for item in padding_values if item is not None).most_common(1)), 0)
    record_dir = output_dir / "binary_journal_records" / hashlib.sha256(str(path).encode()).hexdigest()[:12]
    record_dir.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = [{
        "kind": "binary_journal_layout",
        "file": str(path),
        "file_size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        **layout,
        "sequence_min": min(sequences) if sequences else 0,
        "sequence_max": max(sequences) if sequences else 0,
        "internal_missing_sequences": internal_missing[:200],
        "text_log_missing_sequences": sorted(text_missing)[:200],
        "text_log_sources": text_sources[:20],
        "manual_next_step": "Fixed-size record layout inferred from repeated constant prefix and monotonically incrementing sequence values. Validate endianness, offsets and record size against hexdumps before treating decoded content as authoritative.",
    }]
    interesting_sequences = set(text_missing) | set(internal_missing)
    for index, (record, sequence) in enumerate(zip(records, sequences)):
        payload = record[seq_offset + 4:]
        padding = padding_values[index]
        padding_anomaly = padding is not None and padding != padding_mode
        direct_strings = printable_strings(payload)
        xor_candidates = xor_embedded_string_candidates(payload, 3)
        interesting = bool(xor_candidates) or sequence in interesting_sequences or padding_anomaly
        if not interesting:
            continue
        export_path = record_dir / f"record_{sequence:06d}.bin"
        export_path.write_bytes(record)
        xor_rows = []
        for key, plaintext, used_rot13, score, fragment_offset in xor_candidates:
            xor_rows.append({
                "xor_key": key,
                "xor_key_hex": f"0x{key:02x}",
                "used_rot13": used_rot13,
                "score": score,
                "fragment_offset": fragment_offset,
                "plaintext": plaintext.decode("utf-8", "replace"),
                "flags": re.findall(r"[A-Za-z0-9_]{2,32}\{[^\r\n}]{3,160}\}", plaintext.decode("utf-8", "replace")),
            })
        decoded_export = ""
        if xor_rows:
            decoded_path = record_dir / f"record_{sequence:06d}.xor-decoded.txt"
            decoded_path.write_text("\n\n".join(f"key={row['xor_key_hex']} offset={row['fragment_offset']} score={row['score']:.2f}\n{row['plaintext']}" for row in xor_rows), encoding="utf-8")
            decoded_export = str(decoded_path)
        rows.append({
            "kind": "binary_journal_record",
            "file": str(path),
            "record_index": index,
            "record_offset": index * record_size,
            "record_size": record_size,
            "sequence": sequence,
            "sha256": hashlib.sha256(record).hexdigest(),
            "magic_hex": record[:seq_offset].hex(),
            "payload_offset_in_record": seq_offset + 4,
            "padding_byte": padding,
            "common_padding_byte": padding_mode,
            "padding_anomaly": padding_anomaly,
            "missing_from_text_log": sequence in text_missing,
            "missing_from_binary_sequence": sequence in internal_missing,
            "direct_strings": direct_strings[:20],
            "xor_decoded_candidates": xor_rows,
            "record_export": str(export_path),
            "decoded_export": decoded_export,
            "manual_next_step": "Carved fixed-size journal record. If padding is anomalous, compare it with the common padding byte as known plaintext to validate the XOR key; then inspect the raw record export and decoded candidates manually. Sequence gaps indicate possible deletion/tampering, not proof by themselves.",
        })
    return rows


def target_binary_files(target: Path, max_files: int = 100) -> list[Path]:
    suffixes = {".bin", ".raw", ".dat", ".journal", ".img"}
    if target.is_file():
        return [target] if target.suffix.lower() in suffixes or "journal" in target.name.lower() else []
    files = []
    for path in sorted(target.rglob("*")):
        if len(files) >= max_files:
            break
        if not path.is_file() or path.suffix.lower() not in suffixes and "journal" not in path.name.lower():
            continue
        try:
            if 160 <= path.stat().st_size <= 256 * 1024 * 1024:
                files.append(path)
        except OSError:
            pass
    return files


def write_binary_journal_handoff(output_dir: Path, rows: list[dict[str, Any]]) -> None:
    lines = ["# Binary journal analyst handoff", ""]
    for row in rows:
        if row.get("kind") == "binary_journal_layout":
            lines.append(f"- `{row['file']}`: {row['record_count']} × {row['record_size']} bytes, sequences {row['sequence_min']}..{row['sequence_max']}, text-log gaps {row.get('text_log_missing_sequences') or 'none'}")
        elif row.get("kind") == "binary_journal_record":
            lines.append(f"  - sequence `{row['sequence']}` at `{row['record_export']}` (offset `{row['record_offset']}`, sha256 `{row['sha256']}`)")
            for candidate in row.get("xor_decoded_candidates") or []:
                lines.append(f"    - XOR `{candidate['xor_key_hex']}` candidate: `{candidate['plaintext'][:200]}`")
    (output_dir / "binary_journal_analyst_handoff.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def run_binary_journal_scan(case_path: str, evidence_id: int, max_files: int = 100) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    target = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "binary-journal:scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=30, message="分析固定长度二进制日志")
    files = target_binary_files(target, max_files=max_files)
    rows: list[dict[str, Any]] = []
    for path in files:
        try:
            rows.extend(analyze_binary_journal_file(path, output_dir))
        except Exception as exc:
            rows.append({"kind": "binary_journal_error", "file": str(path), "error": str(exc)[:400]})
    rows_path = output_dir / "rows.jsonl"
    with rows_path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    if rows:
        write_binary_journal_handoff(output_dir, rows)
    cur = conn.execute(
        "INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (case_id, evidence_id, job_id, "binary_journal", "builtin", "Binary Journal Reconstruction", len(rows), str(rows_path), utc_now(), json.dumps({"files": len(files)}, ensure_ascii=False)),
    )
    conn.commit()
    result = {"artifact_id": int(cur.lastrowid), "files": len(files), "rows": len(rows), "output_dir": str(output_dir)}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{len(rows)} 行二进制日志证据", result=result)
    return {"status": "completed", "job_id": job_id, **result}

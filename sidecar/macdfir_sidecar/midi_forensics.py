from __future__ import annotations

import json
import re
import struct
from pathlib import Path
from typing import Any

from .db import connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

PRINTABLE = set(range(32, 127))
FLAG_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]{1,30}\{[^\r\n}]{3,200}\}")
META_TYPES = {0x01: "text", 0x02: "copyright", 0x03: "track_name", 0x04: "instrument", 0x05: "lyric", 0x06: "marker", 0x07: "cue"}


def read_varlen(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    start = offset
    while offset < len(data) and offset - start < 4:
        byte = data[offset]
        offset += 1
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            return value, offset
    return value, offset


def parse_midi(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    if len(data) < 14 or not data.startswith(b"MThd"):
        raise ValueError("not a MIDI file")
    header_len = struct.unpack_from(">I", data, 4)[0]
    fmt, track_count, division = struct.unpack_from(">HHH", data, 8)
    tracks = []
    pos = 8 + header_len
    for track_index in range(track_count):
        if pos + 8 > len(data) or data[pos:pos + 4] != b"MTrk":
            break
        length = struct.unpack_from(">I", data, pos + 4)[0]
        raw = data[pos + 8:pos + 8 + length]
        tracks.append({"index": track_index, "offset": pos + 8, "length": length, "raw": raw})
        pos += 8 + length
    return {"format": fmt, "track_count": track_count, "division": division, "tracks": tracks, "size": len(data)}


def parse_track_events(raw: bytes) -> tuple[list[dict[str, Any]], list[str]]:
    events = []
    meta_texts = []
    offset = 0
    absolute = 0
    running_status = 0
    while offset < len(raw) and len(events) < 200000:
        delta, offset = read_varlen(raw, offset)
        absolute += delta
        if offset >= len(raw):
            break
        status = raw[offset]
        if status < 0x80:
            if not running_status:
                offset += 1
                continue
            status = running_status
        else:
            offset += 1
            if status < 0xF0:
                running_status = status
        if status == 0xFF:
            if offset + 2 > len(raw):
                break
            meta_type = raw[offset]
            length, cursor = read_varlen(raw, offset + 1)
            payload = raw[cursor:cursor + length]
            offset = min(len(raw), cursor + length)
            text = payload.decode("latin-1", "replace")
            kind = META_TYPES.get(meta_type, f"meta_{meta_type:x}")
            events.append({"tick": absolute, "type": "meta", "meta_type": kind, "text": text[:1000], "length": length})
            if meta_type in META_TYPES and text.strip():
                meta_texts.append(text.strip())
            if meta_type == 0x2F:
                break
            continue
        if status in {0xF0, 0xF7}:
            length, cursor = read_varlen(raw, offset)
            payload = raw[cursor:cursor + length]
            offset = min(len(raw), cursor + length)
            events.append({"tick": absolute, "type": "sysex", "status_hex": hex(status), "length": length, "payload_hex": payload[:128].hex()})
            continue
        event_type = status & 0xF0
        channel = status & 0x0F
        needed = 1 if event_type in {0xC0, 0xD0} else 2
        if offset + needed > len(raw):
            break
        params = list(raw[offset:offset + needed])
        offset += needed
        row = {"tick": absolute, "type": f"midi_{event_type:x}", "channel": channel, "params": params}
        if event_type in {0x80, 0x90} and len(params) == 2:
            row.update({"note": params[0], "velocity": params[1], "note_on": event_type == 0x90 and params[1] > 0})
        events.append(row)
    return events, meta_texts


def printable_runs(values: list[int], minimum: int = 8) -> list[str]:
    runs = []
    current = []
    for value in values:
        if value in PRINTABLE:
            current.append(chr(value))
        else:
            if len(current) >= minimum:
                runs.append("".join(current))
            current = []
    if len(current) >= minimum:
        runs.append("".join(current))
    return runs



def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    import math
    return -sum((text.count(char) / len(text)) * math.log2(text.count(char) / len(text)) for char in set(text))


def interesting_encoded_text(text: str) -> bool:
    if FLAG_RE.search(text) or "flag" in text.lower() or "{" in text or "}" in text:
        return True
    compact = "".join(char for char in text if char.isprintable())
    if not 10 <= len(compact) <= 240:
        return False
    alnum_ratio = sum(char.isalnum() for char in compact) / len(compact)
    return alnum_ratio >= 0.72 and shannon_entropy(compact) >= 3.5

def scan_midi(path: Path) -> dict[str, Any]:
    parsed = parse_midi(path)
    rows = []
    candidates = []
    for track in parsed["tracks"]:
        raw = track["raw"]
        events, meta_texts = parse_track_events(raw)
        rows.append({"kind": "midi_track", "track": track["index"], "offset": track["offset"], "length": track["length"], "events": len(events), "meta_text_count": len(meta_texts)})
        for text in meta_texts:
            rows.append({"kind": "midi_meta_text", "track": track["index"], "text": text, "flags": FLAG_RE.findall(text)})
            candidates.append(text)
        notes = [event.get("note", 0) for event in events if event.get("type") in {"midi_90", "midi_80"} and event.get("note") is not None]
        velocities = [event.get("velocity", 0) for event in events if event.get("type") == "midi_90"]
        for label, values in [("note_pitch_ascii", notes), ("note_velocity_ascii", velocities)]:
            for direction, seq in [("forward", values), ("reverse", list(reversed(values)))]:
                for run in printable_runs(seq):
                    if not interesting_encoded_text(run):
                        continue
                    rows.append({"kind": "midi_encoded_ascii_candidate", "track": track["index"], "encoding": label, "direction": direction, "text": run, "entropy": round(shannon_entropy(run), 3), "flags": FLAG_RE.findall(run)})
                    candidates.extend([run, run[::-1]])
        # CTF MIDI files are often deliberately malformed: note-like printable bytes
        # can be embedded as alternating byte/zero pairs even when strict event parsing stops.
        prefix_values = []
        for index in range(0, min(len(raw) - 1, 1024)):
            if raw[index] in PRINTABLE and raw[index + 1] == 0:
                prefix_values.append(raw[index])
        for direction, seq in [("forward", prefix_values), ("reverse", list(reversed(prefix_values)))]:
            text = "".join(chr(value) for value in seq)
            for match in FLAG_RE.finditer(text):
                rows.append({"kind": "midi_encoded_flag", "track": track["index"], "encoding": "printable-byte-zero-pairs", "direction": direction, "text": match.group(0), "flags": [match.group(0)]})
                candidates.append(match.group(0))
            if len(text) >= 12 and interesting_encoded_text(text):
                rows.append({"kind": "midi_encoded_ascii_candidate", "track": track["index"], "encoding": "printable-byte-zero-pairs", "direction": direction, "text": text[:500], "entropy": round(shannon_entropy(text), 3), "flags": FLAG_RE.findall(text)})
    flags = sorted({flag for row in rows for flag in row.get("flags", [])})
    summary = {"tracks": len(parsed["tracks"]), "format": parsed["format"], "division": parsed["division"], "rows": len(rows), "ascii_candidates": sum(row.get("kind") == "midi_encoded_ascii_candidate" for row in rows), "flags": flags}
    return {"rows": rows, "summary": summary}


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def run_midi_scan(case_path: str, evidence_id: int) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    target = Path(evidence["path"]).expanduser().resolve()
    files = [target] if target.is_file() else sorted(path for path in target.rglob("*") if path.suffix.lower() in {".mid", ".midi"})[:200]
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "midi:scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=30, message="解析 MIDI tracks、meta、音高/力度隐蔽编码")
    try:
        all_rows = []
        flags = []
        for file_path in files:
            try:
                result = scan_midi(file_path)
            except Exception as exc:
                all_rows.append({"kind": "midi_error", "file": str(file_path), "error": str(exc)})
                continue
            for row in result["rows"]:
                row["file"] = str(file_path)
            all_rows.extend(result["rows"])
            flags.extend(result["summary"].get("flags", []))
        output = output_dir / "midi_rows.jsonl"
        write_jsonl(output, all_rows)
        summary = {"files": len(files), "rows": len(all_rows), "flags": sorted(set(flags))}
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (case_id, evidence_id, job_id, "midi_forensics", "midi-forensics", "MIDI Forensics", len(all_rows), str(output), utc_now(), json.dumps(summary, ensure_ascii=False)),
        )
        conn.commit()
        final = {"artifact_id": int(cur.lastrowid), "row_count": len(all_rows), "output_dir": str(output_dir), **summary}
        update_job(conn, job_id, status="completed", progress=100, message=f"完成，{len(files)} 个 MIDI", result=final)
        return {"job_id": job_id, "status": "completed", **final}
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="MIDI 分析失败", error=str(exc)[-4000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-4000:]}

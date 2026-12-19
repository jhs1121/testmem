from __future__ import annotations

import base64
import codecs
import hashlib
import json
import re
from pathlib import Path
from typing import Any

from .db import connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

TEXT_EXTENSIONS = {".txt", ".log", ".csv", ".tsv", ".json", ".xml", ".html", ".htm", ".md", ".ini", ".conf", ".yaml", ".yml", ".ps1", ".sh", ".bat", ".cmd", ".js", ".py", ".php", ".sql", ".eml"}
FLAG_RE = re.compile(r"[A-Za-z0-9_]{2,32}\{[^\r\n}]{3,160}\}")
URL_RE = re.compile(r"https?://[^\s\"'<>]+")


def printable_score(data: bytes) -> float:
    if not data:
        return 0.0
    return sum(byte in b"\t\n\r" or 32 <= byte < 127 for byte in data) / len(data)


def meaningful_decoded(data: bytes) -> bool:
    if len(data) < 3 or printable_score(data) < 0.82:
        return False
    text = data.decode("utf-8", "replace")
    alpha = sum(character.isalpha() for character in text)
    if len(text) <= 12:
        return alpha >= 3
    return alpha >= 4 and (alpha / max(1, len(text)) >= 0.35 or URL_RE.search(text) or FLAG_RE.search(text) or " " in text)


def plaintext_quality(text: str) -> float:
    if not text:
        return 0.0
    printable = sum(character.isprintable() or character in "\t\n\r" for character in text) / len(text)
    letters = sum(character.isalpha() for character in text) / len(text)
    spaces = text.count(" ") / len(text)
    alpha_count = max(1, sum(character.isalpha() for character in text))
    vowels = sum(character.lower() in "aeiou" for character in text) / alpha_count
    common = sum(text.lower().count(word) for word in (" the ", " flag", "ctf{", "this ", " is ", "http", "password", "stage", "secret", "evidence"))
    weird = sum((not character.isprintable()) and character not in "\t\n\r" for character in text) / len(text)
    return printable * 3 + letters * 1.5 + spaces * 2 + min(vowels, 0.45) * 2 + common * 8 - weird * 5


def xor_transform_candidates(data: bytes, max_candidates: int = 3) -> list[tuple[int, bytes, bool, float]]:
    candidates = []
    if not (4 <= len(data) <= 10000):
        return candidates
    for key in range(1, 256):
        transformed = bytes(byte ^ key for byte in data)
        if not meaningful_decoded(transformed):
            continue
        text = transformed.decode("latin-1", "replace")
        rotated = codecs.decode(text, "rot_13")
        plain_score = plaintext_quality(text)
        rot_score = plaintext_quality(rotated)
        use_rot = rot_score > plain_score + 4
        output_text = rotated if use_rot else text
        score = max(plain_score, rot_score)
        if score >= 8:
            candidates.append((key, output_text.encode("latin-1", "replace"), use_rot, score))
    ranked = sorted(candidates, key=lambda item: item[3], reverse=True)
    if len(ranked) > 1 and ranked[0][3] - ranked[-1][3] > 20:
        return ranked[:1]
    return ranked[:max_candidates]


def xor_embedded_string_candidates(data: bytes, max_candidates: int = 3) -> list[tuple[int, bytes, bool, float, int]]:
    """Brute-force one-byte XOR and score printable strings embedded in noisy data."""
    candidates = []
    if not (4 <= len(data) <= 1024 * 1024):
        return candidates
    sample = data[:8192]
    for key in range(1, 256):
        transformed = bytes(byte ^ key for byte in sample)
        for match in re.finditer(rb"[\x20-\x7e\t\r\n]{12,512}", transformed):
            fragment = match.group(0)
            text = fragment.decode("latin-1", "replace")
            rotated = codecs.decode(text, "rot_13")
            plain_score = plaintext_quality(text)
            rot_score = plaintext_quality(rotated)
            use_rot = rot_score > plain_score + 4
            output_text = rotated if use_rot else text
            score = max(plain_score, rot_score)
            if score >= 10:
                candidates.append((key, output_text.encode("latin-1", "replace"), use_rot, score, match.start()))
    candidates.sort(key=lambda item: item[3], reverse=True)
    best = []
    seen = set()
    for candidate in candidates:
        signature = candidate[1][:120]
        if signature in seen:
            continue
        seen.add(signature)
        best.append(candidate)
        if len(best) >= max_candidates:
            break
    if len(best) > 1 and best[0][3] - best[-1][3] > 20:
        return best[:1]
    return best


def add_xor_decodes(rows: list[dict[str, Any]], output_dir: Path, source: Path, offset: int, base_transform: str, encoded: str, decoded: bytes, max_rows: int) -> None:
    for key, plaintext, used_rot13, score in xor_transform_candidates(decoded):
        suffix = f"{base_transform}+xor-0x{key:02x}" + ("+rot13" if used_rot13 else "")
        add_decode(rows, output_dir, source, offset, suffix, encoded, plaintext, f"Single-byte XOR brute-force candidate ranked by printable/English structure (score {score:.2f}); validate key and plaintext manually because short inputs can produce coincidental decodes.")
        if len(rows) >= max_rows:
            return


def decode_binary_bits(bits: str) -> list[tuple[int, bytes]]:
    output = []
    for shift in range(8):
        usable = len(bits) - shift
        usable -= usable % 8
        if usable < 8:
            continue
        try:
            output.append((shift, bytes(int(bits[shift + index:shift + index + 8], 2) for index in range(0, usable, 8))))
        except ValueError:
            pass
    return output


def add_decode(rows: list[dict[str, Any]], output_dir: Path, source: Path, offset: int, transform: str, encoded: str, decoded: bytes, note: str = "") -> None:
    if not meaningful_decoded(decoded):
        return
    digest = hashlib.sha256(decoded).hexdigest()
    export_dir = output_dir / "decoded_transforms"
    export_dir.mkdir(parents=True, exist_ok=True)
    export_path = export_dir / f"{digest[:16]}_{transform}.bin"
    if not export_path.exists():
        export_path.write_bytes(decoded)
    text = decoded.decode("utf-8", "replace")
    rows.append({
        "kind": "text_transform_decode",
        "file": str(source),
        "source_offset": offset,
        "transform": transform,
        "encoded_preview": encoded[:240],
        "encoded_length": len(encoded),
        "decoded_sha256": hashlib.sha256(decoded).hexdigest(),
        "decoded_size": len(decoded),
        "decoded_text": text[:2000],
        "printable_ratio": round(printable_score(decoded), 4),
        "urls": URL_RE.findall(text),
        "flag_candidates": FLAG_RE.findall(text),
        "exported_path": str(export_path),
        "manual_next_step": "This is a deterministic text-encoding transform, not proof of intent. Compare source offset/context and neighboring fragments manually; concatenate split fragments only when spacing or surrounding markup justifies it. " + note,
    })


def scan_text_file(path: Path, output_dir: Path, max_rows: int = 120) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        data = path.read_bytes()
    except OSError:
        return rows
    if len(data) > 16 * 1024 * 1024 or b"\x00" in data[:4096]:
        return rows
    text = data.decode("utf-8", "replace")

    for match in re.finditer(r"(?<![01])([01]{16,10000})(?![01])", text):
        bits = match.group(1)
        for shift, decoded in decode_binary_bits(bits):
            add_decode(rows, output_dir, path, match.start(1), "binary-ascii" + (f"-shift{shift}" if shift else ""), bits, decoded, "Long 0/1 runs are decoded bit-by-bit; partial or overwritten bits may need manual reconstruction.")
            if len(rows) >= max_rows:
                return rows

    for match in re.finditer(r"(?<![0-9A-Fa-f])([0-9A-Fa-f]{16,10000})(?![0-9A-Fa-f])", text):
        token = match.group(1)
        if len(token) % 2:
            token = token[:-1]
        try:
            decoded = bytes.fromhex(token)
        except ValueError:
            continue
        add_decode(rows, output_dir, path, match.start(1), "hex", match.group(1), decoded)
        add_xor_decodes(rows, output_dir, path, match.start(1), "hex", match.group(1), decoded, max_rows)
        if len(rows) >= max_rows:
            return rows

    for match in re.finditer(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{16,10000}={0,2})(?![A-Za-z0-9+/=])", text):
        token = match.group(1)
        try:
            decoded = base64.b64decode(token, validate=True)
        except Exception:
            continue
        add_decode(rows, output_dir, path, match.start(1), "base64", token, decoded)
        add_xor_decodes(rows, output_dir, path, match.start(1), "base64", token, decoded, max_rows)
        if len(rows) >= max_rows:
            return rows

    for match in re.finditer(r"(?<![0-9])([0-9]{2,3}(?:[ ,;:-]+[0-9]{2,3}){4,200})(?![0-9])", text):
        parts = [int(value) for value in re.findall(r"[0-9]{2,3}", match.group(1))]
        if all(0 <= value <= 255 for value in parts):
            add_decode(rows, output_dir, path, match.start(1), "decimal-ascii", match.group(1), bytes(parts))
        if len(rows) >= max_rows:
            return rows

    binary_parts = [str(row.get("decoded_text") or "") for row in rows if str(row.get("transform") or "").startswith("binary-ascii") and row.get("file") == str(path)]
    if len(binary_parts) > 1:
        combined = " ".join(part.strip() for part in binary_parts if part.strip()).encode()
        add_decode(rows, output_dir, path, 0, "binary-ascii-concatenated", "", combined, "Adjacent binary fragments are joined only as an analyst convenience; inspect original spacing/offsets before treating the combined phrase as exact plaintext.")

    cache_ref_times = []
    for line in text.splitlines()[:20000]:
        if "CACHE-REF=" in line:
            timestamp_match = re.match(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)", line)
            if timestamp_match:
                try:
                    from datetime import datetime, timezone
                    cache_ref_times.append(datetime.strptime(timestamp_match.group(1), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
                except ValueError:
                    pass
    for line_number, line in enumerate(text.splitlines()[:20000], 1):
        trace_match = re.search(r"X-TRACE=([A-Za-z0-9+/]{8,1000}={0,2})", line)
        if not trace_match:
            continue
        token = trace_match.group(1)
        try:
            decoded_trace = base64.b64decode(token, validate=True)
        except Exception:
            continue
        before_count = len(rows)
        add_decode(rows, output_dir, path, text.find(line), "x-trace-base64", token, decoded_trace, "X-TRACE values often include decoys. Use timestamp ordering and nearby CACHE-REF/incident markers before selecting the operative trace.")
        if len(rows) > before_count:
            row = rows[-1]
            row["kind"] = "x_trace_decode"
            row["line_number"] = line_number
            timestamp_match = re.match(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)", line)
            if timestamp_match:
                row["timestamp_text"] = timestamp_match.group(1)
                try:
                    from datetime import datetime, timezone
                    event_epoch = datetime.strptime(timestamp_match.group(1), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
                    row["near_cache_ref"] = any(0 <= event_epoch - marker_epoch <= 15 for marker_epoch in cache_ref_times)
                except ValueError:
                    pass
        if len(rows) >= max_rows:
            return rows

    for line_number, line in enumerate(text.splitlines()[:5000], 1):
        stripped = line.strip()
        if len(stripped) < 12 or len(stripped) > 4000 or not re.fullmatch(r"[A-Za-z0-9 ,.;:_{}\[\]()!@#$%^&*+=?/\\|-]+", stripped):
            continue
        rotated = codecs.decode(stripped, "rot_13")
        if rotated != stripped and any(token in rotated.lower() for token in ("flag", "http", "the ", "password", "secret")):
            add_decode(rows, output_dir, path, text.find(line), "rot13", stripped, rotated.encode())
        if len(rows) >= max_rows:
            break
    return rows


def target_files(target: Path, max_files: int = 300) -> list[Path]:
    if target.is_file():
        return [target]
    files = []
    for path in sorted(target.rglob("*")):
        if len(files) >= max_files:
            break
        if not path.is_file():
            continue
        try:
            if path.stat().st_size <= 16 * 1024 * 1024 and (path.suffix.lower() in TEXT_EXTENSIONS or path.name.lower() in {"readme", "note", "notes"}):
                files.append(path)
        except OSError:
            pass
    return files


def write_transform_handoff(output_dir: Path, rows: list[dict[str, Any]]) -> None:
    if not rows:
        return
    lines = [
        "# Text Transform Analyst Handoff",
        "",
        f"- decoded candidates: {len(rows)}",
        "",
        "Decoded outputs are deterministic hypotheses exported byte-for-byte under `decoded_transforms/`; inspect source offsets/context before concatenating fragmented text or submitting decoded strings.",
        "",
        "| file | offset | transform | decoded | export |",
        "|---|---:|---|---|---|",
    ]
    for row in rows[:200]:
        decoded = str(row.get("decoded_text") or "").replace("|", "\\|").replace("\n", " ")[:160]
        lines.append(f"| `{row.get('file')}` | {row.get('source_offset')} | `{row.get('transform')}` | {decoded} | `{row.get('exported_path')}` |")
    (output_dir / "text_transform_analyst_handoff.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    summary = {"kind": "text_transform_handoff", "rows": len(rows), "urls": sorted({url for row in rows for url in row.get("urls", [])}), "flag_candidates": sorted({flag for row in rows for flag in row.get("flag_candidates", [])})}
    (output_dir / "text_transform_analyst_handoff.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")


def run_text_transform_scan(case_path: str, evidence_id: int, max_files: int = 300) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    target = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "text-transform:scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=30, message="扫描文本编码变换")
    rows: list[dict[str, Any]] = []
    files = target_files(target, max_files=max_files)
    for path in files:
        try:
            rows.extend(scan_text_file(path, output_dir))
        except Exception as exc:
            rows.append({"kind": "text_transform_error", "file": str(path), "error": str(exc)[:300]})
        if len(rows) >= 500:
            break
    rows_path = output_dir / "rows.jsonl"
    with rows_path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    write_transform_handoff(output_dir, rows)
    cur = conn.execute(
        "INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (case_id, evidence_id, job_id, "text_transform_decodings", "builtin", "Text Transform Decodings", len(rows), str(rows_path), utc_now(), json.dumps({"files": len(files)}, ensure_ascii=False)),
    )
    conn.commit()
    result = {"artifact_id": int(cur.lastrowid), "files": len(files), "rows": len(rows), "output_dir": str(output_dir)}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{len(rows)} 个解码候选", result=result)
    return {"status": "completed", "job_id": job_id, **result}

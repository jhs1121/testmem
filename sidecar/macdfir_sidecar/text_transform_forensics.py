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
from .lznt1_codec import lznt1_decompress, rc4_crypt
from .snow_forensics import analyze_snow_text
from .gcode_forensics import analyze_gcode

TEXT_EXTENSIONS = {".txt", ".log", ".csv", ".tsv", ".json", ".xml", ".html", ".htm", ".md", ".ini", ".conf", ".yaml", ".yml", ".ps1", ".sh", ".bat", ".cmd", ".js", ".jse", ".vbs", ".vbe", ".py", ".php", ".sql", ".eml", ".gcode", ".gco", ".nc"}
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


BINARY_FILE_MAGICS = (b"\xff\xd8\xff", b"\x89PNG\r\n\x1a\n", b"PK\x03\x04", b"PK\x05\x06", b"%PDF-", b"\x1f\x8b\x08", b"\x7fELF", b"MZ", b"SQLite format 3\x00", b"7z\xbc\xaf", b"Rar!\x1a\x07")


def binary_file_magic(data: bytes) -> str:
    names = ("jpeg", "png", "zip", "zip-eocd", "pdf", "gzip", "elf", "pe", "sqlite", "7z", "rar")
    for magic, name in zip(BINARY_FILE_MAGICS, names):
        if data.startswith(magic):
            return name
    return ""


def decode_binary_bits(bits: str) -> list[tuple[int, bytes, str]]:
    output = []
    for shift in range(8):
        usable = len(bits) - shift
        usable -= usable % 8
        if usable < 8:
            continue
        try:
            normal = bytes(int(bits[shift + index:shift + index + 8], 2) for index in range(0, usable, 8))
            output.append((shift, normal, "msb-first"))
            reversed_bytes = bytearray()
            for index in range(0, usable, 8):
                chunk = bits[shift + index:shift + index + 8]
                reversed_bytes.append(int(chunk[::-1], 2))
            reversed_output = bytes(reversed_bytes)
            if reversed_output != normal:
                output.append((shift, reversed_output, "lsb-first-per-byte"))
        except ValueError:
            pass
    return output


def add_decode(rows: list[dict[str, Any]], output_dir: Path, source: Path, offset: int, transform: str, encoded: str, decoded: bytes, note: str = "") -> None:
    detected_magic = binary_file_magic(decoded)
    if not meaningful_decoded(decoded) and not detected_magic:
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
        "decoded_file_magic": detected_magic,
        "decoded_text": text[:2000] if meaningful_decoded(decoded) else "",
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

    try:
        snow_rows = analyze_snow_text(data, output_dir / "snow_whitespace", str(path))
        rows.extend(snow_rows)
        if len(rows) >= max_rows:
            return rows[:max_rows]
    except Exception as exc:
        rows.append({"kind": "snow_whitespace_error", "file": str(path), "error": str(exc)[:300]})

    if path.suffix.lower() in {".gcode", ".gco", ".nc"}:
        try:
            rows.extend(analyze_gcode(path, output_dir / "gcode_projection"))
            if len(rows) >= max_rows:
                return rows[:max_rows]
        except Exception as exc:
            rows.append({"kind": "gcode_projection_error", "file": str(path), "error": str(exc)[:300]})

    compact_ascii_bits = re.sub(r"\s+", "", text)
    whole_file_binary = len(compact_ascii_bits) >= 64 and len(compact_ascii_bits) <= 8 * 1024 * 1024 and bool(re.fullmatch(r"[01]+", compact_ascii_bits))
    if whole_file_binary:
        bit_offset = next((index for index, char in enumerate(text) if char in "01"), 0)
        for shift, decoded, bit_order in decode_binary_bits(compact_ascii_bits):
            add_decode(rows, output_dir, path, bit_offset, "binary-ascii-whole-file-" + bit_order + (f"-shift{shift}" if shift else ""), compact_ascii_bits, decoded, "The entire file is an ASCII 0/1 bitstream. Both MSB-first and per-byte bit-reversed decodes are exported when plausible; validate magic bytes, trailing padding and bit order manually before treating the export as the original file.")
            if len(rows) >= max_rows:
                return rows
    for match in re.finditer(r"(?<![01])([01]{16,10000000})(?![01])", text):
        bits = match.group(1)
        if whole_file_binary and bits == compact_ascii_bits:
            continue
        variants = []
        for shift, decoded, bit_order in decode_binary_bits(bits):
            magic_bonus = 20 if binary_file_magic(decoded) else 0
            alignment_prior = 0.25 if shift == 0 and bit_order == "msb-first" else 0
            score = plaintext_quality(decoded.decode("utf-8", "replace")) + magic_bonus + alignment_prior
            variants.append((score, shift, decoded, bit_order))
        variants.sort(key=lambda item: item[0], reverse=True)
        if not variants:
            continue
        selected = variants[:1]
        best_score = variants[0][0]
        for candidate in variants[1:]:
            score, _shift, decoded, _bit_order = candidate
            if binary_file_magic(decoded) or (best_score >= 8 and score >= 8 and best_score - score <= 0.3):
                selected.append(candidate)
        for _score, shift, decoded, bit_order in selected[:2]:
            if shift == 0 and bit_order == "msb-first":
                transform_name = "binary-ascii"
            else:
                transform_name = "binary-ascii-" + bit_order + (f"-shift{shift}" if shift else "")
            add_decode(rows, output_dir, path, match.start(1), transform_name, bits, decoded, "Long 0/1 runs are decoded bit-by-bit; partial or overwritten bits may need manual reconstruction. Alternate bit orders or shifts are emitted only when they are competitive or validate as a file magic, reducing coincidental short-string decodes.")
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

    script_markers = [marker for marker in ("base64Decode", "rc4Decrypt", "lznt1Decompress", "writeBytesToFile", "runHidden", "WScript", "ActiveXObject") if marker.lower() in text.lower()]
    if path.suffix.lower() in {".js", ".jse", ".vbs", ".vbe", ".ps1"} or len(script_markers) >= 2:
        script_dir = output_dir / "script_payload_intermediates"
        payload_exports = []
        for match in re.finditer(r"(?is)(?:var\s+)?([A-Za-z_$][\w$]*)\s*=\s*[\"']([A-Za-z0-9+/\s]{80,2000000}={0,2})[\"']", text):
            variable, token = match.group(1), re.sub(r"\s+", "", match.group(2))
            try:
                payload = base64.b64decode(token + "=" * (-len(token) % 4), validate=False)
            except Exception:
                continue
            if len(payload) < 32:
                continue
            script_dir.mkdir(parents=True, exist_ok=True)
            digest = hashlib.sha256(payload).hexdigest()
            export_path = script_dir / f"{path.stem}-{variable}-{digest[:12]}.bin"
            if not export_path.exists():
                export_path.write_bytes(payload)
            payload_exports.append({"variable": variable, "source_offset": match.start(2), "encoded_length": len(token), "decoded_size": len(payload), "sha256": digest, "export_path": str(export_path), "mz_header": payload.startswith(b"MZ"), "zip_header": payload.startswith(b"PK\x03\x04")})
        hex_keys = []
        for match in re.finditer(r"(?is)bytesFromHex\s*\(\s*[\"']([0-9A-Fa-f]{16,128})[\"']\s*\)", text):
            hex_keys.append({"key_hex": match.group(1).lower(), "key_length_bytes": len(match.group(1)) // 2, "source_offset": match.start(1)})
        chain_order = []
        for marker in ("base64Decode", "rc4Decrypt", "lznt1Decompress", "writeBytesToFile", "runHidden", "runHiddenWait"):
            position = text.lower().find(marker.lower())
            if position >= 0:
                chain_order.append({"marker": marker, "source_offset": position})
        chain_order.sort(key=lambda item: item["source_offset"])
        transformed_payloads = []
        marker_names = {str(item.get("marker") or "").lower() for item in chain_order}
        if payload_exports and hex_keys and "rc4decrypt" in marker_names and "lznt1decompress" in marker_names:
            for payload_row in payload_exports[:10]:
                try:
                    encrypted_payload = Path(payload_row["export_path"]).read_bytes()
                except OSError:
                    continue
                for key_row in hex_keys[:5]:
                    try:
                        key = bytes.fromhex(str(key_row.get("key_hex") or ""))
                        if not key:
                            continue
                        rc4_output = rc4_crypt(encrypted_payload, key)
                        lznt_output = lznt1_decompress(rc4_output)
                        structural_score = 0
                        if lznt_output.startswith(b"MZ"):
                            structural_score += 100
                        if lznt_output.startswith((b"PK\x03\x04", b"\x7fELF")):
                            structural_score += 80
                        printable = sum(byte in b"\t\r\n" or 32 <= byte < 127 for byte in lznt_output[:4096]) / max(1, min(4096, len(lznt_output)))
                        if printable > 0.75:
                            structural_score += 30
                        if len(lznt_output) > len(rc4_output) // 2:
                            structural_score += 10
                        if structural_score < 20:
                            continue
                        script_dir.mkdir(parents=True, exist_ok=True)
                        digest = hashlib.sha256(lznt_output).hexdigest()
                        suffix = ".exe" if lznt_output.startswith(b"MZ") else ".bin"
                        plain_path = script_dir / f"rc4-lznt1-{digest[:12]}{suffix}"
                        if not plain_path.exists():
                            plain_path.write_bytes(lznt_output)
                        rc4_digest = hashlib.sha256(rc4_output).hexdigest()
                        rc4_path = script_dir / f"rc4-only-{rc4_digest[:12]}.bin"
                        if not rc4_path.exists():
                            rc4_path.write_bytes(rc4_output)
                        transformed_payloads.append({"source_variable": payload_row.get("variable", ""), "key_hex": key_row.get("key_hex", ""), "key_sha256": hashlib.sha256(key).hexdigest(), "rc4_sha256": rc4_digest, "rc4_export": str(rc4_path), "lznt1_size": len(lznt_output), "lznt1_sha256": digest, "lznt1_export": str(plain_path), "structural_score": structural_score, "mz_header": lznt_output.startswith(b"MZ"), "zip_header": lznt_output.startswith(b"PK\x03\x04"), "flags": FLAG_RE.findall(lznt_output[:200000].decode("utf-8", "replace"))})
                    except Exception:
                        continue
        if payload_exports or hex_keys or len(chain_order) >= 2:
            rows.append({
                "kind": "script_payload_transform_chain",
                "file": str(path),
                "script_markers": script_markers,
                "base64_payload_exports": payload_exports[:50],
                "hex_key_candidates": hex_keys[:20],
                "transform_chain_order": chain_order,
                "rc4_lznt1_transformed_payloads": transformed_payloads[:20],
                "manual_next_step": "Script payload material was exported without executing the script. Reconstruct the transform chain manually in source order: base64-decoded blobs are opaque ciphertext/compressed data until the keyed RC4/XOR and compression stages are applied; validate magic bytes only after each stage and never run the recovered executable outside a controlled analysis environment.",
            })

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

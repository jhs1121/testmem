from __future__ import annotations

import base64
import gzip
import io
import hashlib
import lzma
import json
import re
import sqlite3
import zipfile
from pathlib import Path
from typing import Any

from .db import connect, get_case_id, utc_now
from .evidence import get_evidence, import_evidence
from .jobs import create_job, update_job

SIGNATURES = [
    (b"PK\x03\x04", "zip", ".zip"),
    (b"7z\xbc\xaf\x27\x1c", "7z", ".7z"),
    (b"Rar!\x1a\x07\x00", "rar4", ".rar"),
    (b"Rar!\x1a\x07\x01\x00", "rar5", ".rar"),
    (b"\x1f\x8b\x08", "gzip", ".gz"),
    (b"\xfd7zXZ\x00", "xz", ".xz"),
    (b"SQLite format 3\x00", "sqlite", ".sqlite"),
    (b"%PDF-", "pdf", ".pdf"),
    (b"\x7fELF", "elf", ".elf"),
    (b"MZ", "pe", ".exe"),
]
MAX_SCAN_BYTES = 512 * 1024 * 1024
MAX_CARVE_BYTES = 1024 * 1024 * 1024


def scan_signatures(path: Path, max_hits: int = 200) -> list[dict[str, Any]]:
    size = min(path.stat().st_size, MAX_SCAN_BYTES)
    overlap = 16
    hits: list[dict[str, Any]] = []
    positions = {signature: [] for signature, _kind, _ext in SIGNATURES}
    absolute = 0
    carry = b""
    with path.open("rb") as handle:
        while absolute < size:
            chunk = carry + handle.read(min(1024 * 1024, size - absolute))
            if not chunk:
                break
            base = absolute - len(carry)
            for signature, kind, extension in SIGNATURES:
                start = 0
                while True:
                    index = chunk.find(signature, start)
                    if index < 0:
                        break
                    position = base + index
                    if 0 <= position < size and position not in positions[signature]:
                        positions[signature].append(position)
                    start = index + 1
            absolute += len(chunk) - len(carry)
            carry = chunk[-overlap:]
            if len(hits) >= max_hits:
                break
    for signature, kind, extension in SIGNATURES:
        for position in positions[signature][:40]:
            hits.append({"kind": "embedded_magic", "offset": position, "offset_hex": hex(position), "embedded_type": kind, "extension": extension, "at_file_start": position == 0})
    hits.sort(key=lambda row: row["offset"])
    return hits[:max_hits]




def precheck_embedded_hit(path: Path, offset: int, kind: str, remaining: int) -> tuple[bool, str]:
    """Reject high-entropy media false positives before creating huge carved files."""
    try:
        with path.open("rb") as handle:
            handle.seek(offset)
            head = handle.read(min(65536, remaining))
    except OSError as exc:
        return False, str(exc)[:200]
    if kind == "pe":
        if len(head) < 0x40 or not head.startswith(b"MZ"):
            return False, "missing MZ header"
        pe_offset = int.from_bytes(head[0x3C:0x40], "little")
        if pe_offset < 0x40 or pe_offset > min(1024 * 1024, remaining - 4):
            return False, "implausible e_lfanew"
        if len(head) >= pe_offset + 24:
            pe_head = head[pe_offset:pe_offset + 24]
        else:
            try:
                with path.open("rb") as handle:
                    handle.seek(offset + pe_offset)
                    pe_head = handle.read(24)
            except OSError:
                return False, "unable to read PE header"
        if len(pe_head) < 24 or not pe_head.startswith(b"PE\x00\x00"):
            return False, "missing PE signature at e_lfanew"
        sections = int.from_bytes(pe_head[6:8], "little")
        optional_size = int.from_bytes(pe_head[20:22], "little")
        if not 1 <= sections <= 96 or optional_size > 1024:
            return False, "implausible COFF section/optional-header counts"
        return True, "pe structure plausible"
    if kind == "gzip":
        if len(head) < 10 or not head.startswith(b"\x1f\x8b\x08"):
            return False, "missing gzip header"
        flags = head[3]
        if flags & 0xE0:
            return False, "reserved gzip flag bits set"
        try:
            with path.open("rb") as handle:
                handle.seek(offset)
                compressed = handle.read(min(1024 * 1024, remaining))
            sample = gzip.decompress(compressed) if len(compressed) < 1024 else b""
            if not sample:
                decompressor = __import__("zlib").decompressobj(16 + __import__("zlib").MAX_WBITS)
                sample = decompressor.decompress(compressed, 1024)
            if not sample:
                return False, "gzip deflate stream produced no data"
        except Exception as exc:
            return False, f"gzip deflate validation failed: {str(exc)[:160]}"
        return True, "gzip deflate stream plausible"
    if kind == "xz":
        try:
            with path.open("rb") as handle:
                handle.seek(offset)
                compressed = handle.read(min(1024 * 1024, remaining))
            decompressor = lzma.LZMADecompressor()
            sample = decompressor.decompress(compressed[: min(len(compressed), 1024 * 1024)], max_length=1024)
            if not sample:
                return False, "xz stream produced no data"
        except Exception as exc:
            return False, f"xz validation failed: {str(exc)[:160]}"
        return True, "xz stream plausible"
    if kind == "elf":
        if len(head) < 20 or not head.startswith(b"\x7fELF"):
            return False, "missing ELF header"
        elf_class, endian = head[4], head[5]
        if elf_class not in {1, 2} or endian not in {1, 2}:
            return False, "invalid ELF class/endianness"
        return True, "elf header plausible"
    if kind == "pdf":
        if not head.startswith(b"%PDF-"):
            return False, "missing PDF header"
        return True, "pdf header plausible"
    return True, "magic-length sufficient"


def validate_carved(path: Path, kind: str) -> dict[str, Any]:
    try:
        if kind == "zip":
            with zipfile.ZipFile(path) as archive:
                members = archive.infolist()
                if not members:
                    return {"valid": False, "reason": "zip has no members"}
                return {"valid": True, "members": len(members), "member_names": [member.filename for member in members[:30]], "encrypted_members": sum(bool(member.flag_bits & 1) for member in members)}
        if kind == "gzip":
            with gzip.open(path, "rb") as handle:
                sample = handle.read(1024)
            return {"valid": bool(sample), "decompressed_preview": sample[:160].decode("utf-8", "replace")}
        if kind == "sqlite":
            conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
            try:
                tables = conn.execute("SELECT name FROM sqlite_master WHERE type='table' LIMIT 30").fetchall()
            finally:
                conn.close()
            return {"valid": bool(tables), "tables": [row[0] for row in tables]}
        if kind in {"pdf", "elf", "pe", "7z", "rar4", "rar5", "xz"}:
            return {"valid": path.stat().st_size > 16, "validation": "magic-only"}
    except Exception as exc:
        return {"valid": False, "reason": str(exc)[:300]}
    return {"valid": False, "reason": "unsupported validation"}


def copy_password_clues(source: Path, output_dir: Path) -> None:
    copied = 0
    current = source.parent
    for depth in range(3):
        for pattern in ("README*", "readme*", "*.txt"):
            for clue in sorted(current.glob(pattern))[:6]:
                if not clue.is_file() or clue.stat().st_size > 512 * 1024:
                    continue
                target = output_dir / f"clue_{abs(hash(str(clue))) & 0xffffff:x}_{clue.name}"
                if not target.exists():
                    try:
                        target.write_bytes(clue.read_bytes())
                        copied += 1
                    except OSError:
                        pass
        if current.parent == current:
            break
        current = current.parent
    try:
        raw = source.read_bytes()[:2 * 1024 * 1024]
        strings = re.findall(rb"[\x20-\x7e]{5,200}", raw)
        interesting = [line.decode("utf-8", "replace") for line in strings if re.search(rb"password|passphrase|secret|key|token", line, re.IGNORECASE)]
        if interesting:
            (output_dir / f"clue_strings_{abs(hash(str(source))) & 0xffffff:x}.txt").write_text("\n".join(interesting[:200]) + "\n", encoding="utf-8")
            copied += 1
    except OSError:
        pass
    if copied:
        (output_dir / "clue_sources.txt").write_text(f"password clue context copied for {source}\n", encoding="utf-8")


ENCODED_SIGNATURES = [
    (b"\xff\xd8\xff", "jpg", ".jpg"),
    (b"\x89PNG\r\n\x1a\n", "png", ".png"),
    (b"GIF87a", "gif", ".gif"),
    (b"GIF89a", "gif", ".gif"),
    (b"PK\x03\x04", "zip", ".zip"),
    (b"%PDF-", "pdf", ".pdf"),
    (b"SQLite format 3\x00", "sqlite", ".sqlite"),
    (b"\x1f\x8b\x08", "gzip", ".gz"),
    (b"RIFF", "riff-media", ".bin"),
    (b"ID3", "mp3", ".mp3"),
]


def encoded_payload_type(data: bytes) -> tuple[str, str]:
    if len(data) >= 12 and data[4:8] == b"ftyp":
        return "mp4", ".mp4"
    for magic, kind, extension in ENCODED_SIGNATURES:
        if data.startswith(magic):
            return kind, extension
    return "", ""


def scan_encoded_media_payloads(path: Path, output_dir: Path, max_rows: int = 20) -> tuple[list[dict[str, Any]], list[str]]:
    rows: list[dict[str, Any]] = []
    exports: list[str] = []
    try:
        size = path.stat().st_size
        if size > 20 * 1024 * 1024:
            return rows, exports
        data = path.read_bytes()
    except OSError:
        return rows, exports
    candidates: list[tuple[str, int, bytes, str, str]] = []
    for match in re.finditer(rb"data:([A-Za-z0-9.+-]+/[A-Za-z0-9.+-]+);base64,([A-Za-z0-9+/=\r\n]{80,})", data):
        candidates.append(("data-uri-base64", match.start(2), match.group(2), match.group(1).decode("ascii", "replace"), ""))
    for match in re.finditer(rb"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{200,}={0,2})(?![A-Za-z0-9+/=])", data):
        candidates.append(("base64-text", match.start(1), match.group(1), "", ""))
    for match in re.finditer(rb"(?<![0-9A-Fa-f])([0-9A-Fa-f]{200,})(?![0-9A-Fa-f])", data):
        candidates.append(("hex-text", match.start(1), match.group(1), "", ""))
    seen=set()
    for method, offset, token, mime, _unused in candidates:
        if len(rows) >= max_rows:
            break
        try:
            compact=re.sub(rb"\s+",b"",token)
            if method.startswith("hex"):
                raw=bytes.fromhex(compact.decode("ascii"))
            else:
                raw=base64.b64decode(compact,validate=True)
        except Exception:
            continue
        kind,extension=encoded_payload_type(raw)
        if not kind or len(raw)<32 or len(raw)>100*1024*1024:
            continue
        digest=hashlib.sha256(raw).hexdigest()
        if digest in seen:
            continue
        seen.add(digest)
        target=output_dir/f"encoded_{digest[:16]}{extension}"
        if not target.exists():
            target.write_bytes(raw)
        rows.append({"kind":"encoded_embedded_payload","file":str(path),"encoding_method":method,"mime_type":mime,"source_offset":offset,"source_offset_hex":hex(offset),"encoded_length":len(token),"decoded_size":len(raw),"decoded_type":kind,"payload_sha256":digest,"exported_path":str(target),"manual_next_step":"Encoded media/container decoded byte-for-byte and exported with source text offset, encoding method, decoded size and SHA256 provenance. Inspect the exported file directly; surrounding application markup/script may explain whether it is a thumbnail, exfiltrated file or embedded payload."})
        exports.append(str(target))
    return rows,exports


def scan_polyglot_file(path: Path, output_dir: Path, max_carves: int = 8) -> tuple[list[dict[str, Any]], list[str]]:
    copy_password_clues(path, output_dir)
    rows: list[dict[str, Any]] = []
    carved_paths: list[str] = []
    hits = scan_signatures(path)
    try:
        if path.read_bytes()[:4].startswith((b"PK\x03\x04", b"PK\x05\x06")) and zipfile.is_zipfile(path):
            # ZIP/OOXML/APK containers naturally contain repeated local-file
            # headers for their members. Treating those member headers as
            # appended polyglot payloads creates misleading duplicate evidence.
            # A PDF/image polyglot does not itself start with PK, so embedded
            # ZIP payloads in those files are still preserved.
            hits = [hit for hit in hits if hit.get("embedded_type") != "zip"]
    except Exception:
        pass
    rows.append({"kind": "polyglot_summary", "file": str(path), "size": path.stat().st_size, "magic_hits": len(hits), "nonzero_magic_hits": sum(not hit["at_file_start"] for hit in hits)})
    rows.extend({**hit, "file": str(path)} for hit in hits)
    encoded_rows, encoded_exports = scan_encoded_media_payloads(path, output_dir)
    rows.extend(encoded_rows)
    carved_paths.extend(encoded_exports)
    carved_count = 0
    carved_spans: list[tuple[int, int]] = []
    for hit in hits:
        if hit["at_file_start"] or carved_count >= max_carves:
            continue
        offset = int(hit["offset"])
        if any(start <= offset < end for start, end in carved_spans):
            continue
        remaining = path.stat().st_size - offset
        if remaining < 16:
            continue
        precheck_ok, precheck_reason = precheck_embedded_hit(path, offset, str(hit["embedded_type"]), remaining)
        hit["precheck"] = precheck_reason
        hit["precheck_passed"] = precheck_ok
        if not precheck_ok:
            continue
        length = min(remaining, MAX_CARVE_BYTES)
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", path.name)[:80]
        carved = output_dir / f"carved_{safe}_{offset:x}{hit['extension']}"
        with path.open("rb") as source, carved.open("wb") as output:
            source.seek(offset)
            left = length
            while left > 0:
                chunk = source.read(min(1024 * 1024, left))
                if not chunk:
                    break
                output.write(chunk)
                left -= len(chunk)
        if hit["embedded_type"] == "zip" and carved.stat().st_size <= 512 * 1024 * 1024:
            try:
                carved_data = carved.read_bytes()
                search = 0
                end_positions = []
                while True:
                    eocd = carved_data.find(b"PK\x05\x06", search)
                    if eocd < 0 or eocd + 22 > len(carved_data):
                        break
                    comment_length = int.from_bytes(carved_data[eocd + 20:eocd + 22], "little")
                    end = eocd + 22 + comment_length
                    if end <= len(carved_data):
                        end_positions.append(end)
                    search = eocd + 4
                if end_positions:
                    carved.write_bytes(carved_data[:end_positions[0]])
            except Exception:
                pass
        validation = validate_carved(carved, str(hit["embedded_type"]))
        row = {"kind": "carved_embedded_file", "file": str(path), "offset": offset, "offset_hex": hex(offset), "embedded_type": hit["embedded_type"], "carved_path": str(carved), "carved_size": carved.stat().st_size, **validation}
        rows.append(row)
        if validation.get("valid"):
            carved_paths.append(str(carved))
            carved_spans.append((offset, offset + carved.stat().st_size))
            carved_count += 1
        else:
            try:
                carved.unlink()
            except OSError:
                pass
    return rows, carved_paths


def target_files(target: Path, max_files: int = 300) -> list[Path]:
    if target.is_file():
        return [target]
    output = []
    for path in sorted(target.rglob("*")):
        if len(output) >= max_files:
            break
        if path.is_file() and path.stat().st_size >= 64 and path.stat().st_size <= MAX_SCAN_BYTES:
            output.append(path)
    return output


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def run_polyglot_scan(case_path: str, evidence_id: int, max_files: int = 300) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    target = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "polyglot:scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=25, message="扫描 polyglot/附加压缩包和嵌入文件魔数")
    try:
        all_rows: list[dict[str, Any]] = []
        child_ids: list[int] = []
        carved_total = 0
        files = target_files(target, max_files=max_files)
        for path in files:
            try:
                rows, carved_paths = scan_polyglot_file(path, output_dir)
            except Exception as exc:
                rows = [{"kind": "polyglot_error", "file": str(path), "error": str(exc)}]
                carved_paths = []
            all_rows.extend(rows)
            for carved in carved_paths:
                try:
                    child = import_evidence(case_path, carved, label=f"{evidence.get('label') or path.name} · embedded@{Path(carved).name}")
                    child_ids.append(int(child["id"]))
                    carved_total += 1
                except Exception:
                    pass
        rows_path = output_dir / "polyglot_rows.jsonl"
        write_jsonl(rows_path, all_rows)
        summary = {"files": len(files), "magic_hits": sum(row.get("kind") == "embedded_magic" for row in all_rows), "carved_valid_files": carved_total, "child_evidence_ids": child_ids}
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (case_id, evidence_id, job_id, "polyglot_forensics", "polyglot-scan", "Polyglot Embedded Files", len(all_rows), str(rows_path), utc_now(), json.dumps(summary, ensure_ascii=False)),
        )
        conn.commit()
        final = {"artifact_id": int(cur.lastrowid), "row_count": len(all_rows), "output_dir": str(output_dir), **summary}
        update_job(conn, job_id, status="completed", progress=100, message=f"完成，{carved_total} 个有效嵌入文件", result=final)
        return {"job_id": job_id, "status": "completed", **final}
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="Polyglot 分析失败", error=str(exc)[-4000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-4000:]}

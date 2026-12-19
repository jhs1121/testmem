from __future__ import annotations

import binascii
import hashlib
import json
import re
import zlib
import subprocess
from pathlib import Path
from typing import Any

from .db import connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

FLAG_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]{1,30}\{[\x20-\x7e]{3,200}\}")
SUSPICIOUS_KEYS = ["/JavaScript", "/JS", "/OpenAction", "/AA", "/Launch", "/EmbeddedFiles", "/Filespec", "/RichMedia", "/SubmitForm", "/ImportData"]
PRINTABLE = set(range(32, 127))


def pdf_unescape(text: bytes) -> bytes:
    output = bytearray()
    index = 0
    while index < len(text):
        byte = text[index]
        if byte != 0x5C or index + 1 >= len(text):
            output.append(byte)
            index += 1
            continue
        nxt = text[index + 1]
        mapping = {ord("n"): 10, ord("r"): 13, ord("t"): 9, ord("b"): 8, ord("f"): 12, ord("("): 40, ord(")"): 41, ord("\\"): 92}
        if nxt in mapping:
            output.append(mapping[nxt])
            index += 2
        elif 48 <= nxt <= 55:
            octal = bytes([nxt])
            index += 2
            for _ in range(2):
                if index < len(text) and 48 <= text[index] <= 55:
                    octal += bytes([text[index]])
                    index += 1
                else:
                    break
            output.append(int(octal, 8) & 0xFF)
        else:
            output.append(nxt)
            index += 2
    return bytes(output)


def decode_text_bytes(data: bytes) -> str:
    if data.startswith(b"\xfe\xff"):
        return data[2:].decode("utf-16-be", "replace")
    if data.startswith(b"\xff\xfe"):
        return data[2:].decode("utf-16-le", "replace")
    return data.decode("utf-8", "replace")


def printable_ratio(data: bytes) -> float:
    return sum(byte in PRINTABLE or byte in {9, 10, 13} for byte in data) / max(1, len(data))


def interesting_bytes(data: bytes) -> bool:
    if not data:
        return False
    text = decode_text_bytes(data)
    return bool(FLAG_RE.search(text) or any(token.lower() in text.lower() for token in ["part1", "part2", "part3", "password", "secret", "hidden", "flag", "key", "token"]))


def scan_pdf(path: Path, export_dir: Path | None = None) -> dict[str, Any]:
    data = path.read_bytes()
    rows: list[dict[str, Any]] = []
    eof_count = data.count(b"%%EOF")
    rows.append({"kind": "pdf_summary", "file": str(path), "size": len(data), "header": data[:16].decode("latin-1", "replace"), "eof_markers": eof_count, "incremental_updates": max(0, eof_count - 1), "encrypted": b"/Encrypt" in data, "objects": len(re.findall(rb"(?m)^\s*\d+\s+\d+\s+obj\b", data)), "streams": data.count(b"stream")})
    for key in SUSPICIOUS_KEYS:
        count = data.count(key.encode())
        if count:
            rows.append({"kind": "pdf_suspicious_keyword", "file": str(path), "keyword": key, "count": count, "severity": "high" if key in {"/JavaScript", "/JS", "/Launch", "/OpenAction", "/AA"} else "medium"})
    # Standards-compliant extraction through pypdf complements the intentionally
    # tolerant raw scanner. Empty-password encryption is common in CTF evidence.
    try:
        from pypdf import PdfReader
        reader = PdfReader(str(path))
        encrypted = bool(reader.is_encrypted)
        decrypt_result = 0
        if encrypted:
            for password in ["", "password", "1234", "123456", "secret", "flag"]:
                try:
                    decrypt_result = int(reader.decrypt(password) or 0)
                except Exception:
                    decrypt_result = 0
                if decrypt_result:
                    rows.append({"kind": "pdf_encryption", "file": str(path), "encrypted": True, "decrypted_with_password_candidate": "<empty>" if password == "" else password, "password_source": "built-in common/empty candidates", "severity": "high"})
                    break
        metadata = {str(key): str(value) for key, value in (reader.metadata or {}).items()}
        if metadata:
            rows.append({"kind": "pdf_metadata", "file": str(path), "metadata": metadata, "flags": FLAG_RE.findall(json.dumps(metadata, ensure_ascii=False))})
        page_texts = []
        for page_index, page in enumerate(reader.pages[:200]):
            try:
                text = page.extract_text() or ""
            except Exception as exc:
                rows.append({"kind": "pdf_page_error", "file": str(path), "page": page_index, "error": str(exc)[:300]})
                continue
            if text.strip():
                page_texts.append(text)
                rows.append({"kind": "pdf_page_text", "file": str(path), "page": page_index, "text": text[:10000], "flags": FLAG_RE.findall(text)})
        try:
            attachments = getattr(reader, "attachments", {}) or {}
            if attachments:
                rows.append({"kind": "pdf_attachments", "file": str(path), "names": sorted(attachments)[:200], "count": len(attachments)})
        except Exception:
            pass
        rows.append({"kind": "pdf_pypdf_summary", "file": str(path), "encrypted": encrypted, "decrypt_result": decrypt_result, "pages": len(reader.pages), "pages_with_text": len(page_texts)})
    except Exception as exc:
        rows.append({"kind": "pdf_pypdf_error", "file": str(path), "error": str(exc)[:500]})
    # Streams: preserve raw text and decompress Flate streams. Do not assume a single
    # correct xref because challenge PDFs are often deliberately malformed/incremental.
    stream_index = 0
    decoded_blobs: list[tuple[str, bytes]] = []
    for match in re.finditer(rb"(<<.*?>>)?\s*stream\r?\n(.*?)\r?\nendstream", data, re.S):
        stream_index += 1
        dictionary = (match.group(1) or b"")[:2000]
        payload = match.group(2)
        label = f"stream_{stream_index}"
        decoded = payload
        filters = []
        if b"/FlateDecode" in dictionary or payload.startswith((b"x\x9c", b"x\x01", b"x\xda")):
            try:
                decoded = zlib.decompress(payload)
                filters.append("FlateDecode")
            except Exception:
                decoded = payload
        if re.fullmatch(rb"[0-9A-Fa-f\s]+", payload or b""):
            compact = re.sub(rb"\s+", b"", payload)
            if len(compact) >= 8 and len(compact) % 2 == 0:
                try:
                    decoded = binascii.unhexlify(compact)
                    filters.append("hex-encoded-stream")
                except Exception:
                    pass
        decoded_blobs.append((label, decoded))
        text = decode_text_bytes(decoded[:20000])
        rows.append({"kind": "pdf_stream", "file": str(path), "stream": stream_index, "raw_size": len(payload), "decoded_size": len(decoded), "filters": filters, "printable_ratio": round(printable_ratio(decoded[:10000]), 4), "text_preview": text[:1000], "flags": FLAG_RE.findall(text)})
    # PDF literal strings inside raw objects and decoded streams.
    for source, blob in [("raw", data[:2 * 1024 * 1024]), *decoded_blobs]:
        for match in re.finditer(rb"\((?:\\.|[^\\()]){2,2000}\)", blob, re.S):
            raw = pdf_unescape(match.group(0)[1:-1])
            text = decode_text_bytes(raw)
            if len(text.strip()) < 2:
                continue
            if len(text) > 8 and (interesting_bytes(raw) or source != "raw" or printable_ratio(raw) > 0.9):
                rows.append({"kind": "pdf_text_string", "file": str(path), "source": source, "text": text[:2000], "flags": FLAG_RE.findall(text)})
    # Hex strings often carry hidden ASCII/UTF-16 content in signatures, embedded files,
    # metadata, and intentionally corrupted objects.
    seen_hex = set()
    for source, blob in [("raw", data[:2 * 1024 * 1024]), *decoded_blobs]:
        for match in re.finditer(rb"(?<![0-9A-Fa-f])([0-9A-Fa-f]{12,4000})(?![0-9A-Fa-f])", blob):
            token = match.group(1)
            if token in seen_hex or len(token) % 2:
                continue
            seen_hex.add(token)
            try:
                decoded = binascii.unhexlify(token)
            except Exception:
                continue
            text = decode_text_bytes(decoded)
            if interesting_bytes(decoded) or (len(decoded) >= 6 and printable_ratio(decoded) >= 0.8 and re.search(r"[A-Za-z]{4}", text)):
                rows.append({"kind": "pdf_hex_string", "file": str(path), "source": source, "hex_length": len(token), "decoded_preview": text[:2000], "flags": FLAG_RE.findall(text)})
    # Text rendering mode 3 is invisible text. Capture nearby text operations as review evidence.
    for source, blob in decoded_blobs:
        start = 0
        while True:
            position = blob.find(b"3 Tr", start)
            if position < 0:
                break
            rows.append({"kind": "pdf_invisible_text_marker", "file": str(path), "source": source, "context_hex": blob[max(0, position - 500):position + 4].hex(), "severity": "high"})
            start = position + 4
    # Revision/xref integrity: physical object bytes are not live merely because
    # they remain in the file. Preserve trailing damaged updates and flag objects
    # that the latest xref marks free while later content still references them.
    try:
        if export_dir is not None:
            export_dir.mkdir(parents=True, exist_ok=True)
        eof_positions = [match.end() for match in re.finditer(rb"%%EOF", data)]
        trailing = data[eof_positions[-1]:] if eof_positions else b""
        if len(trailing.strip()) >= 32:
            trailing_export = ""
            if export_dir is not None:
                trailing_path = export_dir / (path.stem + ".trailing-update.bin")
                trailing_path.write_bytes(trailing)
                trailing_export = str(trailing_path)
            rows.append({"kind": "pdf_trailing_revision_data", "file": str(path), "offset": eof_positions[-1] if eof_positions else 0, "size": len(trailing), "sha256": hashlib.sha256(trailing).hexdigest(), "export_path": trailing_export, "objects_after_last_eof": len(re.findall(rb"(?m)^\s*\d+\s+\d+\s+obj\b", trailing)), "manual_next_step": "Bytes after the last EOF can be a damaged final incremental update. This export preserves them exactly; rebuild xref/trailer state manually instead of letting scan-based repair resurrect deleted objects."})
        xref_entries: dict[int, dict[str, Any]] = {}
        for xref_match in re.finditer(rb"(?m)^xref\s*\r?\n", data):
            position = xref_match.start()
            cursor = xref_match.end()
            while cursor < len(data):
                header = re.match(rb"\s*(\d+)\s+(\d+)\s*\r?\n", data[cursor:cursor + 80])
                if not header:
                    break
                first, count = int(header.group(1)), int(header.group(2))
                cursor += header.end()
                if count > 100000:
                    break
                valid = True
                for index in range(count):
                    entry_match = re.match(rb"(\d{10})\s+(\d{5})\s+([fn])[ \t]*(?:\r\n|\n|\r)", data[cursor:cursor + 32])
                    if not entry_match:
                        valid = False
                        break
                    xref_entries[first + index] = {"offset": int(entry_match.group(1)), "generation": int(entry_match.group(2)), "state": entry_match.group(3).decode(), "xref_offset": position}
                    cursor += entry_match.end()
                if not valid:
                    break
        physical_objects = []
        for object_match in re.finditer(rb"(?m)^\s*(\d+)\s+(\d+)\s+obj\b", data):
            object_number = int(object_match.group(1))
            end = data.find(b"endobj", object_match.end())
            physical_objects.append((object_number, object_match.start(), end + 6 if end >= 0 else min(len(data), object_match.end() + 4096)))
        resurrected = []
        for object_number, start, end in physical_objects[:5000]:
            state = xref_entries.get(object_number, {}).get("state")
            if state != "f":
                continue
            reference_pattern = rb"(?<!\d)" + str(object_number).encode() + rb"\s+0\s+R"
            references = len(re.findall(reference_pattern, data))
            if not references:
                continue
            blob = data[start:end]
            export_path = ""
            if export_dir is not None:
                object_path = export_dir / (path.stem + f".free-object-{object_number}.bin")
                object_path.write_bytes(blob[:2 * 1024 * 1024])
                export_path = str(object_path)
            resurrected.append({"object": object_number, "offset": start, "references": references, "size": len(blob), "sha256": hashlib.sha256(blob).hexdigest(), "export_path": export_path, "xref_offset": xref_entries.get(object_number, {}).get("xref_offset", 0)})
        if resurrected:
            rows.append({"kind": "pdf_free_object_resurrection_risk", "file": str(path), "objects": resurrected[:200], "count": len(resurrected), "severity": "high", "manual_next_step": "These objects are marked free in the parsed xref state but are still physically present and referenced. Scan-based PDF repair may resurrect decoy overlays/deleted content; inspect the exported object bytes and compare against the live xref chain before trusting rendered output."})
    except Exception as exc:
        rows.append({"kind": "pdf_revision_analysis_error", "file": str(path), "error": str(exc)[:300]})
    embedded_names = sorted({match.group(1).decode("utf-8", "replace") for match in re.finditer(rb"/(?:F|UF|Desc)\s*\(([^)]{1,300})\)", data)})
    if embedded_names:
        rows.append({"kind": "pdf_embedded_file_names", "file": str(path), "names": embedded_names[:200]})
    summary = {"rows": len(rows), "eof_markers": eof_count, "incremental_updates": max(0, eof_count - 1), "streams": stream_index, "suspicious_keywords": sum(row.get("kind") == "pdf_suspicious_keyword" for row in rows), "flags": sorted({flag for row in rows for flag in row.get("flags", [])}), "hex_strings": sum(row.get("kind") == "pdf_hex_string" for row in rows), "text_strings": sum(row.get("kind") == "pdf_text_string" for row in rows)}
    return {"rows": rows, "summary": summary}


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def run_pdf_scan(case_path: str, evidence_id: int, max_files: int = 500) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    target = Path(evidence["path"]).expanduser().resolve()
    files = [target] if target.is_file() else sorted(path for path in target.rglob("*") if path.suffix.lower() == ".pdf")[:max_files]
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "pdf:scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=25, message="解析 PDF 对象、增量更新、隐藏文本和嵌入流")
    try:
        all_rows = []
        flags = []
        incremental = 0
        output = output_dir / "pdf_rows.jsonl"
        worker_summary = None
        try:
            from .toolchain import tool_python
            python = tool_python("media-tools")
        except Exception:
            python = None
        worker = Path(__file__).with_name("pdf_worker.py")
        if python and worker.exists():
            completed = subprocess.run([python, str(worker), str(target), str(output), "--max-files", str(max_files)], text=True, capture_output=True, timeout=1800)
            if completed.returncode == 0 and output.exists():
                worker_summary = json.loads(completed.stdout.strip().splitlines()[-1])
                all_rows = [json.loads(line) for line in output.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()]
                flags = list(worker_summary.get("flags") or [])
                incremental = int(worker_summary.get("incremental_updates") or 0)
            else:
                all_rows.append({"kind": "pdf_worker_error", "file": str(target), "error": (completed.stderr or completed.stdout)[-1000:]})
        if not all_rows and not output.exists():
            for path in files:
                try:
                    result = scan_pdf(path, Path(args.rows_output).resolve().parent / "pdf_revision_exports")
                except Exception as exc:
                    all_rows.append({"kind": "pdf_error", "file": str(path), "error": str(exc)})
                    continue
                all_rows.extend(result["rows"])
                flags.extend(result["summary"].get("flags", []))
                incremental += int(result["summary"].get("incremental_updates", 0))
            write_jsonl(output, all_rows)
        elif output.exists() and not all_rows:
            all_rows = [json.loads(line) for line in output.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()]
        summary = {"files": len(files), "rows": len(all_rows), "incremental_updates": incremental, "flags": sorted(set(flags)), "worker": "media-tools" if worker_summary else "in-process"}
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (case_id, evidence_id, job_id, "pdf_forensics", "pdf-forensics", "PDF Forensics", len(all_rows), str(output), utc_now(), json.dumps(summary, ensure_ascii=False)),
        )
        conn.commit()
        final = {"artifact_id": int(cur.lastrowid), "row_count": len(all_rows), "output_dir": str(output_dir), **summary}
        update_job(conn, job_id, status="completed", progress=100, message=f"完成，{len(files)} 个 PDF", result=final)
        return {"job_id": job_id, "status": "completed", **final}
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="PDF 分析失败", error=str(exc)[-4000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-4000:]}

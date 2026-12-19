from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Iterator

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job
from .ad_forensics import scan_gmsa_blobs_in_bytes

ASCII_RUN_RE = re.compile(rb"[ -~]{6,256}")
UTF16_RUN_RE = re.compile(rb"(?:[ -~]\x00){6,256}")
OPENSSL_TERMS = ("openssl", "aes-256-cbc", "pbkdf2", "iterations", "salted__", "u2fsdgvk")
PASSWORD_MANAGER_TERMS = ("keepass", ".kdbx", "password manager", "master password", "savecipher", "thunderbird", "mime-version", "multipart/mixed")
PASSWORD_TOKEN_RE = re.compile(r"(?=.{10,80}$)(?=.*[a-z])(?=.*[A-Z])(?=.*[0-9])(?=.*[^A-Za-z0-9])[A-Za-z0-9!@#$%^&*()_+\-=\[\]{};:,.<>?/\\|`~]+")


def iter_binary_strings(path: Path, chunk_size: int = 4 * 1024 * 1024, overlap: int = 512) -> Iterator[tuple[int, str, str]]:
    with path.open("rb") as handle:
        position = 0
        tail = b""
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            base = position - len(tail)
            data = tail + chunk
            for match in ASCII_RUN_RE.finditer(data):
                text = match.group(0).decode("cp1252", "replace")
                yield base + match.start(), text, "ascii"
            for match in UTF16_RUN_RE.finditer(data):
                try:
                    text = match.group(0).decode("utf-16-le", "replace").rstrip("\x00")
                except UnicodeDecodeError:
                    continue
                yield base + match.start(), text, "utf16le"
            tail = data[-overlap:]
            position += len(chunk)


def mask_secret(value: str) -> str:
    if len(value) <= 4:
        return "…"
    return value[:2] + "…" + value[-2:]


def analyze_memory_secret_leads(path: Path, output_dir: Path, max_rows: int = 20000, max_file_bytes: int = 32 * 1024 * 1024 * 1024) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []
    seen: set[tuple[int, str]] = set()
    size = path.stat().st_size
    if size > max_file_bytes:
        return {"status": "skipped-size-cap", "size_bytes": size, "max_file_bytes": max_file_bytes, "rows": 0}
    gmsa_secrets = []
    gmsa_seen_offsets = set()
    sliver_keys: list[dict[str, Any]] = []
    sliver_seen_offsets = set()
    chunk_size = 4 * 1024 * 1024
    overlap = 128 * 1024
    with path.open("rb") as handle:
        position = 0
        tail = b""
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            data = tail + chunk
            base = position - len(tail)
            for match in re.finditer(rb"\x00\x00(.{32}).{3}\x00\xc0\x00", data, re.DOTALL):
                key = bytes(match.group(1))
                key_offset = base + match.start() + 2
                if key_offset in sliver_seen_offsets or b"\x00\x00\x00" in key:
                    continue
                sliver_seen_offsets.add(key_offset)
                key_sha256 = hashlib.sha256(key).hexdigest()
                entry = {"offset": key_offset, "offset_hex": hex(key_offset), "key_sha256": key_sha256, "key_hex": key.hex()}
                sliver_keys.append(entry)
                rows.append({k: v for k, v in entry.items() if k != "key_hex"} | {"kind": "sliver_session_key_candidate", "manual_next_step": "Sliver ChaCha20 session-key-shaped memory pattern. The hex key is retained only in the chmod-600 controlled export. Network analysis automatically reuses the controlled key file when it exists in the case; alternatively supply it as MACDFIR_SLIVER_KEY_FILE. Authenticated AEAD success is the validation gate, and this memory pattern alone is not proof the key belongs to that stream."})
            gmsa_rows, secrets = scan_gmsa_blobs_in_bytes(data, base_offset=base)
            for row, secret in zip(gmsa_rows, secrets):
                if row["offset"] in gmsa_seen_offsets:
                    continue
                gmsa_seen_offsets.add(row["offset"])
                rows.append(row)
                gmsa_secrets.append(secret)
            tail = data[-overlap:]
            position += len(chunk)
            if len(rows) >= max_rows:
                break
    for offset, text, encoding in iter_binary_strings(path):
        key = (offset, text)
        if key in seen:
            continue
        seen.add(key)
        lowered = text.lower()
        base = {
            "offset": offset,
            "offset_hex": hex(offset),
            "encoding": encoding,
            "string_sha256": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest(),
            "length": len(text),
        }
        emitted = False
        if any(term in lowered for term in OPENSSL_TERMS):
            rows.append({**base, "kind": "openssl_enc_hint", "text_excerpt": text[:500], "manual_next_step": "OpenSSL-related memory string. Correlate nearby mail/file names and derive exact cipher/KDF/iteration parameters before attempting decryption; wrong parameters produce padding failure."})
            emitted = True
        email_subject = re.search(r"(?im)^subject:\s*([^\r\n]{1,200})", text)
        email_filename = re.search(r'(?i)filename(?:\*0)?\s*=\s*"?([^"\r\n;]{1,200})', text)
        email_marker = email_subject or email_filename or ("mime-version:" in lowered and ("content-type:" in lowered or "multipart/" in lowered))
        if email_marker and sum(1 for row in rows if row.get("kind") == "memory_email_fragment") < 200:
            window_start = max(0, offset - 32 * 1024)
            window_length = min(160 * 1024, size - window_start)
            export_path = ""
            window_sha256 = ""
            try:
                export_dir = output_dir / "memory_email_windows"
                export_dir.mkdir(parents=True, exist_ok=True)
                with path.open("rb") as evidence_handle:
                    evidence_handle.seek(window_start)
                    window = evidence_handle.read(window_length)
                window_sha256 = hashlib.sha256(window).hexdigest()
                export_path = str(export_dir / f"email-window-{offset:x}-{window_sha256[:12]}.bin")
                if not Path(export_path).exists():
                    Path(export_path).write_bytes(window)
            except OSError:
                pass
            rows.append({**base, "kind": "memory_email_fragment", "subject": (email_subject.group(1).strip() if email_subject else ""), "attachment_filename": (email_filename.group(1).strip() if email_filename else ""), "text_excerpt": text[:1000], "window_start": window_start, "window_start_hex": hex(window_start), "window_size": window_length, "window_sha256": window_sha256, "window_export": export_path, "manual_next_step": "Email/MIME-like fragment in volatile memory. The exported bounded window preserves surrounding attachment/base64/context bytes for manual reconstruction; memory fragmentation means offsets are not a complete mailbox and header order must be verified before attributing a message."})
            emitted = True
        if any(term in lowered for term in PASSWORD_MANAGER_TERMS):
            rows.append({**base, "kind": "password_manager_context", "text_excerpt": text[:500], "manual_next_step": "Password-manager/email context found in memory. Inspect a bounded binary window around this offset manually; volatile process memory may contain attachment bodies, mailbox fragments or password fragments not represented in committed files."})
            emitted = True
        for token in PASSWORD_TOKEN_RE.findall(text)[:10]:
            score = 1
            if any(term in lowered for term in ("pass", "pwd", "secret", "key", "keepass", "super")):
                score += 3
            if len(token) >= 16:
                score += 1
            if score >= 4:
                rows.append({**base, "kind": "memory_password_shape_candidate", "masked_value": mask_secret(token), "candidate_sha256": hashlib.sha256(token.encode()).hexdigest(), "candidate_length": len(token), "score": score, "manual_next_step": "Complex password-shaped memory string. Plaintext is intentionally not copied into case artifacts. Use the exact memory offset and original evidence image in a controlled analysis session to inspect context and test candidates against the encrypted artifact."})
                emitted = True
        if emitted and len(rows) >= max_rows:
            break
    rows_path = output_dir / "memory_secret_leads.jsonl"
    with rows_path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    controlled_path = ""
    if gmsa_secrets:
        controlled = output_dir / "gmsa_controlled_secrets.json"
        controlled.write_text(json.dumps(gmsa_secrets, ensure_ascii=False, indent=2), encoding="utf-8")
        controlled.chmod(0o600)
        controlled_path = str(controlled)
    sliver_controlled_path = ""
    if sliver_keys:
        controlled = output_dir / "sliver_controlled_session_keys.json"
        controlled.write_text(json.dumps(sliver_keys, ensure_ascii=False, indent=2), encoding="utf-8")
        controlled.chmod(0o600)
        sliver_controlled_path = str(controlled)
    handoff = output_dir / "memory_secret_leads_analyst_handoff.md"
    handoff.write_text(
        "# Memory secret/context analyst handoff\n\n"
        f"- source image: `{path}`\n"
        f"- rows: `{rows_path}`\n"
        "- Password-shaped strings are masked by design. Rows provide exact offsets/hashes so the analyst can inspect bounded windows in the original evidence without publishing secrets in case JSONL.\n"
        "- OpenSSL hints must be correlated with attachment/export evidence; padding validation in `openssl-enc` decryption is the integrity gate.\n"
        + (f"- gMSA controlled secrets: `{controlled_path}` (chmod 600)\n" if controlled_path else "")
        + (f"- Sliver controlled session-key candidates: `{sliver_controlled_path}` (chmod 600); network analysis automatically reuses this controlled file inside the case; manual external use should reference it as `MACDFIR_SLIVER_KEY_FILE`, then rely on AEAD authentication in network output.\n" if sliver_controlled_path else ""),
        encoding="utf-8",
    )
    return {
        "status": "completed",
        "rows": len(rows),
        "openssl_hints": sum(1 for row in rows if row["kind"] == "openssl_enc_hint"),
        "password_manager_contexts": sum(1 for row in rows if row["kind"] == "password_manager_context"),
        "email_fragments": sum(1 for row in rows if row["kind"] == "memory_email_fragment"),
        "password_shape_candidates": sum(1 for row in rows if row["kind"] == "memory_password_shape_candidate"),
        "gmsa_blobs": sum(1 for row in rows if row["kind"] == "gmsa_managed_password_blob"),
        "sliver_key_candidates": sum(1 for row in rows if row["kind"] == "sliver_session_key_candidate"),
        "controlled_secrets_path": controlled_path,
        "sliver_controlled_keys_path": sliver_controlled_path,
        "rows_path": str(rows_path),
        "handoff_path": str(handoff),
    }


def run_memory_secret_leads(case_path: str, evidence_id: int) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "memory:secret-leads", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    try:
        result = analyze_memory_secret_leads(path, output_dir)
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="内存秘密线索扫描失败", error=str(exc)[-2000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-2000:]}
    artifact_ids = []
    if result.get("status") == "completed":
        for artifact_type, name, artifact_path, count in [
            ("memory_secret_leads", "Memory Secret/Password-Manager Leads", Path(result["rows_path"]), int(result.get("rows") or 0)),
            ("analyst_handoff", "Memory Secret Leads Analyst Handoff", Path(result["handoff_path"]), 1),
        ]:
            cur = conn.execute(
                "INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (case_id, evidence_id, job_id, artifact_type, "memory-secret-leads", name, count, str(artifact_path), utc_now(), json.dumps({"openssl_hints": result.get("openssl_hints", 0)}, ensure_ascii=False)),
            )
            artifact_ids.append(int(cur.lastrowid))
        conn.commit()
    result.update({"job_id": job_id, "artifact_ids": artifact_ids})
    update_job(conn, job_id, status="completed", progress=100, message="内存秘密线索扫描完成", result=result)
    audit(conn, "memory.secret-leads", {"job_id": job_id, "rows": result.get("rows", 0)})
    return result

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

IMAGE_MAGICS = [(b"\xff\xd8\xff", "jpeg"), (b"\x89PNG\r\n\x1a\n", "png"), (b"GIF8", "gif"), (b"RIFF", "riff"), (b"ftyp", "mp4")]


def rot_alpha(text: str, amount: int) -> str:
    output = []
    for char in text:
        if "a" <= char <= "z":
            output.append(chr((ord(char) - 97 + amount) % 26 + 97))
        elif "A" <= char <= "Z":
            output.append(chr((ord(char) - 65 + amount) % 26 + 65))
        else:
            output.append(char)
    return "".join(output)


def xor_tb(data: bytes, key: str) -> bytes:
    key_bytes = key.encode()
    if not key_bytes:
        return b""
    return bytes(byte ^ ((key_bytes[index % len(key_bytes)] + (index % len(key_bytes))) & 0xFF) for index, byte in enumerate(data))


def plaintext_kind(data: bytes) -> str:
    for magic, kind in IMAGE_MAGICS:
        if data.startswith(magic) or (kind == "mp4" and len(data) >= 8 and data[4:8] == b"ftyp"):
            return kind
    prefix = data[:512]
    if prefix.strip().startswith((b"{", b"[")):
        return "json"
    if prefix and sum(byte in b"\t\r\n" or 32 <= byte < 127 or byte >= 128 for byte in prefix) / len(prefix) > 0.9:
        return "text"
    return ""


def read_json_files(root: Path) -> list[dict[str, Any]]:
    rows = []
    for path in sorted(root.rglob(".info.json")) + sorted(root.rglob("info.json"))[:20]:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            rows.append({"path": str(path.relative_to(root)), "error": str(exc)[:200]})
            continue
        version_info = data.get("BackupFileVersionInfo") if isinstance(data, dict) else {}
        rows.append({
            "path": str(path.relative_to(root)),
            "record_type": "harmonyos_backup_info",
            "version_name": str((version_info or {}).get("versionName") or ""),
            "version_code": str((version_info or {}).get("versionCode") or ""),
            "device_type": str(data.get("deviceType") or "") if isinstance(data, dict) else "",
            "backup_time": str(data.get("backupTime") or data.get("time") or "") if isinstance(data, dict) else "",
            "keys": sorted(data.keys())[:80] if isinstance(data, dict) else [],
            "raw_excerpt": json.dumps(data, ensure_ascii=False)[:5000],
        })
    return rows


def preference_password_candidates(root: Path) -> list[dict[str, Any]]:
    rows = []
    for path in sorted(root.rglob("*.xml"))[:1000]:
        lowered = str(path).lower()
        if "shared_prefs" not in lowered and "preferences" not in lowered and "vault" not in lowered:
            continue
        try:
            tree = ET.parse(path)
        except Exception:
            continue
        for node in tree.iter():
            key = str(node.attrib.get("key") or node.attrib.get("name") or "")
            value = str(node.text or node.attrib.get("value") or "").strip()
            if not value or not any(token in key.lower() for token in ["password", "passwd", "pin", "secret"]):
                continue
            candidates = [{"value": value, "derivation": "stored-value"}]
            for amount, label in [(-16, "rot16-inverse-candidate"), (16, "rot16-forward-candidate"), (13, "rot13-candidate")]:
                rotated = rot_alpha(value, amount)
                if rotated != value:
                    candidates.append({"value": rotated, "derivation": label})
            rows.append({"path": str(path.relative_to(root)), "key": key, "stored_value": value, "candidates": candidates})
    return rows


def scan_harmonyos_root(root_path: Path, output_dir: Path, max_files: int = 500) -> dict[str, Any]:
    rows = read_json_files(root_path)
    preference_rows = preference_password_candidates(root_path)
    keys = []
    for row in preference_rows:
        for candidate in row.get("candidates") or []:
            keys.append({"value": candidate["value"], "derivation": candidate["derivation"], "source": row["path"], "preference_key": row["key"]})
    # Deduplicate while preserving order.
    unique_keys = []
    seen = set()
    for item in keys:
        if item["value"] not in seen:
            seen.add(item["value"])
            unique_keys.append(item)
    tb_rows = []
    decrypted_dir = output_dir / "decrypted_tb"
    tb_files = [path for path in sorted(root_path.rglob("*.tb")) if path.is_file()]
    kvdb_count = 0
    rdb_count = 0
    for path in root_path.rglob("*"):
        lowered = path.as_posix().lower()
        if "/kvdb/" in lowered and path.is_file():
            kvdb_count += 1
        if "/rdb/" in lowered and path.is_file():
            rdb_count += 1
    for path in tb_files[:max_files]:
        try:
            encrypted = path.read_bytes()
        except OSError:
            continue
        row: dict[str, Any] = {"path": str(path.relative_to(root_path)), "size_bytes": len(encrypted), "record_type": "tb_encrypted_file", "decrypted": False}
        for key in unique_keys[:20]:
            plain = xor_tb(encrypted, key["value"])
            kind = plaintext_kind(plain)
            if not kind:
                continue
            decrypted_dir.mkdir(parents=True, exist_ok=True)
            original_name = path.name[:-3] if path.name.endswith(".tb") else path.name + ".dec"
            safe = re.sub(r"[^A-Za-z0-9_.\-\u4e00-\u9fff]+", "_", original_name)
            output_path = decrypted_dir / safe
            output_path.write_bytes(plain)
            row.update({
                "decrypted": True,
                "plaintext_kind": kind,
                "decryption_key_source": key["source"],
                "preference_key": key["preference_key"],
                "key_derivation": key["derivation"],
                "decrypted_path": str(output_path),
                "algorithm": "xor: byte ^ ((key[i%keylen] + (i%keylen)) & 0xff)",
            })
            if kind in {"json", "text"}:
                row["plaintext_preview"] = plain[:500].decode("utf-8", "replace")
            break
        tb_rows.append(row)
    if tb_rows:
        rows.extend(tb_rows)
    for row in preference_rows:
        row["record_type"] = "harmonyos_preference_secret"
        rows.append(row)
    rows.append({
        "record_type": "harmonyos_backup_summary",
        "tb_file_count": len(tb_files),
        "tb_decrypted_count": sum(bool(row.get("decrypted")) for row in tb_rows),
        "kvdb_file_count": kvdb_count,
        "rdb_file_count": rdb_count,
        "backup_info_count": sum(row.get("record_type") == "harmonyos_backup_info" for row in rows),
        "notes": "kvdb/rdb databases are handled recursively by mobile_app_scan; this module adds HarmonyOS backup metadata and app-specific .tb vault recovery when password_hash is present",
    })
    return {"rows": rows, "tb_file_count": len(tb_files), "tb_decrypted_count": sum(bool(row.get("decrypted")) for row in tb_rows), "kvdb_file_count": kvdb_count, "rdb_file_count": rdb_count}


def run_harmonyos_scan(case_path: str, evidence_id: int, max_files: int = 500) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    root_path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "harmonyos:scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=20, message="扫描 HarmonyOS 备份结构")
    result = scan_harmonyos_root(root_path, output_dir, max_files) if root_path.is_dir() else {"rows": [], "error": "HarmonyOS scan requires a directory"}
    rows = result.get("rows") or []
    rows_path = output_dir / "harmonyos_rows.jsonl"
    with rows_path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
    cur = conn.execute(
        """
        INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json)
        VALUES(?,?,?,?,?,?,?,?,?,?)
        """,
        (case_id, evidence_id, job_id, "harmonyos_forensics", "harmonyos", "HarmonyOS Backup and Vault Rows", len(rows), str(rows_path), utc_now(), json.dumps(result, ensure_ascii=False)),
    )
    conn.commit()
    final = {"output_dir": str(output_dir), "artifact_id": int(cur.lastrowid), "row_count": len(rows), **{key: value for key, value in result.items() if key != "rows"}}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{len(rows)} 行 HarmonyOS 记录", result=final)
    audit(conn, "harmonyos.scan", {"job_id": job_id, "rows": len(rows)})
    return {"job_id": job_id, "status": "completed", **final}

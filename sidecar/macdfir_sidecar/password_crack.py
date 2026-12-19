from __future__ import annotations

import hashlib
import json
import shlex
import subprocess
import time
from pathlib import Path
from typing import Any

from .archive_extract import artifact_password_candidates, zip_password_candidates
from .db import audit, connect, get_case_id
from .evidence import get_evidence
from .jobs import create_job, update_job
from .toolchain import install_marker, load_manifests

CONVERTERS = {
    ".zip": "zip2john",
    ".rar": "rar2john",
    ".7z": "7z2john.pl",
    ".ab": "androidbackup2john.py",
    ".kdbx": "keepass2john",
    ".kdb": "keepass2john",
    ".hc": "truecrypt2john.py",
    ".tc": "truecrypt2john.py",
    ".docx": "office2john.py",
    ".xlsx": "office2john.py",
    ".pptx": "office2john.py",
    ".doc": "office2john.py",
    ".xls": "office2john.py",
    ".ppt": "office2john.py",
    ".odt": "office2john.py",
    ".ods": "office2john.py",
    ".odp": "office2john.py",
}


def john_image() -> str:
    manifest = load_manifests().get("john", {})
    configured = str(manifest.get("install", {}).get("image") or "macdfir/john:jumbo")
    state_path = install_marker("john")
    if state_path.exists():
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
            return str(state.get("image") or state.get("install_path") or configured)
        except json.JSONDecodeError:
            pass
    return configured


def converter_for(path: Path) -> str:
    return CONVERTERS.get(path.suffix.lower(), "")


def decrypt_veracrypt_header_candidate(header: bytes, password: str, iterations: int) -> dict[str, Any] | None:
    """Validate a VeraCrypt SHA512/AES-XTS header candidate offline.

    This deliberately covers the common non-system VeraCrypt SHA512+AES-XTS
    construction. Magic validation prevents wrong-password false positives;
    unsupported cascades/hash algorithms simply produce no candidate rather than
    a misleading success.
    """
    if len(header) != 512 or not password:
        return None
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except Exception:
        return None
    try:
        key = hashlib.pbkdf2_hmac("sha512", password.encode("utf-8", "surrogatepass"), header[:64], int(iterations), 64)
        decryptor = Cipher(algorithms.AES(key), modes.XTS(b"\x00" * 16)).decryptor()
        plain = decryptor.update(header[64:]) + decryptor.finalize()
    except Exception:
        return None
    if not plain.startswith(b"VERA"):
        return None
    return {
        "magic": "VERA",
        "header_version": int.from_bytes(plain[4:6], "big") if len(plain) >= 6 else 0,
        "driver_version": int.from_bytes(plain[6:8], "big") if len(plain) >= 8 else 0,
        "pbkdf2_hash": "sha512",
        "iterations": int(iterations),
        "cipher_hypothesis": "aes-xts",
    }


def crack_veracrypt_candidates(path: Path, candidates: list[str], pim: int | None = None, max_candidates: int = 500) -> dict[str, Any] | None:
    try:
        blob_size = path.stat().st_size
    except OSError:
        return None
    if blob_size < 512 or blob_size % 512:
        return None
    offsets = []
    labels = []
    try:
        with path.open("rb") as handle:
            outer = handle.read(512)
            handle.seek(65536)
            hidden = handle.read(512)
            handle.seek(max(0, blob_size - 512))
            backup = handle.read(512)
    except OSError:
        return None
    for label, header in (("outer", outer), ("hidden", hidden), ("backup-header", backup)):
        if len(header) == 512 and header not in [item[1] for item in offsets]:
            offsets.append((label, header))
            labels.append(label)
    iteration_sets = []
    if pim is not None:
        iteration_sets.append((int(pim), 15000 + int(pim) * 1000))
    else:
        # PIM 1 is common in public test fixtures and inexpensive; the default
        # SHA512 count is expensive, so it is only tried for a small first set.
        iteration_sets.extend([(1, 16000), (None, 500000)])
    started = time.monotonic()
    tested = 0
    default_candidate_limit = min(len(candidates), max_candidates)
    for password in candidates[:max_candidates]:
        if not password or len(password) > 256:
            continue
        for pim_value, iterations in iteration_sets:
            # Do not multiply expensive default-PIM work across hundreds of
            # candidates; this fast path is intended for CTF/test dictionaries.
            if pim_value is None and tested >= min(default_candidate_limit, 8) * 3:
                continue
            for label, header in offsets:
                tested += 1
                metadata = decrypt_veracrypt_header_candidate(header, password, iterations)
                if metadata:
                    return {
                        "password": password,
                        "volume_mode": label,
                        "pim": pim_value,
                        "candidates_tested": tested,
                        "elapsed_seconds": round(time.monotonic() - started, 3),
                        **metadata,
                    }
    return None


def parse_john_show(text: str) -> str:
    for line in text.splitlines():
        if not line or line.startswith("0 password") or "password hashes cracked" in line:
            continue
        parts = line.split(":")
        if len(parts) >= 2 and parts[1] and not parts[1].startswith("$"):
            return parts[1]
    return ""


def crack_password(case_path: str, evidence_id: int, password: str | None = None, mask: str | None = None, timeout: int = 90, use_builtin_wordlist: bool = True) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    evidence_path = Path(evidence["path"]).expanduser().resolve()
    converter = converter_for(evidence_path)
    if not converter and evidence_path.is_file():
        try:
            header = evidence_path.read_bytes()[:512]
            if header.startswith(b"LUKS\xba\xbe"):
                converter = "luks2john.py"
            elif header.startswith(b"-FVE-FS-") or header[3:11] == b"-FVE-FS":
                converter = "bitlocker2john"
        except OSError:
            pass
    hash_input_name = evidence_path.name
    if evidence_path.is_dir():
        manifest = evidence_path / "Manifest.plist"
        if manifest.exists():
            converter = "itunes_backup2john.pl"
            hash_input_name = f"{evidence_path.name}/Manifest.plist"
    if not converter:
        raise ValueError(f"暂不支持该文件类型的口令提取：{evidence_path.suffix or '无扩展名'}")
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "password:john-crack", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=10, message="提取口令哈希")
    candidates = zip_password_candidates(evidence_path, password, limit=500)
    candidates_path = output_dir / "candidates.txt"
    candidates_path.write_text("\n".join(candidates) + "\n", encoding="utf-8")
    if converter == "truecrypt2john.py":
        vc_hit = crack_veracrypt_candidates(evidence_path, candidates)
        if vc_hit:
            password_value = str(vc_hit.pop("password"))
            redacted_result = {
                "output_dir": str(output_dir),
                "candidates": len(candidates),
                "converter": "builtin-veracrypt-sha512-aes-xts-validator",
                "mask": "",
                "cracked": True,
                "password_sha256": hashlib.sha256(password_value.encode()).hexdigest(),
                "passwords_redacted": True,
                "volume_mode": vc_hit.get("volume_mode"),
                "pim": vc_hit.get("pim"),
                "pbkdf2_hash": vc_hit.get("pbkdf2_hash"),
                "iterations": vc_hit.get("iterations"),
                "cipher_hypothesis": vc_hit.get("cipher_hypothesis"),
                "header_version": vc_hit.get("header_version"),
                "authentication": "VeraCrypt header magic/version validated after PBKDF2-HMAC-SHA512 and AES-XTS decryption; unsupported cascades are not claimed",
            }
            result = {**redacted_result, "password": password_value, "hidden": vc_hit.get("volume_mode") == "hidden", "backup_header": vc_hit.get("volume_mode") == "backup-header", "pim": vc_hit.get("pim")}
            update_job(conn, job_id, status="completed", progress=100, message="VeraCrypt 口令离线验证成功", result=redacted_result)
            audit(conn, "password.crack", {"job_id": job_id, "cracked": True, "method": "builtin-veracrypt-validator"})
            try:
                candidates_path.unlink(missing_ok=True)
            except OSError:
                pass
            return {"job_id": job_id, "status": "completed", **result}
    converter_command = converter
    if converter == "truecrypt2john.py":
        converter_command = "/tmp/truecrypt2john.patched.py"
    script = f"""
set -eu
if [ {shlex.quote(converter)} = "truecrypt2john.py" ]; then
  cp /usr/bin/truecrypt2john.py /tmp/truecrypt2john.patched.py
  sed -i 's/binascii.hexlify(header)/binascii.hexlify(header).decode()/' /tmp/truecrypt2john.patched.py
fi
{converter_command} {shlex.quote("/evidence/" + hash_input_name)} > /work/hash.txt 2>/work/converter.err || true
if [ ! -s /work/hash.txt ]; then cat /work/converter.err >&2; exit 2; fi
rm -f /work/john.pot /work/show.txt /work/john.log
(timeout {int(timeout)} john --pot=/work/john.pot --wordlist=/work/candidates.txt /work/hash.txt > /work/john.log 2>&1 || true)
if [ -n {shlex.quote(mask or "")} ] && [ ! -s /work/john.pot ]; then
  remaining={max(5, int(timeout // 2))}
  (timeout "$remaining" john --pot=/work/john.pot --mask={shlex.quote(mask or "")} /work/hash.txt >> /work/john.log 2>&1 || true)
fi
if [ "{1 if use_builtin_wordlist else 0}" = "1" ] && [ ! -s /work/john.pot ]; then
  remaining={max(5, int(timeout // 2))}
  (timeout "$remaining" john --pot=/work/john.pot --wordlist=/usr/share/john/password.lst /work/hash.txt >> /work/john.log 2>&1 || true)
fi
john --show --pot=/work/john.pot /work/hash.txt > /work/show.txt 2>/work/show.err || true
"""
    command = [
        "docker", "run", "--rm",
        "-v", f"{evidence_path.parent}:/evidence:ro",
        "-v", f"{output_dir}:/work",
        john_image(), "-c", script,
    ]
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=timeout + 60)
    except subprocess.TimeoutExpired:
        update_job(conn, job_id, status="failed", progress=100, message="口令破解超时", error=f"超过 {timeout + 60} 秒")
        return {"job_id": job_id, "status": "failed", "error": "口令破解超时"}
    for name, data in [("stdout.txt", completed.stdout or ""), ("stderr.txt", completed.stderr or "")]:
        (output_dir / name).write_text(data, encoding="utf-8", errors="replace")
    if completed.returncode != 0:
        error = (completed.stderr or completed.stdout or "John 哈希提取失败").strip()[-1000:]
        update_job(conn, job_id, status="failed", progress=100, message="口令哈希提取失败", error=error)
        return {"job_id": job_id, "status": "failed", "error": error}
    show = ""
    try:
        show = (output_dir / "show.txt").read_text(encoding="utf-8", errors="replace")
    except OSError:
        pass
    cracked = parse_john_show(show)
    # John pot/show files and imported password candidates contain plaintext
    # credentials. They are process inputs/outputs only, not forensic artifacts;
    # remove them before the job directory is retained or exported.
    for sensitive_name in ("john.pot", "show.txt", "candidates.txt", "john.log"):
        try:
            (output_dir / sensitive_name).unlink(missing_ok=True)
        except OSError:
            pass
    redacted_result = {
        "output_dir": str(output_dir),
        "candidates": len(candidates),
        "converter": converter,
        "mask": mask or "",
        "cracked": bool(cracked),
        "password_sha256": hashlib.sha256(cracked.encode()).hexdigest() if cracked else "",
        "passwords_redacted": True,
    }
    # The direct function return intentionally carries the plaintext only in
    # memory so automated triage can immediately try decryption. It is not
    # written to the job result, audit row, pot/show files, or artifacts.
    result = {**redacted_result, "password": cracked if cracked else None}
    if cracked:
        update_job(conn, job_id, status="completed", progress=100, message="口令破解成功", result=redacted_result)
        audit(conn, "password.crack", {"job_id": job_id, "cracked": True})
        return {"job_id": job_id, "status": "completed", **result}
    message = "自动字典未命中"
    update_job(conn, job_id, status="completed", progress=100, message=message, result=redacted_result)
    audit(conn, "password.crack", {"job_id": job_id, "cracked": False})
    return {"job_id": job_id, "status": "completed", **result}



def parse_ntlm_john_show(text: str) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for line in text.splitlines():
        if not line or line.startswith("0 password") or "password hashes cracked" in line:
            continue
        if "::" not in line or ":" not in line:
            continue
        username, remainder = line.split(":", 1)
        password = remainder.split("::", 1)[0]
        if username and password:
            rows.append({"username": username, "password": password})
    return rows


def crack_ntlm_network_hashes(case_path: str, evidence_id: int, timeout: int = 60) -> dict[str, Any]:
    """Crack network-captured NTLMv2 rows with case-derived and built-in dictionaries.

    Plaintext passwords are used only inside the worker job and are intentionally
    not written to artifacts, audit rows, or job results.
    """
    conn = connect(case_path)
    artifact = conn.execute(
        "SELECT * FROM artifacts WHERE evidence_id=? AND name='network_ntlm_credentials' ORDER BY id DESC LIMIT 1",
        (evidence_id,),
    ).fetchone()
    if not artifact:
        return {"status": "skipped", "reason": "no network_ntlm_credentials artifact"}
    rows = []
    try:
        for line in Path(str(artifact["storage_path"])).read_text(encoding="utf-8", errors="replace").splitlines():
            row = json.loads(line)
            if row.get("hashcat_format"):
                rows.append(row)
    except (OSError, json.JSONDecodeError):
        rows = []
    if not rows:
        return {"status": "skipped", "reason": "no crackable NTLM hash rows"}
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "password:ntlm-network-crack", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=15, message="破解网络 NTLMv2 凭据哈希")
    hash_path = output_dir / "ntlm_hashes.txt"
    hash_path.write_text("\n".join(str(row["hashcat_format"]) for row in rows) + "\n", encoding="utf-8")
    candidates = artifact_password_candidates(case_path, limit=240)
    candidates_path = output_dir / "candidates.txt"
    candidates_path.write_text("\n".join(candidates) + "\n", encoding="utf-8")
    script = f"""
set -eu
rm -f /work/john.pot /work/show.txt /work/john.log
(timeout {int(timeout)} john --pot=/work/john.pot --wordlist=/work/candidates.txt /work/ntlm_hashes.txt > /work/john.log 2>&1 || true)
if [ ! -s /work/john.pot ]; then
  remaining={max(5, int(timeout // 2))}
  (timeout "$remaining" john --pot=/work/john.pot --wordlist=/usr/share/john/password.lst /work/ntlm_hashes.txt >> /work/john.log 2>&1 || true)
fi
john --show --pot=/work/john.pot /work/ntlm_hashes.txt > /work/show.txt 2>/work/show.err || true
"""
    command = ["docker", "run", "--rm", "-v", f"{output_dir}:/work", john_image(), "-c", script]
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=timeout + 60)
    except subprocess.TimeoutExpired:
        update_job(conn, job_id, status="failed", progress=100, message="NTLM 哈希破解超时", error=f"超过 {timeout + 60} 秒")
        return {"job_id": job_id, "status": "failed", "error": "NTLM 哈希破解超时"}
    (output_dir / "stdout.txt").write_text(completed.stdout or "", encoding="utf-8", errors="replace")
    (output_dir / "stderr.txt").write_text(completed.stderr or "", encoding="utf-8", errors="replace")
    show = ""
    try:
        show = (output_dir / "show.txt").read_text(encoding="utf-8", errors="replace")
    except OSError:
        pass
    cracked_rows = parse_ntlm_john_show(show)
    # John pot/show files and imported dictionary candidates contain plaintext
    # credentials. They are process inputs/outputs only, not forensic artifacts;
    # remove them before the job directory is retained or exported.
    for sensitive_name in ("john.pot", "show.txt", "candidates.txt"):
        try:
            (output_dir / sensitive_name).unlink(missing_ok=True)
        except OSError:
            pass
    try:
        (output_dir / "john.log").unlink(missing_ok=True)
    except OSError:
        pass
    redacted_path = output_dir / "ntlm_cracked.redacted.jsonl"
    with redacted_path.open("w", encoding="utf-8") as handle:
        for row in cracked_rows:
            handle.write(json.dumps({"username": row["username"], "cracked": True, "password_sha256": hashlib.sha256(row["password"].encode()).hexdigest()}, ensure_ascii=False) + "\n")
    result = {
        "output_dir": str(output_dir),
        "hash_rows": len(rows),
        "candidates": len(candidates),
        "cracked_count": len(cracked_rows),
        "cracked_usernames": [row["username"] for row in cracked_rows],
        "cracked_password_sha256": {row["username"]: hashlib.sha256(row["password"].encode()).hexdigest() for row in cracked_rows},
        "passwords_redacted": True,
    }
    cur = conn.execute(
        """
        INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json)
        VALUES(?,?,?,?,?,?,?,?,datetime('now'),?)
        """,
        (case_id, evidence_id, job_id, "ntlm_credential_crack", "john-netntlmv2", "NTLM Network Credential Crack", len(cracked_rows), str(redacted_path), json.dumps({key: value for key, value in result.items() if key != "output_dir"}, ensure_ascii=False)),
    )
    conn.commit()
    result["artifact_id"] = int(cur.lastrowid)
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{len(cracked_rows)}/{len(rows)} 个哈希破解", result=result)
    audit(conn, "password.ntlm_network_crack", {"job_id": job_id, "cracked_count": len(cracked_rows), "hash_rows": len(rows)})
    return {"job_id": job_id, "status": "completed", **result}


def parse_simple_john_show(text: str) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for line in text.splitlines():
        if not line or line.startswith("0 password") or "password hashes cracked" in line:
            continue
        username, sep, password = line.partition(":")
        if sep and username and password:
            rows.append({"username": username, "password": password})
    return rows


def crack_sam_nt_hashes(case_path: str, evidence_id: int, timeout: int = 60) -> dict[str, Any]:
    """Crack extracted local SAM NT hashes with bounded dictionaries.

    Plaintext passwords are process-only. Redacted artifacts retain username and
    password SHA256 so cracking success can be correlated without persisting
    credentials in the case database or exported evidence package.
    """
    conn = connect(case_path)
    artifact = conn.execute(
        "SELECT * FROM artifacts WHERE evidence_id=? AND artifact_type='windows_sam_accounts' ORDER BY id DESC LIMIT 1",
        (evidence_id,),
    ).fetchone()
    if not artifact:
        return {"status": "skipped", "reason": "no windows_sam_accounts artifact"}
    rows = []
    try:
        for line in Path(str(artifact["storage_path"])).read_text(encoding="utf-8", errors="replace").splitlines():
            row = json.loads(line)
            if row.get("nt_hash"):
                rows.append(row)
    except (OSError, json.JSONDecodeError):
        rows = []
    if not rows:
        return {"status": "skipped", "reason": "no non-empty SAM NT hashes"}
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "password:sam-nt-crack", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=15, message="破解 SAM NT 哈希")
    hash_path = output_dir / "sam_nt_hashes.txt"
    hash_path.write_text("\n".join(f"{row.get('username') or 'user'}:{row['nt_hash']}" for row in rows) + "\n", encoding="utf-8")
    candidates = artifact_password_candidates(case_path, limit=240)
    candidates_path = output_dir / "candidates.txt"
    candidates_path.write_text("\n".join(candidates) + "\n", encoding="utf-8")
    script = f"""
set -eu
rm -f /work/john.pot /work/show.txt /work/john.log
(timeout {int(timeout)} john --pot=/work/john.pot --wordlist=/work/candidates.txt --format=nt /work/sam_nt_hashes.txt > /work/john.log 2>&1 || true)
if [ ! -s /work/john.pot ]; then
  remaining={max(5, int(timeout // 2))}
  (timeout "$remaining" john --pot=/work/john.pot --wordlist=/usr/share/john/password.lst --format=nt /work/sam_nt_hashes.txt >> /work/john.log 2>&1 || true)
fi
john --show --pot=/work/john.pot --format=nt /work/sam_nt_hashes.txt > /work/show.txt 2>/work/show.err || true
"""
    command = ["docker", "run", "--rm", "-v", f"{output_dir}:/work", john_image(), "-c", script]
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=timeout + 60)
    except subprocess.TimeoutExpired:
        update_job(conn, job_id, status="failed", progress=100, message="SAM NT 哈希破解超时", error=f"超过 {timeout + 60} 秒")
        return {"job_id": job_id, "status": "failed", "error": "SAM NT 哈希破解超时"}
    (output_dir / "stdout.txt").write_text(completed.stdout or "", encoding="utf-8", errors="replace")
    (output_dir / "stderr.txt").write_text(completed.stderr or "", encoding="utf-8", errors="replace")
    show = ""
    try:
        show = (output_dir / "show.txt").read_text(encoding="utf-8", errors="replace")
    except OSError:
        pass
    cracked_rows = parse_simple_john_show(show)
    for sensitive_name in ("john.pot", "show.txt", "candidates.txt", "john.log"):
        try:
            (output_dir / sensitive_name).unlink(missing_ok=True)
        except OSError:
            pass
    redacted_path = output_dir / "sam_nt_cracked.redacted.jsonl"
    with redacted_path.open("w", encoding="utf-8") as handle:
        for row in cracked_rows:
            handle.write(json.dumps({"username": row["username"], "cracked": True, "password_sha256": hashlib.sha256(row["password"].encode()).hexdigest()}, ensure_ascii=False) + "\n")
    result = {
        "output_dir": str(output_dir),
        "hash_rows": len(rows),
        "candidates": len(candidates),
        "cracked_count": len(cracked_rows),
        "cracked_usernames": [row["username"] for row in cracked_rows],
        "cracked_password_sha256": {row["username"]: hashlib.sha256(row["password"].encode()).hexdigest() for row in cracked_rows},
        "passwords_redacted": True,
    }
    cur = conn.execute(
        """
        INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json)
        VALUES(?,?,?,?,?,?,?,?,datetime('now'),?)
        """,
        (case_id, evidence_id, job_id, "sam_nt_crack", "john-nt", "SAM NT Hash Crack", len(cracked_rows), str(redacted_path), json.dumps({key: value for key, value in result.items() if key != "output_dir"}, ensure_ascii=False)),
    )
    conn.commit()
    result["artifact_id"] = int(cur.lastrowid)
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{len(cracked_rows)}/{len(rows)} 个哈希破解", result=result)
    audit(conn, "password.sam_nt_crack", {"job_id": job_id, "cracked_count": len(cracked_rows), "hash_rows": len(rows)})
    return {"job_id": job_id, "status": "completed", **result}

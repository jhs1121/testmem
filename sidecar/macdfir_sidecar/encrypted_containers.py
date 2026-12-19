from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .age_forensics import analyze_age_file, is_age_file
from .openssl_enc_forensics import analyze_openssl_encrypted_file, looks_like_openssl_encrypted
from .pgp_forensics import analyze_pgp_encrypted_file, looks_like_pgp_encrypted
from .toolchain import tool_python
from .evidence import get_evidence, import_evidence
from .jobs import create_job, update_job


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")


def container_kind(path: Path) -> str:
    try:
        header = path.read_bytes()[:512]
    except OSError:
        return "unknown"
    if header.startswith(b"LUKS\xba\xbe"):
        return "luks"
    if header.startswith(b"-FVE-FS-") or header[3:11] == b"-FVE-FS":
        return "bitlocker"
    return "veracrypt-or-truecrypt"


def run_sudo(command: list[str], password_input: str | None = None, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["sudo", "-n", *command],
        input=password_input,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def decrypt_container(
    case_path: str,
    evidence_id: int,
    password: str,
    hidden: bool = False,
    backup_header: bool = False,
    pim: int | None = None,
    recursive: bool = True,
    max_decrypted_bytes: int = 20 * 1024 * 1024 * 1024,
) -> dict[str, Any]:
    """Open a LUKS/BitLocker/VeraCrypt/TrueCrypt container with cryptsetup and image it read-only.

    The password is passed only through stdin and is never written to job results,
    audit rows, command lines, or artifact storage.
    """
    evidence = get_evidence(case_path, evidence_id)
    source = Path(evidence["path"]).expanduser().resolve()
    if not source.is_file():
        raise RuntimeError("加密容器必须是单个文件")
    if looks_like_pgp_encrypted(source):
        conn = connect(case_path)
        case_id = get_case_id(conn)
        job_id = create_job(conn, case_id, "encrypted:analyze-decrypt-pgp-file", evidence_id)
        root = Path(case_path).expanduser().resolve()
        output_dir = root / "artifacts" / f"job_{job_id}"
        output_dir.mkdir(parents=True, exist_ok=True)
        update_job(conn, job_id, status="running", progress=20, message="解析 OpenPGP 元数据并尝试使用本地私钥解密")
        pgp_result = analyze_pgp_encrypted_file(source, output_dir, passphrase=password or "", max_plaintext=max_decrypted_bytes)
        rows_path = Path(str(pgp_result["rows_path"]))
        handoff_path = Path(str(pgp_result["handoff_path"]))
        child_id = None
        if pgp_result.get("status") == "decrypted" and pgp_result.get("output_path"):
            child = import_evidence(case_path, str(pgp_result["output_path"]), label=f"{evidence.get('label') or source.name} · OpenPGP明文")
            child_id = int(child["id"])
        artifact_ids = []
        for artifact_type, parser, name, artifact_path, metadata in [
            ("pgp_encrypted_file", "pgp-forensics", "OpenPGP Encrypted File Analysis", rows_path, {"pgp_status": pgp_result.get("status"), "child_evidence_id": child_id}),
            ("analyst_handoff", "pgp-forensics", "OpenPGP Analyst Handoff", handoff_path, {"pgp_status": pgp_result.get("status")}),
        ]:
            cur = conn.execute(
                "INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (case_id, evidence_id, job_id, artifact_type, parser, name, 1, str(artifact_path), utc_now(), json.dumps(metadata, ensure_ascii=False)),
            )
            artifact_ids.append(int(cur.lastrowid))
        conn.commit()
        triage_summary: dict[str, Any] = {}
        if recursive and child_id:
            try:
                from .triage import triage_evidence
                child_result = triage_evidence(case_path, child_id, execute=True, depth=1)
                triage_summary = {"category": child_result.get("category"), "artifact_count": child_result.get("artifact_count"), "errors": child_result.get("errors", [])}
            except Exception as exc:
                triage_summary = {"error": str(exc)[-1000:]}
        result = {"job_id": job_id, "status": "completed", "artifact_ids": artifact_ids, "container_kind": "openpgp-message", "pgp_status": pgp_result.get("status"), "child_evidence_id": child_id, "decrypted_size_bytes": pgp_result.get("output_size", 0), "recursive_triage": triage_summary, "handoff_path": str(handoff_path), "authentication": "GnuPG secret-key decryption; plaintext not inferred unless gpg exits successfully"}
        message = "OpenPGP 解密与分流完成" if pgp_result.get("status") == "decrypted" else "OpenPGP 元数据与人工接手包已生成"
        update_job(conn, job_id, status="completed", progress=100, message=message, result=result)
        audit(conn, "pgp_file.analyze", {"job_id": job_id, "pgp_status": pgp_result.get("status"), "child_evidence_id": child_id})
        return result
    if not password:
        raise ValueError("必须提供加密容器口令；口令只通过 stdin 传递，不会写入案件")
    if is_age_file(source):
        conn = connect(case_path)
        case_id = get_case_id(conn)
        job_id = create_job(conn, case_id, "encrypted:decrypt-age-file", evidence_id)
        root = Path(case_path).expanduser().resolve()
        output_dir = root / "artifacts" / f"job_{job_id}"
        output_dir.mkdir(parents=True, exist_ok=True)
        update_job(conn, job_id, status="running", progress=20, message="验证并解密 age v1 文件")
        age_result = analyze_age_file(source, output_dir, passphrase=password, max_plaintext=max_decrypted_bytes)
        if age_result.get("status") != "decrypted-authenticated":
            error = str(age_result.get("error") or "age 解密失败")
            update_job(conn, job_id, status="failed", progress=100, message="age 文件解密失败", error=error)
            return {"job_id": job_id, "status": "failed", "error": error}
        decrypted = Path(str(age_result["output_path"]))
        child = import_evidence(case_path, str(decrypted), label=f"{evidence.get('label') or source.name} · age明文")
        rows_path = Path(str(age_result["rows_path"]))
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (case_id, evidence_id, job_id, "age_decrypted_file", "age-forensics", "age Authenticated Decryption", 1, str(rows_path), utc_now(), json.dumps({"recipient": age_result.get("recipient"), "child_evidence_id": int(child["id"])}, ensure_ascii=False)),
        )
        conn.commit()
        artifact_id = int(cur.lastrowid)
        triage_summary: dict[str, Any] = {}
        if recursive:
            try:
                from .triage import triage_evidence
                child_result = triage_evidence(case_path, int(child["id"]), execute=True, depth=1)
                triage_summary = {"category": child_result.get("category"), "artifact_count": child_result.get("artifact_count"), "errors": child_result.get("errors", [])}
            except Exception as exc:
                triage_summary = {"error": str(exc)[-1000:]}
        result = {"job_id": job_id, "status": "completed", "artifact_id": artifact_id, "container_kind": "age-v1", "child_evidence_id": int(child["id"]), "decrypted_size_bytes": decrypted.stat().st_size, "recursive_triage": triage_summary, "authentication": "age file-key unwrap + header HMAC + per-chunk ChaCha20-Poly1305"}
        update_job(conn, job_id, status="completed", progress=100, message="age 文件认证解密与分流完成", result=result)
        audit(conn, "age_file.decrypt", {"job_id": job_id, "child_evidence_id": int(child["id"])})
        return result
    if source.suffix.lower() in {".kdbx", ".kdb"}:
        conn = connect(case_path)
        case_id = get_case_id(conn)
        job_id = create_job(conn, case_id, "encrypted:decrypt-keepass", evidence_id)
        root = Path(case_path).expanduser().resolve()
        output_dir = root / "artifacts" / f"job_{job_id}"
        output_dir.mkdir(parents=True, exist_ok=True)
        update_job(conn, job_id, status="running", progress=20, message="验证并解密 KeePass 数据库")
        python = tool_python("windows-artifacts")
        script = Path(__file__).resolve().parents[2] / "scripts" / "keepass_export.py"
        if python is None or not script.exists():
            error = "windows-artifacts/pykeepass 工具链未安装"
            update_job(conn, job_id, status="failed", progress=100, message="KeePass 工具链缺失", error=error)
            return {"job_id": job_id, "status": "failed", "error": error}
        completed = subprocess.run([str(python), str(script), str(source), str(output_dir)], input=password + "\n", text=True, capture_output=True, timeout=180)
        try:
            helper_result = json.loads((completed.stdout or "").strip().splitlines()[-1]) if completed.stdout.strip() else {}
        except Exception:
            helper_result = {}
        if completed.returncode != 0 or helper_result.get("status") != "completed":
            error = str(helper_result.get("error") or completed.stderr or completed.stdout or "KeePass 解密失败")[-2000:]
            update_job(conn, job_id, status="failed", progress=100, message="KeePass 解密失败", error=error)
            return {"job_id": job_id, "status": "failed", "error": error}
        rows_path = Path(str(helper_result["rows_path"]))
        handoff = output_dir / "keepass_analyst_handoff.md"
        handoff.write_text("# KeePass analyst handoff\n\n- redacted rows: `" + str(rows_path) + "`\n- controlled plaintext export: `" + str(helper_result.get("controlled_plaintext_path", "")) + "` (chmod 600)\n- attachments directory: `" + str(output_dir / "attachments") + "`\n- Do not publish controlled plaintext credentials; rows preserve hashes, lengths, group paths, titles and flag-like public tokens.\n", encoding="utf-8")
        artifact_ids = []
        for artifact_type, name, artifact_path, count in [
            ("keepass_entries", "KeePass Redacted Entries", rows_path, int(helper_result.get("entries") or 0)),
            ("analyst_handoff", "KeePass Analyst Handoff", handoff, 1),
        ]:
            cur = conn.execute(
                "INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (case_id, evidence_id, job_id, artifact_type, "pykeepass", name, count, str(artifact_path), utc_now(), json.dumps({"flag_candidates": helper_result.get("flag_candidates", [])}, ensure_ascii=False)),
            )
            artifact_ids.append(int(cur.lastrowid))
        conn.commit()
        result = {"job_id": job_id, "status": "completed", "artifact_ids": artifact_ids, "container_kind": "keepass-kdbx", "entries": int(helper_result.get("entries") or 0), "authentication": "KeePass database key validation performed by pykeepass", "flag_candidates": helper_result.get("flag_candidates", [])[:20]}
        update_job(conn, job_id, status="completed", progress=100, message="KeePass 解密完成", result=result)
        audit(conn, "keepass.decrypt", {"job_id": job_id, "entries": int(helper_result.get("entries") or 0)})
        return result
    if looks_like_openssl_encrypted(source):
        conn = connect(case_path)
        case_id = get_case_id(conn)
        job_id = create_job(conn, case_id, "encrypted:decrypt-openssl-file", evidence_id)
        root = Path(case_path).expanduser().resolve()
        output_dir = root / "artifacts" / f"job_{job_id}"
        output_dir.mkdir(parents=True, exist_ok=True)
        update_job(conn, job_id, status="running", progress=20, message="验证并解密 OpenSSL salted 文件")
        openssl_result = analyze_openssl_encrypted_file(source, output_dir, passphrase=password, max_plaintext=max_decrypted_bytes)
        if openssl_result.get("status") != "decrypted-padding-validated":
            error = str(openssl_result.get("error") or "OpenSSL enc 解密失败")
            update_job(conn, job_id, status="failed", progress=100, message="OpenSSL enc 解密失败", error=error)
            return {"job_id": job_id, "status": "failed", "error": error}
        decrypted = Path(str(openssl_result["output_path"]))
        child = import_evidence(case_path, str(decrypted), label=f"{evidence.get('label') or source.name} · OpenSSL明文")
        rows_path = Path(str(openssl_result["rows_path"]))
        cur = conn.execute(
            "INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (case_id, evidence_id, job_id, "openssl_enc_decrypted_file", "openssl-enc-forensics", "OpenSSL enc Authenticated-Structure Decryption", 1, str(rows_path), utc_now(), json.dumps({"child_evidence_id": int(child["id"]), "metadata": openssl_result.get("metadata")}, ensure_ascii=False)),
        )
        conn.commit()
        artifact_id = int(cur.lastrowid)
        triage_summary: dict[str, Any] = {}
        if recursive:
            try:
                from .triage import triage_evidence
                child_result = triage_evidence(case_path, int(child["id"]), execute=True, depth=1)
                triage_summary = {"category": child_result.get("category"), "artifact_count": child_result.get("artifact_count"), "errors": child_result.get("errors", [])}
            except Exception as exc:
                triage_summary = {"error": str(exc)[-1000:]}
        result = {"job_id": job_id, "status": "completed", "artifact_id": artifact_id, "container_kind": "openssl-enc", "child_evidence_id": int(child["id"]), "decrypted_size_bytes": decrypted.stat().st_size, "recursive_triage": triage_summary, "authentication": "PBKDF2-HMAC-SHA256 plus AES-CBC PKCS7 padding validation"}
        update_job(conn, job_id, status="completed", progress=100, message="OpenSSL 文件解密与分流完成", result=result)
        audit(conn, "openssl_enc.decrypt", {"job_id": job_id, "child_evidence_id": int(child["id"])})
        return result
    if os.name != "posix" or not shutil.which("cryptsetup"):
        raise RuntimeError("当前环境缺少 cryptsetup；macOS 上建议安装 VeraCrypt 后使用原生挂载，Linux 一键环境使用 cryptsetup")
    if source.stat().st_size > max_decrypted_bytes:
        raise RuntimeError(f"容器超过解密导出限额 {max_decrypted_bytes} 字节；请调整限额或分段分析")
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "encrypted:decrypt-container", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    mapper_name = f"macdfir_{job_id}"
    mapper = f"/dev/mapper/{mapper_name}"
    kind = container_kind(source)
    update_job(conn, job_id, status="running", progress=10, message=f"打开 {kind} 加密容器")
    open_command = ["cryptsetup", "open", "--readonly"]
    if kind == "luks":
        open_command += ["--type", "luks"]
    elif kind == "bitlocker":
        open_command += ["--type", "bitlk"]
    else:
        open_command += ["--type", "tcrypt", "--veracrypt"]
        if hidden:
            open_command.append("--tcrypt-hidden")
        if backup_header:
            open_command.append("--tcrypt-backup")
        if pim is not None:
            open_command += ["--veracrypt-pim", str(int(pim))]
    open_command += [str(source), mapper_name]
    decrypted = output_dir / "decrypted-container.raw"
    opened = False
    error = ""
    try:
        completed = run_sudo(open_command, password_input=password + "\n", timeout=180)
        (output_dir / "cryptsetup-open.stderr.txt").write_text(completed.stderr or "", encoding="utf-8", errors="replace")
        if completed.returncode != 0:
            error = (completed.stderr or "口令错误或 cryptsetup 无法打开容器").strip()[-1200:]
            raise RuntimeError(error)
        opened = True
        update_job(conn, job_id, progress=35, message="只读导出解密后的明文镜像")
        dd_command = ["dd", f"if={mapper}", f"of={decrypted}", "bs=8M", "status=none", "conv=fsync"]
        completed = run_sudo(dd_command, timeout=max(300, min(7200, int(source.stat().st_size / 20_000_000) + 120)))
        (output_dir / "dd.stderr.txt").write_text(completed.stderr or "", encoding="utf-8", errors="replace")
        if completed.returncode != 0 or not decrypted.exists() or decrypted.stat().st_size == 0:
            error = (completed.stderr or "明文镜像导出失败").strip()[-1200:]
            raise RuntimeError(error)
        run_sudo(["chown", f"{os.getuid()}:{os.getgid()}", str(decrypted)], timeout=30)
    finally:
        if opened:
            run_sudo(["cryptsetup", "close", mapper_name], timeout=60)
    if error:
        update_job(conn, job_id, status="failed", progress=100, message="加密容器解密失败", error=error)
        return {"job_id": job_id, "status": "failed", "error": error}
    update_job(conn, job_id, progress=70, message="登记明文镜像并递归分流")
    child = import_evidence(case_path, str(decrypted), label=f"{evidence.get('label') or source.name} · 明文镜像", evidence_type_override="disk_image")
    decrypted_sha256 = hashlib.sha256(decrypted.read_bytes()).hexdigest()
    row = {
        "source_path": str(source),
        "container_kind": kind,
        "hidden_volume": bool(hidden),
        "backup_header": bool(backup_header),
        "decrypted_path": str(decrypted),
        "decrypted_size_bytes": decrypted.stat().st_size,
        "decrypted_sha256": decrypted_sha256,
        "child_evidence_id": int(child["id"]),
        "password_supplied": True,
        "manual_next_step": "The decrypted image is a byte-for-byte read-only export of the opened encrypted volume. Validate filesystem contents independently; if the wrong plaintext appears for VeraCrypt/TrueCrypt, retry deliberately with hidden-volume, backup-header and PIM options rather than treating one decryption as exhaustive.",
    }
    rows_path = output_dir / "encrypted_container.jsonl"
    write_jsonl(rows_path, [row])
    handoff_path = output_dir / "encrypted_container_analyst_handoff.md"
    handoff_path.write_text(
        "# Encrypted Container Analyst Handoff\n\n"
        f"- source: `{source}`\n"
        f"- container kind: `{kind}`\n"
        f"- hidden volume mode: `{bool(hidden)}`\n"
        f"- backup header mode: `{bool(backup_header)}`\n"
        f"- decrypted image: `{decrypted}`\n"
        f"- decrypted SHA256: `{decrypted_sha256}`\n"
        f"- decrypted size: `{decrypted.stat().st_size}` bytes\n"
        f"- child evidence id: `{int(child['id'])}`\n\n"
        "The password itself is intentionally absent from this handoff, job results, audit rows and command history. The plaintext export is controlled evidence: preserve its hash and do not publish it unnecessarily. If the content is unexpected, manually test the other VeraCrypt/TrueCrypt modes (outer/hidden/backup header/PIM) and document which mode produced the plaintext.\n",
        encoding="utf-8",
    )
    artifact_ids = []
    for artifact_type, name, artifact_path, count in [
        ("encrypted_container", "Encrypted Container", rows_path, 1),
        ("analyst_handoff", "Encrypted Container Analyst Handoff", handoff_path, 1),
    ]:
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (
                case_id,
                evidence_id,
                job_id,
                artifact_type,
                "cryptsetup",
                name,
                count,
                str(artifact_path),
                utc_now(),
                json.dumps({"container_kind": kind, "child_evidence_id": int(child["id"]), "hidden_volume": bool(hidden)}, ensure_ascii=False),
            ),
        )
        artifact_ids.append(int(cur.lastrowid))
    conn.commit()
    artifact_id = artifact_ids[0]
    triage_summary: dict[str, Any] = {}
    if recursive:
        try:
            from .triage import triage_evidence

            child_result = triage_evidence(case_path, int(child["id"]), execute=True, depth=1)
            triage_summary = {
                "category": child_result.get("category"),
                "artifact_count": child_result.get("artifact_count"),
                "errors": child_result.get("errors", []),
            }
        except Exception as exc:
            triage_summary = {"error": str(exc)[-1000:]}
    result = {
        "job_id": job_id,
        "status": "completed",
        "artifact_id": artifact_id,
        "artifact_ids": artifact_ids,
        "container_kind": kind,
        "child_evidence_id": int(child["id"]),
        "decrypted_size_bytes": decrypted.stat().st_size,
        "recursive_triage": triage_summary,
        "decrypted_sha256": decrypted_sha256,
        "handoff_path": str(handoff_path),
    }
    update_job(conn, job_id, status="completed", progress=100, message="加密容器解密与分流完成", result=result)
    audit(conn, "encrypted_container.decrypt", {"job_id": job_id, "container_kind": kind, "child_evidence_id": int(child["id"])})
    return result

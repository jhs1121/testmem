from __future__ import annotations

import json
import shlex
import subprocess
from pathlib import Path
from typing import Any

from .archive_extract import zip_password_candidates
from .db import audit, connect, get_case_id
from .evidence import get_evidence
from .jobs import create_job, update_job
from .toolchain import install_marker, load_manifests

CONVERTERS = {
    ".zip": "zip2john",
    ".rar": "rar2john",
    ".7z": "7z2john.pl",
    ".ab": "androidbackup2john.py",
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


def parse_john_show(text: str) -> str:
    for line in text.splitlines():
        if not line or line.startswith("0 password") or "password hashes cracked" in line:
            continue
        parts = line.split(":")
        if len(parts) >= 2 and parts[1] and not parts[1].startswith("$"):
            return parts[1]
    return ""


def crack_password(case_path: str, evidence_id: int, password: str | None = None, timeout: int = 90, use_builtin_wordlist: bool = True) -> dict[str, Any]:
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
    script = f"""
set -eu
{converter} {shlex.quote("/evidence/" + hash_input_name)} > /work/hash.txt 2>/work/converter.err || true
if [ ! -s /work/hash.txt ]; then cat /work/converter.err >&2; exit 2; fi
rm -f /work/john.pot /work/show.txt /work/john.log
(timeout {int(timeout)} john --pot=/work/john.pot --wordlist=/work/candidates.txt /work/hash.txt > /work/john.log 2>&1 || true)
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
    result = {
        "output_dir": str(output_dir),
        "candidates": len(candidates),
        "converter": converter,
        "cracked": bool(cracked),
        "password": cracked if cracked else None,
        "show": show[-1000:],
    }
    if cracked:
        update_job(conn, job_id, status="completed", progress=100, message="口令破解成功", result=result)
        audit(conn, "password.crack", {"job_id": job_id, "cracked": True})
        return {"job_id": job_id, "status": "completed", **result}
    message = "自动字典未命中"
    update_job(conn, job_id, status="completed", progress=100, message=message, result=result)
    audit(conn, "password.crack", {"job_id": job_id, "cracked": False})
    return {"job_id": job_id, "status": "completed", **result}

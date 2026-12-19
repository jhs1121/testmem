from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import time
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job
from .toolchain import toolchain_root

BOLT_MAGIC_OFFSET = 16
BOLT_MAGIC = b"\xed\xda\x0c\xed"
FLAG_RE = re.compile(r"[A-Za-z0-9_]{2,32}\{[A-Za-z0-9_!@#$%^&*+=:;,.?/\\|-]{4,160}\}")


def looks_like_bbolt_db(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            handle.seek(BOLT_MAGIC_OFFSET)
            return handle.read(4) == BOLT_MAGIC
    except OSError:
        return False


def find_etcd_binary(name: str) -> Path | None:
    roots = [toolchain_root() / "binaries" / "etcd-tools", Path("/tmp/etcdtest")]
    for root in roots:
        if root.exists():
            matches = sorted(path for path in root.rglob(name) if path.is_file())
            if matches:
                return matches[0]
    found = shutil.which(name)
    return Path(found) if found else None


def reserve_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = int(sock.getsockname()[1])
    sock.close()
    return port


def run_json(command: list[str], timeout: int = 20) -> dict[str, Any]:
    completed = subprocess.run(command, text=True, capture_output=True, timeout=timeout)
    if completed.returncode != 0:
        raise RuntimeError((completed.stderr or completed.stdout or f"exit {completed.returncode}")[-1200:])
    try:
        return json.loads(completed.stdout or "{}")
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"invalid JSON from {' '.join(command[:3])}: {completed.stdout[:300]}") from exc


def decode_kv(kv: dict[str, Any]) -> dict[str, Any]:
    key = base64.b64decode(kv.get("key") or "").decode("utf-8", "replace")
    raw = base64.b64decode(kv.get("value") or "")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("utf-8", "replace")
    return {
        "key": key,
        "value": text,
        "value_bytes": len(raw),
        "create_revision": int(kv.get("create_revision") or 0),
        "mod_revision": int(kv.get("mod_revision") or 0),
        "version": int(kv.get("version") or 0),
    }


def mask_value(value: str) -> str:
    if not value:
        return ""
    compact = re.sub(r"\s+", "", value)
    if len(compact) <= 6:
        return "…"
    return compact[:4] + "…" + compact[-4:]


def analyze_etcd_snapshot(snapshot: Path, output_dir: Path, max_revisions: int = 300, startup_timeout: float = 12.0) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    etcd = find_etcd_binary("etcd")
    etcdctl = find_etcd_binary("etcdctl")
    etcdutl = find_etcd_binary("etcdutl")
    if not etcd or not etcdctl or not etcdutl:
        return {"status": "toolchain-missing", "error": "etcd-tools 一键工具链未安装", "manual_next_step": "Install etcd-tools, then rerun the scan. The snapshot itself is a bbolt database and must be restored before historical revisions can be queried."}
    restored = output_dir / "restored_etcd_data"
    if restored.exists():
        shutil.rmtree(restored)
    restore = subprocess.run([str(etcdutl), "snapshot", "restore", str(snapshot), "--data-dir", str(restored)], text=True, capture_output=True, timeout=120)
    if restore.returncode != 0:
        return {"status": "failed", "error": (restore.stderr or restore.stdout)[-1500:], "manual_next_step": "etcdutl could not restore this bbolt file. Verify it is an etcd snapshot/backend DB rather than another bbolt application database."}
    port = reserve_port()
    endpoint = f"http://127.0.0.1:{port}"
    log_path = output_dir / "etcd_server.log"
    env = os.environ.copy()
    env["ETCDCTL_API"] = "3"
    process = subprocess.Popen(
        [str(etcd), "--data-dir", str(restored), "--listen-client-urls", endpoint, "--advertise-client-urls", endpoint, "--listen-peer-urls", f"http://127.0.0.1:{reserve_port()}"],
        stdout=log_path.open("w", encoding="utf-8"),
        stderr=subprocess.STDOUT,
        env=env,
    )
    try:
        deadline = time.time() + startup_timeout
        status: dict[str, Any] | None = None
        while time.time() < deadline:
            try:
                rows = run_json([str(etcdctl), "--endpoints", endpoint, "endpoint", "status", "-w", "json"], timeout=5)
                if rows:
                    status = rows[0]
                    break
            except Exception:
                time.sleep(0.25)
        if status is None:
            return {"status": "failed", "error": "restored etcd server did not become ready", "server_log": str(log_path)}
        current_revision = int((((status.get("Status") or {}).get("header") or {}).get("revision")) or 0)
        first_revision = max(2, current_revision - max(0, max_revisions) + 1)
        revision_states: list[dict[str, Any]] = []
        unique: dict[tuple[str, str], dict[str, Any]] = {}
        for revision in range(first_revision, current_revision + 1):
            try:
                data = run_json([str(etcdctl), "--endpoints", endpoint, "get", "/", "--prefix", f"--rev={revision}", "-w", "json"], timeout=10)
            except Exception:
                continue
            decoded = [decode_kv(kv) for kv in data.get("kvs") or []]
            revision_states.append({"revision": revision, "kvs": decoded})
            for item in decoded:
                digest = hashlib.sha256(item["value"].encode("utf-8", "replace")).hexdigest()
                identity = (item["key"], digest)
                if identity not in unique:
                    unique[identity] = {
                        "kind": "etcd_key_value_revision",
                        "key": item["key"],
                        "first_seen_revision": revision,
                        "last_seen_revision": revision,
                        "create_revision": item["create_revision"],
                        "mod_revision": item["mod_revision"],
                        "value_sha256": digest,
                        "value_length": len(item["value"]),
                        "value_masked": mask_value(item["value"]),
                        "empty_value": not bool(item["value"]),
                        "flag_candidates": sorted(set(FLAG_RE.findall(item["value"]))),
                        "aws_access_key_like": bool(re.search(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", item["value"])),
                        "manual_next_step": "This row is a redacted revision state. Exact values are in the controlled chmod-600 export. Correlate create/mod revision, later empty overwrite and cloud key paths before treating a recovered credential as valid.",
                    }
                else:
                    unique[identity]["last_seen_revision"] = revision
        rows = sorted(unique.values(), key=lambda row: (row["key"], row["first_seen_revision"]))
        for row in rows:
            row["overwritten_or_deleted_later"] = any(state["revision"] > row["last_seen_revision"] and not any(kv["key"] == row["key"] and hashlib.sha256(kv["value"].encode("utf-8", "replace")).hexdigest() == row["value_sha256"] for kv in state["kvs"]) for state in revision_states[-5:])
        controlled = output_dir / "etcd_revision_history_controlled_plaintext.json"
        controlled.write_text(json.dumps({"source": str(snapshot), "current_revision": current_revision, "queried_revision_start": first_revision, "revision_states": revision_states}, ensure_ascii=False, indent=2), encoding="utf-8")
        os.chmod(controlled, 0o600)
        rows_path = output_dir / "etcd_revision_history_redacted.jsonl"
        with rows_path.open("w", encoding="utf-8") as handle:
            for row in rows:
                handle.write(json.dumps(row, ensure_ascii=False) + "\n")
        handoff = output_dir / "etcd_analyst_handoff.md"
        handoff.write_text(
            "# etcd snapshot analyst handoff\n\n"
            f"- source snapshot: `{snapshot}`\n"
            f"- redacted rows: `{rows_path}`\n"
            f"- controlled plaintext revision states: `{controlled}` (chmod 600)\n"
            f"- restored data dir: `{restored}`\n"
            f"- queried revisions: {first_revision}..{current_revision} (cap {max_revisions})\n"
            "- Empty current values do not erase historical versions. Look for keys whose earlier revision contains AWS/cloud credentials or config, then pivot through controlled local evidence only.\n",
            encoding="utf-8",
        )
        return {
            "status": "completed",
            "current_revision": current_revision,
            "queried_revision_start": first_revision,
            "revision_states": len(revision_states),
            "unique_key_values": len(rows),
            "nonempty_values": sum(1 for row in rows if not row["empty_value"]),
            "aws_access_key_like": sum(1 for row in rows if row.get("aws_access_key_like")),
            "rows_path": str(rows_path),
            "controlled_plaintext_path": str(controlled),
            "handoff_path": str(handoff),
            "restored_data_dir": str(restored),
        }
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()


def run_etcd_scan(case_path: str, evidence_id: int) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "etcd:scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    try:
        result = analyze_etcd_snapshot(path, output_dir)
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="etcd snapshot 解析失败", error=str(exc)[-2000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-2000:]}
    artifact_ids = []
    if result.get("status") == "completed":
        for artifact_type, name, artifact_path, count in [
            ("etcd_revision_history", "etcd Revision History Redacted", Path(result["rows_path"]), int(result.get("unique_key_values") or 0)),
            ("analyst_handoff", "etcd Analyst Handoff", Path(result["handoff_path"]), 1),
        ]:
            cur = conn.execute(
                "INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (case_id, evidence_id, job_id, artifact_type, "etcd-tools", name, count, str(artifact_path), utc_now(), json.dumps({"current_revision": result.get("current_revision"), "controlled_plaintext_path": result.get("controlled_plaintext_path")}, ensure_ascii=False)),
            )
            artifact_ids.append(int(cur.lastrowid))
        conn.commit()
    result.update({"job_id": job_id, "artifact_ids": artifact_ids})
    status = "completed" if result.get("status") == "completed" else "failed"
    update_job(conn, job_id, status=status, progress=100, message="etcd snapshot 解析完成" if status == "completed" else "etcd snapshot 解析失败", result=result if status == "completed" else None, error=None if status == "completed" else str(result.get("error", "unknown"))[-2000:])
    audit(conn, "etcd.scan", {"job_id": job_id, "rows": result.get("unique_key_values", 0)})
    return result

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence, import_evidence
from .jobs import create_job, update_job
from .toolchain import tool_python, toolchain_root


def mvt_command(platform_name: str, evidence: dict[str, Any]) -> tuple[Path, list[str]]:
    python = tool_python("mvt")
    if not python:
        raise RuntimeError("MVT 未安装，请先在环境中心安装")
    binary_dir = python.parent
    evidence_type = evidence.get("evidence_type", "")
    if platform_name == "ios":
        executable = binary_dir / "mvt-ios"
        command = "check-backup" if evidence_type in {"ios_backup", "ios_backup_archive"} else "check-fs"
    elif platform_name == "android":
        executable = binary_dir / "mvt-android"
        if evidence_type == "androidqf_acquisition":
            command = "check-androidqf"
        elif evidence_type == "android_backup":
            command = "check-backup"
        elif evidence_type in {"android_extraction", "android_archive"}:
            raise ValueError("MVT 不支持直接扫描 /data/data 原始提取；请使用 androidqf 采集包或 Android .ab 备份")
        else:
            command = "check-androidqf"
    else:
        raise ValueError("platform 必须是 ios 或 android")
    if not executable.exists():
        raise RuntimeError(f"找不到 MVT 命令：{executable}")
    return executable, [command]


def mvt_subprocess_env(updates: dict[str, str] | None = None) -> dict[str, str]:
    data_dir = toolchain_root() / "state" / "mvt" / "data"
    config_dir = toolchain_root() / "state" / "mvt" / "config"
    data_dir.mkdir(parents=True, exist_ok=True)
    config_dir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["MVT_DATA_FOLDER"] = str(data_dir)
    env["MVT_CONFIG_FOLDER"] = str(config_dir)
    if updates:
        env.update(updates)
    return env


def rows_from_json(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, list):
        return [item if isinstance(item, dict) else {"value": item} for item in value]
    if isinstance(value, dict):
        for key in ["results", "artifacts", "detections", "timeline", "data"]:
            if isinstance(value.get(key), list):
                return [item if isinstance(item, dict) else {"value": item} for item in value[key]]
        return [value]
    return [{"value": value}]


def ingest_json_outputs(conn, case_id: int, evidence_id: int, job_id: int, output_dir: Path) -> dict[str, Any]:
    artifacts = []
    total_rows = 0
    for json_path in sorted(output_dir.glob("*.json")):
        if json_path.name in {"command.json", "mvt_result.json"}:
            continue
        try:
            payload = json.loads(json_path.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError:
            continue
        rows = rows_from_json(payload)
        rows_path = output_dir / "ingested" / f"{json_path.stem}.jsonl"
        rows_path.parent.mkdir(parents=True, exist_ok=True)
        with rows_path.open("w", encoding="utf-8") as handle:
            for row in rows:
                handle.write(json.dumps(row, ensure_ascii=False) + "\n")
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (
                case_id,
                evidence_id,
                job_id,
                "mobile_mvt",
                "mvt",
                json_path.stem,
                len(rows),
                str(rows_path),
                utc_now(),
                json.dumps({"source_file": str(json_path)}, ensure_ascii=False),
            ),
        )
        artifacts.append({"artifact_id": int(cur.lastrowid), "name": json_path.stem, "row_count": len(rows)})
        total_rows += len(rows)
    conn.commit()
    return {"artifact_count": len(artifacts), "total_rows": total_rows, "artifacts": artifacts[:100]}


def run_mvt_download_iocs(case_path: str, timeout: int = 900) -> dict[str, Any]:
    python = tool_python("mvt")
    if not python:
        raise RuntimeError("MVT 未安装，请先在环境中心安装")
    executable = python.parent / "mvt"
    if not executable.exists():
        raise RuntimeError(f"找不到 MVT 命令：{executable}")
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "mvt:download_iocs", None)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    command = [str(executable), "download-iocs"]
    update_job(conn, job_id, status="running", progress=10, message="下载公开 STIX2 IOC")
    try:
        completed = subprocess.run(command, text=True, capture_output=True, timeout=timeout, env=mvt_subprocess_env())
    except subprocess.TimeoutExpired:
        update_job(conn, job_id, status="failed", progress=100, message="执行超时", error=f"超过 {timeout} 秒")
        return {"job_id": job_id, "status": "failed", "error": f"超过 {timeout} 秒"}
    (output_dir / "stdout.txt").write_text(completed.stdout, encoding="utf-8", errors="replace")
    (output_dir / "stderr.txt").write_text(completed.stderr, encoding="utf-8", errors="replace")
    indicators_dir = toolchain_root() / "state" / "mvt" / "data" / "indicators"
    indicator_files = sorted(indicators_dir.glob("*.stix2")) if indicators_dir.exists() else []
    if completed.returncode != 0:
        error = completed.stderr.strip() or completed.stdout.strip() or f"退出码 {completed.returncode}"
        update_job(conn, job_id, status="failed", progress=100, message="IOC 下载失败", error=error[-4000:])
        return {"job_id": job_id, "status": "failed", "error": error[-4000:]}
    result = {"indicator_files": len(indicator_files), "indicator_names": [path.name for path in indicator_files[:50]], "indicators_dir": str(indicators_dir)}
    if not indicator_files:
        update_job(conn, job_id, status="failed", progress=100, message="IOC 下载失败", error="下载命令完成但未生成 STIX2 指标文件")
        return {"job_id": job_id, "status": "failed", "error": "下载命令完成但未生成 STIX2 指标文件"}
    update_job(conn, job_id, status="completed", progress=100, message=f"已下载 {len(indicator_files)} 个 IOC 文件", result=result)
    audit(conn, "mvt.download_iocs", {"job_id": job_id, "indicator_files": len(indicator_files)})
    return {"job_id": job_id, "status": "completed", **result}


def run_mvt_scan(case_path: str, evidence_id: int, platform_name: str = "ios", timeout: int = 1800) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    executable, command_args = mvt_command(platform_name, evidence)
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, f"mvt:{platform_name}", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=5, message=f"启动 MVT {platform_name}")
    mode_args = ["--fast"] if platform_name == "ios" else ["--non-interactive"]
    command = [str(executable), *command_args, *mode_args, "-o", str(output_dir), evidence["path"]]
    (output_dir / "command.json").write_text(json.dumps(command, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        completed = subprocess.run(command, text=True, capture_output=True, timeout=timeout, env=mvt_subprocess_env())
    except subprocess.TimeoutExpired:
        update_job(conn, job_id, status="failed", progress=100, message="执行超时", error=f"超过 {timeout} 秒")
        return {"job_id": job_id, "status": "failed", "error": f"超过 {timeout} 秒"}
    (output_dir / "stdout.txt").write_text(completed.stdout, encoding="utf-8", errors="replace")
    (output_dir / "stderr.txt").write_text(completed.stderr, encoding="utf-8", errors="replace")
    usage_error = completed.stderr.lstrip().startswith("Usage:") or "\nUsage: " in completed.stderr
    if completed.returncode != 0 or usage_error:
        error = completed.stderr.strip() or completed.stdout.strip() or f"退出码 {completed.returncode}"
        update_job(conn, job_id, status="failed", progress=100, message="MVT 执行失败", error=error[-4000:])
        return {"job_id": job_id, "status": "failed", "error": error[-4000:]}
    ingestion = ingest_json_outputs(conn, case_id, evidence_id, job_id, output_dir)
    result = {"output_dir": str(output_dir), **ingestion}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{ingestion['artifact_count']} 个 artifact，{ingestion['total_rows']} 行", result=result)
    audit(conn, "mvt.scan", {"job_id": job_id, "rows": ingestion["total_rows"]})
    return {"job_id": job_id, "status": "completed", **result}


def run_mvt_decrypt_backup(case_path: str, evidence_id: int, password: str = "", key_file: str = "", jobs: int = 4, timeout: int = 3600) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    source = Path(evidence["path"]).expanduser().resolve()
    if not source.is_dir():
        raise ValueError("MVT 解密需要 iTunes 备份目录证据")
    if not password and not key_file:
        raise ValueError("解密加密备份需要 password 或 key_file")
    python = tool_python("mvt")
    if not python:
        raise RuntimeError("MVT 未安装，请先在环境中心安装")
    executable = python.parent / "mvt-ios"
    if not executable.exists():
        raise RuntimeError(f"找不到 MVT 命令：{executable}")
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "mvt:ios_decrypt_backup", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    destination = output_dir / "decrypted-backup"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=5, message="解密 iTunes 备份")
    command = [str(executable), "decrypt-backup", "-d", str(destination), "--jobs", str(max(1, min(int(jobs), 32)))]
    display_command = list(command)
    if key_file:
        command.extend(["-k", str(Path(key_file).expanduser().resolve())])
        display_command.extend(["-k", str(Path(key_file).expanduser().resolve())])
    else:
        display_command.extend(["--password-from-env", "MVT_IOS_BACKUP_PASSWORD"])
    command.append(str(source))
    display_command.append(str(source))
    (output_dir / "command.json").write_text(json.dumps(display_command, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        secret_env = {"MVT_IOS_BACKUP_PASSWORD": password} if password and not key_file else None
        completed = subprocess.run(command, text=True, capture_output=True, timeout=timeout, env=mvt_subprocess_env(secret_env))
    except subprocess.TimeoutExpired:
        update_job(conn, job_id, status="failed", progress=100, message="执行超时", error=f"超过 {timeout} 秒")
        return {"job_id": job_id, "status": "failed", "error": f"超过 {timeout} 秒"}
    (output_dir / "stdout.txt").write_text(completed.stdout, encoding="utf-8", errors="replace")
    (output_dir / "stderr.txt").write_text(completed.stderr, encoding="utf-8", errors="replace")
    usage_error = completed.stderr.lstrip().startswith("Usage:") or "\nUsage: " in completed.stderr
    if completed.returncode != 0 or usage_error:
        error = completed.stderr.strip() or completed.stdout.strip() or f"退出码 {completed.returncode}"
        update_job(conn, job_id, status="failed", progress=100, message="MVT 解密失败", error=error[-4000:])
        return {"job_id": job_id, "status": "failed", "error": error[-4000:]}
    file_count = sum(1 for path in destination.rglob("*") if path.is_file()) if destination.exists() else 0
    if not (destination / "Manifest.db").exists():
        error = "解密输出中没有 Manifest.db，密码/密钥可能错误或输入不是加密 iTunes 备份"
        update_job(conn, job_id, status="failed", progress=100, message="MVT 解密失败", error=error)
        return {"job_id": job_id, "status": "failed", "error": error}
    child = import_evidence(case_path, str(destination), label=f"{evidence.get('label') or source.name} · 已解密")
    summary = {
        "decrypted_files": file_count,
        "child_evidence_id": child["id"],
        "child_evidence_type": child["evidence_type"],
        "destination": str(destination),
    }
    rows_path = output_dir / "rows.jsonl"
    rows_path.write_text(json.dumps(summary, ensure_ascii=False) + "\n", encoding="utf-8")
    cur = conn.execute(
        """
        INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
        VALUES(?,?,?,?,?,?,?,?,?,?)
        """,
        (
            case_id,
            evidence_id,
            job_id,
            "ios_backup_decrypt",
            "mvt",
            "iTunes Backup Decryption",
            1,
            str(rows_path),
            utc_now(),
            json.dumps({"child_evidence_id": child["id"], "key_file_used": bool(key_file)}, ensure_ascii=False),
        ),
    )
    conn.commit()
    result = {"artifact_id": int(cur.lastrowid), **summary}
    update_job(conn, job_id, status="completed", progress=100, message=f"解密完成，{file_count} 个文件", result=result)
    audit(conn, "mvt.decrypt_backup", {"job_id": job_id, "files": file_count, "child_evidence_id": child["id"], "key_file_used": bool(key_file)})
    return {"job_id": job_id, "status": "completed", **result}

from __future__ import annotations

import json
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job
from .toolchain import install_marker, load_manifests

INFO_LINE = re.compile(r"^([A-Za-z][\w.-]*)\s+-\s+(.*)$")


def vol2_image() -> str:
    manifest = load_manifests().get("volatility2", {})
    install = manifest.get("install", {})
    image = str(install.get("image") or "macdfir/volatility2:2.6")
    state_path = install_marker("volatility2")
    if state_path.exists():
        state = json.loads(state_path.read_text(encoding="utf-8"))
        return str(state.get("image") or state.get("install_path") or image)
    return image


def discover(case_path: str | None = None) -> dict[str, Any]:
    completed = subprocess.run(["docker", "run", "--rm", vol2_image(), "--info"], text=True, capture_output=True, timeout=180)
    if completed.returncode != 0:
        raise RuntimeError(completed.stderr.strip() or completed.stdout.strip() or "Volatility 2 --info 执行失败")
    section = ""
    profiles: list[dict[str, str]] = []
    plugins: list[dict[str, str]] = []
    for line in completed.stdout.splitlines():
        stripped = line.strip()
        if stripped == "Profiles":
            section = "profiles"
            continue
        if stripped == "Plugins":
            section = "plugins"
            continue
        if stripped in {"Address Spaces", "Scanner Checks"}:
            section = ""
            continue
        match = INFO_LINE.match(line)
        if not match:
            continue
        name, description = match.groups()
        if section == "profiles":
            profiles.append({"name": name, "description": description})
        elif section == "plugins":
            plugins.append({"name": name, "description": description})
    if case_path:
        conn = connect(case_path)
        for plugin in plugins:
            conn.execute(
                """
                INSERT OR REPLACE INTO plugin_registry(tool, plugin, target_os, description, enabled, metadata_json)
                VALUES(?,?,?,?,1,?)
                """,
                (
                    "volatility2",
                    plugin["name"],
                    "legacy",
                    plugin["description"],
                    json.dumps({"source": "vol.py --info"}, ensure_ascii=False),
                ),
            )
        conn.commit()
        audit(conn, "vol2.discover_plugins", {"count": len(plugins), "profiles": len(profiles)})
    return {"plugin_count": len(plugins), "profile_count": len(profiles), "plugins": plugins, "profiles": profiles}


def docker_base(evidence_path: Path, output_dir: Path) -> list[str]:
    if not evidence_path.is_file():
        raise RuntimeError("Volatility 2 当前要求证据是单个内存镜像文件")
    return [
        "docker",
        "run",
        "--rm",
        "-v",
        f"{evidence_path.parent}:/evidence:ro",
        "-v",
        f"{output_dir}:/output",
        vol2_image(),
    ]


VOL2_QUICK_PLUGINS = ["pslist", "pstree", "cmdline", "netscan", "svcscan", "hashdump", "clipboard", "iehistory"]


def normalize_json_rows(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        if payload and all(isinstance(item, dict) for item in payload):
            return payload
        return [{"row": item} for item in payload]
    if not isinstance(payload, dict):
        return []
    if isinstance(payload.get("rows"), list):
        rows = payload["rows"]
        columns = payload.get("columns") or payload.get("headers") or []
        if rows and all(isinstance(row, dict) for row in rows):
            return rows
        if columns:
            return [{str(columns[index]): value for index, value in enumerate(row) if index < len(columns)} for row in rows]
        return [{"row": row} for row in rows]
    return [payload]


def run_plugin(case_path: str, evidence_id: int, plugin: str, profile: str = "", extra_args: list[str] | None = None, timeout: int = 1800) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    evidence_path = Path(evidence["path"]).expanduser().resolve()
    if not profile and plugin != "imageinfo":
        detected = detect_profile(case_path, evidence_id, timeout=min(timeout, 600))
        profile = str(detected.get("profile") or "")
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, f"vol2:{plugin}", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=5, message=f"启动 Volatility 2 插件 {plugin}")
    command = docker_base(evidence_path, output_dir)
    args = ["-f", f"/evidence/{evidence_path.name}"]
    if profile:
        args.append(f"--profile={profile}")
    args.extend(["--output=json", "--output-file=/output/result.json", plugin])
    args.extend(extra_args or [])
    command.extend(args)
    (output_dir / "command.json").write_text(json.dumps(command, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        completed = subprocess.run(command, text=True, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        update_job(conn, job_id, status="failed", progress=100, message="执行超时", error=f"超过 {timeout} 秒")
        return {"job_id": job_id, "status": "failed", "error": f"超过 {timeout} 秒"}
    (output_dir / "stdout.txt").write_text(completed.stdout, encoding="utf-8", errors="replace")
    (output_dir / "stderr.txt").write_text(completed.stderr, encoding="utf-8", errors="replace")
    if completed.returncode != 0:
        error = completed.stderr.strip() or completed.stdout.strip() or f"退出码 {completed.returncode}"
        update_job(conn, job_id, status="failed", progress=100, message="Volatility 2 执行失败", error=error[-4000:])
        return {"job_id": job_id, "status": "failed", "error": error[-4000:]}

    rows: list[dict[str, Any]] = []
    result_json = output_dir / "result.json"
    if result_json.exists() and result_json.stat().st_size:
        try:
            rows = normalize_json_rows(json.loads(result_json.read_text(encoding="utf-8", errors="replace")))
        except json.JSONDecodeError:
            rows = []
    if not rows and completed.stdout.strip():
        rows = [{"line": line} for line in completed.stdout.splitlines() if line.strip()]
    rows_path = output_dir / "rows.jsonl"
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
            "memory_analysis",
            "volatility2",
            plugin,
            len(rows),
            str(rows_path),
            utc_now(),
            json.dumps({"profile": profile, "image": vol2_image()}, ensure_ascii=False),
        ),
    )
    conn.commit()
    result = {"artifact_id": int(cur.lastrowid), "row_count": len(rows), "output_dir": str(output_dir)}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{len(rows)} 行", result=result)
    audit(conn, "vol2.run", {"job_id": job_id, "plugin": plugin, "rows": len(rows)})
    return {"job_id": job_id, "status": "completed", **result}


def detect_profile(case_path: str, evidence_id: int, timeout: int = 600) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    evidence_path = Path(evidence["path"]).expanduser().resolve()
    root = Path(case_path).expanduser().resolve() / "tmp" / "vol2-detect"
    root.mkdir(parents=True, exist_ok=True)
    command = docker_base(evidence_path, root)
    command.extend(["-f", f"/evidence/{evidence_path.name}", "imageinfo"])
    completed = subprocess.run(command, text=True, capture_output=True, timeout=timeout)
    output = (completed.stdout or "") + "\n" + (completed.stderr or "")
    if completed.returncode != 0:
        raise RuntimeError((completed.stderr or completed.stdout or "Volatility 2 imageinfo 执行失败").strip()[-2000:])
    profiles: list[str] = []
    for line in output.splitlines():
        if "Suggested Profile(s)" in line and ":" in line:
            suggested = line.split(":", 1)[1]
            profiles = [item.strip() for item in suggested.split(",") if item.strip()]
            break
    return {
        "profile": profiles[0] if profiles else "",
        "suggested_profiles": profiles,
        "output": output[-8000:],
    }


def run_quick(case_path: str, evidence_id: int, profile: str = "", timeout_per_plugin: int = 600, plugins: list[str] | None = None) -> dict[str, Any]:
    detected: dict[str, Any] = {"profile": profile, "suggested_profiles": []}
    if not profile:
        detected = detect_profile(case_path, evidence_id)
        profile = str(detected.get("profile") or "")
    if not profile:
        return {"status": "failed", "error": "Volatility 2 未能识别内存 profile", **detected}
    results = []
    selected_plugins = plugins or VOL2_QUICK_PLUGINS
    for plugin in selected_plugins:
        try:
            result = run_plugin(case_path, evidence_id, plugin, profile=profile, timeout=timeout_per_plugin)
        except Exception as exc:
            result = {"status": "failed", "error": str(exc)[-1000:]}
        results.append({"plugin": plugin, **result})
    completed = sum(1 for item in results if item.get("status") == "completed")
    return {
        "status": "completed",
        "profile": profile,
        "suggested_profiles": detected.get("suggested_profiles", []),
        "plugins": selected_plugins,
        "total": len(results),
        "completed": completed,
        "failed": len(results) - completed,
        "results": results,
    }

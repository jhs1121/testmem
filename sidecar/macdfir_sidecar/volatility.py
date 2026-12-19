from __future__ import annotations

import hashlib
import json
import re
import shlex
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job
from .toolchain import tool_python

PLUGIN_LINE = re.compile(r"^    ([A-Za-z][\w]*(?:\.[\w]+)+)(?:\s{2,}(.*))?$")
PLUGIN_NAME = re.compile(r"^[A-Za-z][\w]*(?:\.[\w]+)+$")

PROFILES = {
    "windows_quick": [
        "windows.info.Info",
        "windows.pslist.PsList",
        "windows.pstree.PsTree",
        "windows.cmdline.CmdLine",
        "windows.dlllist.DllList",
        "windows.netscan.NetScan",
        "windows.netstat.NetStat",
        "windows.svcscan.SvcScan",
        "windows.ldrmodules.LdrModules",
        "windows.malfind.Malfind",
        "windows.registry.hivelist.HiveList",
        "windows.registry.hashdump.Hashdump",
        "windows.registry.cachedump.Cachedump",
        "windows.registry.lsadump.Lsadump",
        "windows.registry.userassist.UserAssist",
        "windows.shimcachemem.ShimcacheMem",
    ],
    "linux_quick": [
        "linux.pslist.PsList",
        "linux.pstree.PsTree",
        "linux.lsof.Lsof",
        "linux.sockstat.Sockstat",
        "linux.lsmod.Lsmod",
        "linux.bash.Bash",
        "linux.envars.Envars",
        "linux.kmsg.Kmsg",
    ],
    "mac_quick": [
        "mac.pslist.PsList",
        "mac.pstree.PsTree",
        "mac.netstat.Netstat",
        "mac.lsof.Lsof",
        "mac.lsmod.Lsmod",
        "mac.bash.Bash",
        "mac.dmesg.Dmesg",
        "mac.malfind.Malfind",
    ],
}


def vol3_executable() -> str:
    python = tool_python("volatility3")
    if python:
        candidate = python.parent / "vol"
        if candidate.exists():
            return str(candidate)
    system = shutil.which("vol")
    if system:
        return system
    raise RuntimeError("未找到 Volatility 3，请先在环境中心安装 volatility3")


def discover_plugins(case_path: str | None = None) -> dict[str, Any]:
    executable = vol3_executable()
    completed = subprocess.run([executable, "--help"], text=True, capture_output=True, timeout=120)
    if completed.returncode != 0:
        raise RuntimeError(completed.stderr.strip() or "vol --help 执行失败")
    plugins: list[dict[str, Any]] = []
    seen = set()
    current: dict[str, Any] | None = None

    def finish_current() -> None:
        if current is not None and current["name"] not in seen:
            seen.add(current["name"])
            plugins.append(dict(current))

    for line in completed.stdout.splitlines():
        match = PLUGIN_LINE.match(line)
        if match:
            finish_current()
            name, description = match.groups()
            target = name.split(".", 1)[0] if "." in name else "general"
            current = {"name": name, "target": target, "description": (description or "").strip()}
            continue
        if current is not None and line.startswith("                        "):
            continuation = line.strip()
            if continuation:
                current["description"] = f"{current['description']} {continuation}".strip()
    finish_current()
    plugins.sort(key=lambda item: item["name"])

    if case_path:
        conn = connect(case_path)
        for plugin in plugins:
            conn.execute(
                """
                INSERT OR REPLACE INTO plugin_registry(tool, plugin, target_os, description, enabled, metadata_json)
                VALUES(?,?,?,?,1,?)
                """,
                (
                    "volatility3",
                    plugin["name"],
                    plugin["target"],
                    plugin["description"],
                    json.dumps({"source": "vol --help"}, ensure_ascii=False),
                ),
            )
        conn.commit()
        audit(conn, "vol3.discover_plugins", {"count": len(plugins)})
    return {"count": len(plugins), "plugins": plugins, "executable": executable}


def parse_plugin_options(help_text: str) -> list[dict[str, str]]:
    options = []
    for line in help_text.splitlines():
        stripped = line.strip()
        if not stripped.startswith("-") or ", --help" in stripped or stripped.startswith("--help"):
            continue
        parts = re.split(r"\s{2,}", stripped, maxsplit=1)
        if len(parts) != 2:
            continue
        left, description = parts
        long_part = left.split(", ")[-1]
        option_parts = long_part.split(None, 1)
        option = option_parts[0]
        if not option.startswith("--"):
            continue
        metavar = option_parts[1] if len(option_parts) > 1 else ""
        options.append({"option": option, "metavar": metavar, "description": description})
    return options


def plugin_help(plugin: str) -> dict[str, Any]:
    if not PLUGIN_NAME.fullmatch(plugin):
        raise ValueError(f"插件名不合法：{plugin}")
    executable = vol3_executable()
    completed = subprocess.run([executable, plugin, "--help"], text=True, capture_output=True, timeout=60)
    if completed.returncode != 0:
        raise RuntimeError(completed.stderr.strip() or completed.stdout.strip() or "插件帮助获取失败")
    return {"plugin": plugin, "help": completed.stdout, "options": parse_plugin_options(completed.stdout)}


def parse_jsonl(stdout: str) -> tuple[list[dict[str, Any]], list[str]]:
    rows: list[dict[str, Any]] = []
    bad_lines: list[str] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            bad_lines.append(line)
            continue
        if isinstance(value, dict):
            rows.append(value)
        else:
            rows.append({"value": value})
    return rows, bad_lines


def read_rows(path: Path, offset: int = 0, limit: int = 100) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for index, line in enumerate(handle):
            if index < offset:
                continue
            if len(rows) >= limit:
                break
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                rows.append({"raw": line.rstrip("\n")})
    return rows


def discover_memory_symbol_dirs(evidence_path: str) -> list[str]:
    path = Path(evidence_path).expanduser().resolve()
    start = path if path.is_dir() else path.parent
    candidates: list[str] = []
    for depth, ancestor in enumerate([start, *start.parents][:5]):
        try:
            has_symbol_collection = any((ancestor / name).is_dir() for name in ("symbols", "symboltables")) or any(ancestor.glob("symbols-*"))
            has_isf_files = depth == 0 and (any(ancestor.glob("*.json")) or any(ancestor.glob("*.json.xz")) or any(ancestor.glob("*.json.bz2")))
        except OSError:
            continue
        if has_symbol_collection or has_isf_files:
            candidates.append(str(ancestor))
    return list(dict.fromkeys(candidates))[:4]


def write_memory_analyst_handoff(output_dir: Path, plugin: str, rows: list[dict[str, Any]], bad_lines: list[str]) -> dict[str, int]:
    generated_files = []
    noise = {"rows.jsonl", "stdout.txt", "stderr.txt", "command.json", "memory_analyst_handoff.json", "memory_analyst_handoff.md"}
    for path in sorted(output_dir.rglob("*")):
        if not path.is_file() or path.name in noise:
            continue
        try:
            size = path.stat().st_size
            relative = str(path.relative_to(output_dir))
        except OSError:
            continue
        sha256 = hashlib.sha256(path.read_bytes()).hexdigest() if size <= 20 * 1024 * 1024 else ""
        generated_files.append({"file": relative, "size_bytes": size, "sha256": sha256})
        if len(generated_files) >= 300:
            break
    interesting_keys = ("PID", "PPID", "Process", "ImageFileName", "CommandLine", "cmdline", "COMM", "PATH", "Address", "Proto", "LocalAddr", "ForeignAddr")
    row_previews = []
    for row in rows[:40]:
        compact = {key: value for key, value in row.items() if key in interesting_keys or key.lower() in {"pid", "ppid", "process", "path", "commandline"}}
        row_previews.append(compact or row)
    payload = {"plugin": plugin, "row_count": len(rows), "bad_line_count": len(bad_lines), "generated_files": generated_files, "row_previews": row_previews}
    (output_dir / "memory_analyst_handoff.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = [
        "# Memory Analyst Handoff",
        "",
        f"- plugin: `{plugin}`",
        f"- rows: {len(rows)}",
        f"- generated files: {len(generated_files)}",
        "",
        "`rows.jsonl` is the normalized table; `stdout.txt`/`stderr.txt` preserve renderer output; plugin-generated dump files are listed below for manual reverse engineering, YARA, strings, hex inspection, or loading into another tool.",
        "",
    ]
    if generated_files:
        lines.extend(["## Generated files", "", "| file | size | sha256 |", "|---|---:|---|"])
        for row in generated_files[:200]:
            lines.append(f"| `{row['file']}` | {row['size_bytes']} | `{row['sha256']}` |")
        lines.append("")
    lines.extend(["## Structured row previews", "", "```json"])
    lines.extend(json.dumps(row, ensure_ascii=False)[:1000] for row in row_previews[:20])
    lines.append("```")
    (output_dir / "memory_analyst_handoff.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"generated_files": len(generated_files), "rows": len(rows)}


def run_plugin(case_path: str, evidence_id: int, plugin: str, extra_args: str | list[str] | None = None, timeout: int = 600) -> dict[str, Any]:
    if not PLUGIN_NAME.fullmatch(plugin):
        raise ValueError(f"插件名不合法：{plugin}")
    evidence = get_evidence(case_path, evidence_id)
    executable = vol3_executable()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, f"vol3:{plugin}", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    cache_dir = root / "tmp" / "volatility3-cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=5, message="启动 Volatility 3")

    command = [
        executable,
        "-q",
        "-f",
        evidence["path"],
        "-r",
        "jsonl",
        "-o",
        str(output_dir),
        "--cache-path",
        str(root / "tmp" / "volatility3-cache"),
    ]
    symbol_dirs = discover_memory_symbol_dirs(str(evidence["path"])) if plugin.startswith(("linux.", "mac.")) else []
    if symbol_dirs:
        command.extend(["--symbol-dirs", ";".join(symbol_dirs)])
    command.append(plugin)
    if isinstance(extra_args, str):
        command.extend(shlex.split(extra_args))
    elif isinstance(extra_args, list):
        command.extend(str(item) for item in extra_args)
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
        update_job(conn, job_id, status="failed", progress=100, message="插件执行失败", error=error[-4000:])
        return {"job_id": job_id, "status": "failed", "error": error[-4000:]}

    rows, bad_lines = parse_jsonl(completed.stdout)
    rows_path = output_dir / "rows.jsonl"
    with rows_path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    handoff_stats = write_memory_analyst_handoff(output_dir, plugin, rows, bad_lines)
    metadata = {
        "plugin": plugin,
        "executable": executable,
        "symbol_dirs": symbol_dirs,
        "bad_line_count": len(bad_lines),
        "output_dir": str(output_dir),
        "analyst_handoff": handoff_stats,
    }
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
            "volatility3",
            plugin,
            len(rows),
            str(rows_path),
            utc_now(),
            json.dumps(metadata, ensure_ascii=False),
        ),
    )
    conn.commit()
    artifact_id = int(cur.lastrowid)
    result = {"artifact_id": artifact_id, "row_count": len(rows), "storage_path": str(rows_path)}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{len(rows)} 行", result=result)
    audit(conn, "vol3.run_plugin", {"job_id": job_id, "plugin": plugin, "rows": len(rows)})
    return {"job_id": job_id, "status": "completed", **result}


def detect_memory_profile(case_path: str, evidence_id: int) -> dict[str, str]:
    try:
        scan = run_plugin(case_path, evidence_id, "banners.Banners", timeout=120)
        rows = artifact_rows(case_path, artifact_id=scan["artifact_id"], limit=20)
        banners = " ".join(str(row.get("Banner") or row.get("banner") or "") for row in rows)
    except Exception:
        banners = ""
    lowered = banners.lower()
    if "darwin kernel" in lowered or "xnu" in lowered:
        profile = "mac_quick"
    elif "linux version" in lowered or ("linux" in lowered and ".pdb" not in lowered):
        profile = "linux_quick"
    else:
        profile = "windows_quick"
    return {"profile": profile, "banner": banners[:500]}


def run_profile(case_path: str, evidence_id: int, profile: str, timeout_per_plugin: int = 300) -> dict[str, Any]:
    detected_banner = ""
    if profile == "auto":
        try:
            evidence = get_evidence(case_path, evidence_id)
            evidence_size = Path(evidence["path"]).stat().st_size
        except Exception:
            evidence_size = 0
        if evidence_size and evidence_size < 64 * 1024 * 1024:
            return {
                "profile": "undetected",
                "detected_banner": "",
                "total": 0,
                "completed": 0,
                "failed": 0,
                "results": [{"plugin": "auto-detect", "status": "skipped", "error": "image is smaller than a typical physical memory capture; automatic Volatility scan skipped, memory carving still runs"}],
            }
        detected = detect_memory_profile(case_path, evidence_id)
        profile = detected["profile"]
        detected_banner = detected["banner"]
        if not detected_banner.strip():
            return {
                "profile": "undetected",
                "detected_banner": "",
                "total": 0,
                "completed": 0,
                "failed": 0,
                "results": [{"plugin": "auto-detect", "status": "skipped", "error": "no recognizable Windows/Linux/macOS banner found; use memory carving or select a profile manually"}],
            }
    if profile not in PROFILES:
        raise ValueError(f"未知分析 profile：{profile}")
    results = []
    for plugin in PROFILES[profile]:
        try:
            result = run_plugin(case_path, evidence_id, plugin, timeout=timeout_per_plugin)
        except Exception as exc:
            result = {"status": "failed", "error": str(exc)[-1000:]}
        results.append({"plugin": plugin, **result})
    completed = sum(1 for item in results if item.get("status") == "completed")
    failed = len(results) - completed
    semantic_result = {}
    if profile == "windows_quick":
        try:
            semantic_result = write_windows_memory_semantics(case_path, results)
        except Exception as exc:
            semantic_result = {"error": str(exc)[:500]}
    return {
        "profile": profile,
        "memory_semantics": semantic_result,
        "detected_banner": detected_banner,
        "total": len(results),
        "completed": completed,
        "failed": failed,
        "results": results,
    }

def row_value(row: dict[str, Any], *names: str) -> str:
    lowered = {str(key).lower().replace(" ", "").replace("_", ""): value for key, value in row.items()}
    for name in names:
        key = name.lower().replace(" ", "").replace("_", "")
        value = lowered.get(key)
        if value not in (None, "", "N/A"):
            return str(value)
    return ""


def analyze_windows_memory_semantics(case_root: Path, plugin_rows: dict[str, list[dict[str, Any]]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rows: list[dict[str, Any]] = []
    controlled: list[dict[str, Any]] = []
    for svc in plugin_rows.get("windows.svcscan.SvcScan", []):
        name = row_value(svc, "Name")
        display = row_value(svc, "Display", "DisplayName") or name
        binary = row_value(svc, "Binary", "BinaryRegistry", "Binary (Registry)")
        state = row_value(svc, "State")
        start = row_value(svc, "Start")
        normalized = binary.strip('"').replace("/", "\\").lower()
        microsoftish = "microsoft" in (name + " " + display).lower()
        trusted_location = any(token in normalized for token in ("\\windows\\system32\\", "\\windows\\syswow64\\", "\\program files", "\\systemroot\\system32\\"))
        suspicious_location = any(token in normalized for token in ("\\temp\\", "\\tmp\\", "\\appdata\\", "\\users\\public\\", "\\programdata\\", "\\recycler", "\\$recycle.bin")) or (microsoftish and not trusted_location)
        random_name = bool(re.fullmatch(r"[a-z0-9]{8,16}", name.lower())) and not microsoftish
        if suspicious_location or random_name:
            rows.append({
                "kind": "memory_suspicious_windows_service",
                "severity": "critical" if microsoftish and suspicious_location else "high",
                "service_name": name,
                "display_name": display,
                "binary_path": binary.strip('"'),
                "state": state,
                "start_type": start,
                "microsoft_impersonation_hint": microsoftish,
                "untrusted_path_hint": suspicious_location,
                "answer_candidate": binary.strip('"'),
                "manual_next_step": "Service executable path extracted from memory svcscan. Correlate service name with registry Services keys, process owner, file timestamp and dumped binary hash; memory presence alone does not prove autostart success.",
            })
    hash_rows = plugin_rows.get("windows.registry.hashdump.Hashdump", [])
    targets: dict[str, dict[str, str]] = {}
    for item in hash_rows:
        user = row_value(item, "User", "Username", "Name")
        rid = row_value(item, "rid", "RID")
        nthash = row_value(item, "nthash", "NT hash", "NTLM", "Hash").lower()
        if user and re.fullmatch(r"[0-9a-f]{32}", nthash) and nthash != "31d6cfe0d16ae931b73c59d7e0c089c0":
            targets[nthash] = {"user": user, "rid": rid}
            rows.append({
                "kind": "memory_ntlm_hash_credential",
                "severity": "high",
                "username": user,
                "rid": rid,
                "nt_hash_sha256": hashlib.sha256(nthash.encode()).hexdigest(),
                "nt_hash_masked": nthash[:4] + "…" + nthash[-4:],
                "manual_next_step": "NT hash recovered from memory hashdump. Exact hash is in controlled export; use authorized offline cracking/pass-the-hash workflows and correlate user SID/RID before use.",
            })
            controlled.append({"record_type": "memory_ntlm_hash", "username": user, "rid": rid, "nt_hash": nthash})
    if targets:
        try:
            from .ad_forensics import nt_hash
        except Exception:
            nt_hash = None
        wordlist = Path.home() / ".macdfir/toolchain/binaries/rockyou-wordlist/rockyou.txt"
        if nt_hash is not None and wordlist.is_file():
            remaining = set(targets)
            try:
                with wordlist.open("rb") as handle:
                    for index, raw in enumerate(handle, 1):
                        if index > 100000 or not remaining:
                            break
                        candidate = raw.rstrip(b"\r\n")
                        if not candidate or len(candidate) > 128:
                            continue
                        digest = nt_hash(candidate.decode("latin1", "ignore")).hex()
                        if digest in remaining:
                            remaining.remove(digest)
                            info = targets[digest]
                            controlled.append({"record_type": "memory_cracked_ntlm_password", "username": info["user"], "rid": info["rid"], "password": candidate.decode("latin1"), "recovery_method": "rockyou first 100000 candidates"})
                            rows.append({
                                "kind": "memory_ntlm_weak_password_recovered",
                                "severity": "critical",
                                "username": info["user"],
                                "rid": info["rid"],
                                "password_masked": (candidate.decode("latin1")[:1] + "…" + candidate.decode("latin1")[-1:]),
                                "answer_candidate": info["user"],
                                "manual_next_step": "Weak plaintext password recovered using a bounded first-pass dictionary. Exact plaintext is only in chmod-600 controlled export; use it to unlock DPAPI/browser evidence manually or through controlled tooling.",
                            })
            except OSError:
                pass
    return rows, controlled


def write_windows_memory_semantics(case_path: str, plugin_results: list[dict[str, Any]]) -> dict[str, Any]:
    root = Path(case_path).expanduser().resolve()
    plugin_rows: dict[str, list[dict[str, Any]]] = {}
    for result in plugin_results:
        if result.get("status") != "completed" or not result.get("storage_path"):
            continue
        path = Path(str(result["storage_path"]))
        if not path.exists():
            continue
        try:
            plugin_rows[str(result.get("plugin") or "")] = [json.loads(line) for line in path.open(encoding="utf-8", errors="replace") if line.strip()]
        except Exception:
            continue
    rows, controlled = analyze_windows_memory_semantics(root, plugin_rows)
    if not rows and not controlled:
        return {"rows": 0}
    output_dir = root / "artifacts" / "memory_windows_semantics"
    output_dir.mkdir(parents=True, exist_ok=True)
    rows_path = output_dir / "windows_memory_semantics.jsonl"
    with rows_path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    if controlled:
        controlled_path = output_dir / "memory_credentials_controlled.json"
        controlled_path.write_text(json.dumps(controlled, ensure_ascii=False, indent=2), encoding="utf-8")
        controlled_path.chmod(0o600)
    conn = connect(case_path)
    case_id = get_case_id(conn)
    cur = conn.execute("INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)", (case_id, None, None, "memory_semantic_analysis", "volatility3-derived", "Windows Memory Service/Credential Semantics", len(rows), str(rows_path), utc_now(), json.dumps({"controlled_secret_export": str(output_dir / "memory_credentials_controlled.json") if controlled else ""}, ensure_ascii=False)))
    conn.commit()
    return {"rows": len(rows), "artifact_id": int(cur.lastrowid), "storage_path": str(rows_path), "controlled_secrets": len(controlled)}


def artifact_rows(case_path: str, evidence_id: int | None = None, limit: int = 100, artifact_id: int | None = None, offset: int = 0) -> list[dict[str, Any]]:
    conn = connect(case_path)
    if artifact_id:
        rows = conn.execute(
            "SELECT * FROM artifacts WHERE id=? ORDER BY id DESC",
            (artifact_id,),
        ).fetchall()
    elif evidence_id:
        rows = conn.execute(
            "SELECT * FROM artifacts WHERE evidence_id=? ORDER BY id DESC LIMIT 10",
            (evidence_id,),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM artifacts ORDER BY id DESC LIMIT 10",
        ).fetchall()
    output: list[dict[str, Any]] = []
    for artifact in rows:
        remaining = max(0, limit - len(output))
        if remaining == 0:
            break
        path = Path(artifact["storage_path"])
        if not path.exists():
            continue
        row_offset = max(0, int(offset)) if artifact_id else 0
        for row in read_rows(path, offset=row_offset, limit=remaining):
            row["_artifact"] = artifact["name"]
            row["_artifact_id"] = artifact["id"]
            output.append(row)
    return output

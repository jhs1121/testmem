"""JavaScript/npm supply-chain forensic analysis.

Static, read-only analysis of package manifests, dependency locks and JavaScript
files. Rows are investigative leads and preserve exact file paths, dependency
relationships, script lines and network/persistence indicators for manual review.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

LIFECYCLE_SCRIPTS = {"preinstall", "install", "postinstall", "prepare", "prepublish", "prepack", "postpack"}
EXECUTION_TOKENS = [
    "child_process", "execSync", "spawnSync", "powershell", "cmd.exe", "wscript", "cscript", "rundll32",
    "Invoke-WebRequest", "curl.exe", "wget.exe", "certutil", "mshta", "regsvr32",
]
NETWORK_RE = re.compile(r"https?://[^\s'\"`<>\\)]+|\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|dev|htb|gov|cn|ru|info|xyz)\b", re.I)
FLAG_RE = re.compile(r"[A-Za-z0-9_]+\{[^}\r\n]{4,200}\}")
BASE64_RE = re.compile(r"(?:atob|Buffer\.from)\s*\(\s*['\"]([A-Za-z0-9+/=]{24,})['\"]")
REGISTRY_RE = re.compile(r"(?:HKCU|HKLM|HKU|HKEY_[A-Z_]+)[^\r\n'\"`]{0,260}", re.I)
DELETE_RE = re.compile(r"(?:fs\.rmSync|fs\.unlinkSync|Remove-Item|del\s+/[fq]|rd\s+/s|shutil\.rmtree)", re.I)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_json(path: Path) -> dict[str, Any]:
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return {}


def iter_supply_files(root: Path, max_files: int = 5000) -> list[Path]:
    files: list[Path] = []
    if root.is_file():
        return [root]
    skip_parts = {".git", "__pycache__", ".cache", "node_modules/.cache"}
    for path in root.rglob("*"):
        if len(files) >= max_files:
            break
        try:
            if not path.is_file() or path.stat().st_size > 20 * 1024 * 1024:
                continue
        except OSError:
            continue
        relative = str(path.relative_to(root)).replace("\\", "/").lower()
        if any(part in relative for part in skip_parts):
            continue
        if path.name in {"package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"} or path.suffix.lower() in {".js", ".mjs", ".cjs", ".vbs", ".ps1", ".bat", ".cmd"}:
            files.append(path)
    return files


def package_name_from_path(relative: str) -> str:
    parts = relative.replace("\\", "/").split("/")
    if "node_modules" in parts:
        index = parts.index("node_modules")
        if index + 1 < len(parts):
            first = parts[index + 1]
            if first.startswith("@") and index + 2 < len(parts):
                return first + "/" + parts[index + 2]
            return first
    return ""


def dependency_rows(package_json: dict[str, Any], source: str) -> list[dict[str, Any]]:
    rows = []
    for section in ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]:
        for name, version in (package_json.get(section) or {}).items():
            rows.append({"kind": "npm_dependency", "package": name, "version_spec": str(version), "dependency_scope": section, "source_file": source})
    return rows


def lock_dependency_rows(lock: dict[str, Any], source: str) -> list[dict[str, Any]]:
    rows = []
    packages = lock.get("packages") or {}
    if isinstance(packages, dict):
        for path, item in packages.items():
            if not isinstance(item, dict) or not path:
                continue
            name = package_name_from_path(path) or str(item.get("name") or "")
            rows.append({
                "kind": "npm_lock_package",
                "package": name,
                "package_path": path,
                "version": item.get("version", ""),
                "resolved": item.get("resolved", ""),
                "integrity": item.get("integrity", ""),
                "dependencies": sorted((item.get("dependencies") or {}).keys())[:100],
                "source_file": source,
            })
    dependencies = lock.get("dependencies") or {}
    if isinstance(dependencies, dict):
        for name, item in dependencies.items():
            if isinstance(item, dict):
                rows.append({"kind": "npm_lock_package", "package": name, "version": item.get("version", ""), "resolved": item.get("resolved", ""), "integrity": item.get("integrity", ""), "dependencies": sorted((item.get("requires") or {}).keys())[:100], "source_file": source})
    return rows


def script_rows(package_json: dict[str, Any], path: Path, relative: str) -> list[dict[str, Any]]:
    rows = []
    scripts = package_json.get("scripts") or {}
    package = str(package_json.get("name") or package_name_from_path(relative) or path.parent.name)
    for name, command in scripts.items():
        if not isinstance(command, str):
            continue
        lifecycle = name in LIFECYCLE_SCRIPTS
        suspicious = lifecycle and any(token.lower() in command.lower() for token in EXECUTION_TOKENS + ["node ", ".js", "powershell", "cmd"])
        rows.append({
            "kind": "npm_lifecycle_script",
            "severity": "high" if suspicious else "medium" if lifecycle else "info",
            "package": package,
            "script_name": name,
            "command": command[:2000],
            "source_file": str(path),
            "relative_path": relative,
            "answer_candidate": command[:500] if suspicious else "",
            "manual_next_step": "Lifecycle scripts execute automatically during dependency installation. Validate the exact referenced file and its network/registry/delete behavior statically before treating installation as compromise.",
        })
    return rows


def scan_script_file(path: Path, root: Path) -> list[dict[str, Any]]:
    try:
        data = path.read_bytes()
    except OSError:
        return []
    text = data.decode("utf-8", errors="replace")
    lowered = text.lower()
    relative = str(path.relative_to(root)) if root.is_dir() and path.is_relative_to(root) else path.name
    package = package_name_from_path(relative)
    findings = []
    tokens = [token for token in EXECUTION_TOKENS if token.lower() in lowered]
    urls = sorted(set(match.group(0).rstrip("'\"`,;") for match in NETWORK_RE.finditer(text)))[:30]
    flags = sorted(set(FLAG_RE.findall(text)))[:20]
    registry = sorted(set(match.group(0)[:500] for match in REGISTRY_RE.finditer(text)))[:20]
    base64_payloads = []
    for match in BASE64_RE.finditer(text):
        try:
            import base64
            decoded = base64.b64decode(match.group(1), validate=False)[:1000]
            if decoded:
                base64_payloads.append({"encoded_sha256": hashlib.sha256(match.group(1).encode()).hexdigest(), "decoded_preview": decoded.decode("utf-8", "replace")[:500]})
        except Exception:
            pass
    destructive = bool(DELETE_RE.search(text))
    suspicious_lines = []
    for number, line in enumerate(text.splitlines(), 1):
        low = line.lower()
        if any(token.lower() in low for token in EXECUTION_TOKENS) or NETWORK_RE.search(line) or REGISTRY_RE.search(line) or DELETE_RE.search(line):
            suspicious_lines.append({"line": number, "text": line.strip()[:1000]})
        if len(suspicious_lines) >= 80:
            break
    if tokens or urls or registry or base64_payloads or destructive:
        severity = "critical" if tokens and (urls or registry or destructive) else "high" if tokens or registry or base64_payloads else "medium"
        findings.append({
            "kind": "npm_script_static_behavior",
            "severity": severity,
            "package": package,
            "source_file": str(path),
            "relative_path": relative,
            "sha256": sha256_file(path),
            "execution_tokens": tokens,
            "network_indicators": urls,
            "registry_indicators": registry,
            "base64_payloads": base64_payloads[:20],
            "delete_or_cleanup_behavior": destructive,
            "flag_candidates": flags,
            "suspicious_lines": suspicious_lines,
            "answer_candidate": urls[0] if urls else str(path),
            "manual_next_step": "Static JavaScript behavior lead only; do not execute the script. Follow exact suspicious lines/exports, identify package owner from node_modules path and lockfile, then correlate install logs, prefetch, browser/network evidence and persistence keys.",
        })
    return findings


def scan_npm_supply_chain(root: Path, output_dir: Path, max_files: int = 3000) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    output_dir.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []
    manifests = 0
    scripts = 0
    files = iter_supply_files(root, max_files=max_files)
    for path in files:
        relative = str(path.relative_to(root)) if root.is_dir() and path.is_relative_to(root) else path.name
        if path.name == "package.json":
            package = read_json(path)
            manifests += 1
            rows.extend(dependency_rows(package, str(path)))
            rows.extend(script_rows(package, path, relative))
        elif path.name in {"package-lock.json", "npm-shrinkwrap.json"}:
            manifests += 1
            rows.extend(lock_dependency_rows(read_json(path), str(path)))
        elif path.suffix.lower() in {".js", ".mjs", ".cjs", ".vbs", ".ps1", ".bat", ".cmd"}:
            scripts += 1
            rows.extend(scan_script_file(path, root))
    dependents: dict[str, set[str]] = {}
    for row in rows:
        if row.get("kind") != "npm_lock_package":
            continue
        parent = str(row.get("package") or "")
        for dependency in row.get("dependencies") or []:
            dependents.setdefault(str(dependency), set()).add(parent)
    for row in rows:
        package = str(row.get("package") or "")
        if package and package in dependents:
            row["dependent_packages"] = sorted(dependents[package])
            if row.get("kind") == "npm_script_static_behavior":
                row["supply_chain_hypothesis"] = " > ".join([sorted(dependents[package])[0], package]) if dependents[package] else package
    rows_path = output_dir / "npm_supply_chain.jsonl"
    with rows_path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
    high = sum(1 for row in rows if row.get("severity") in {"high", "critical"})
    handoff = output_dir / "npm_supply_chain_analyst_handoff.md"
    suspicious = [row for row in rows if row.get("kind") == "npm_script_static_behavior"][:30]
    lines = [
        "# npm supply-chain analyst handoff",
        "",
        f"- rows: `{rows_path}`",
        f"- manifests/locks: `{manifests}`; scripts scanned: `{scripts}`; high/critical rows: `{high}`",
        "",
        "Dependency and lifecycle rows identify installation entry points. Static script rows preserve exact hashes, URLs, registry keys, encoded payload previews and line numbers; they are leads, not proof of execution.",
    ]
    if suspicious:
        lines.extend(["", "## Suspicious script files", ""])
        for row in suspicious:
            lines.append(f"- `{row.get('relative_path')}` package `{row.get('package')}` severity `{row.get('severity')}` sha256 `{row.get('sha256')}`")
    handoff.write_text("\n".join(lines) + "\n", encoding="utf-8")
    summary = {"rows": len(rows), "manifests": manifests, "scripts_scanned": scripts, "high_risk_rows": high, "rows_path": str(rows_path), "handoff_md": str(handoff)}
    return rows, summary

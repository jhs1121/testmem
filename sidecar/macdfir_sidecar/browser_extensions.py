from __future__ import annotations

import hashlib
import json
import re
import shutil
from pathlib import Path
from typing import Any

RISKY_PERMISSIONS = {"<all_urls>", "cookies", "webrequest", "webrequestblocking", "debugger", "nativemessaging", "proxy", "privacy", "scripting", "tabs", "declarativnetrequest", "clipboardread"}
TARGET_KEYWORDS = ("bank", "mail", "wallet", "crypto", "metamask", "password", "login", "pay")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_locale_messages(manifest_dir: Path, locale: str) -> dict[str, str]:
    if not locale:
        return {}
    path = manifest_dir / "_locales" / locale / "messages.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    output = {}
    if isinstance(data, dict):
        for key, item in data.items():
            if isinstance(item, dict):
                output[key.lower()] = str(item.get("message") or "")
    return output


def localized(value: Any, messages: dict[str, str]) -> str:
    text = str(value or "")
    match = re.fullmatch(r"__MSG_([^_]+(?:_[^_]+)*)__", text)
    if match:
        return messages.get(match.group(1).lower(), text)
    return text


def flatten_strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        output = []
        for item in value:
            output.extend(flatten_strings(item))
        return output
    if isinstance(value, dict):
        output = []
        for item in value.values():
            output.extend(flatten_strings(item))
        return output
    return []


def parse_extension_manifest(path: Path, export_root: Path, max_script_bytes: int = 1024 * 1024) -> dict[str, Any] | None:
    try:
        manifest = json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception:
        return None
    if not isinstance(manifest, dict) or "manifest_version" not in manifest:
        return None
    manifest_dir = path.parent
    version_dir = manifest_dir.name
    extension_id = manifest_dir.parent.name
    locale = str(manifest.get("default_locale") or "")
    messages = load_locale_messages(manifest_dir, locale)
    name = localized(manifest.get("name"), messages)
    description = localized(manifest.get("description"), messages)
    permissions = flatten_strings(manifest.get("permissions")) + flatten_strings(manifest.get("host_permissions"))
    content_scripts = manifest.get("content_scripts") if isinstance(manifest.get("content_scripts"), list) else []
    matches = flatten_strings([item.get("matches") for item in content_scripts if isinstance(item, dict)])
    background_files = flatten_strings(manifest.get("background"))
    content_files = flatten_strings([item.get("js") for item in content_scripts if isinstance(item, dict)])
    web_accessible = flatten_strings(manifest.get("web_accessible_resources"))
    candidate_files = sorted(set(background_files + content_files))
    exported = []
    export_dir = export_root / re.sub(r"[^A-Za-z0-9._-]+", "_", extension_id or "extension") / re.sub(r"[^A-Za-z0-9._-]+", "_", version_dir or "version")
    for relative in candidate_files[:50]:
        source = manifest_dir / relative
        if not source.is_file() or source.stat().st_size > max_script_bytes:
            continue
        target = export_dir / re.sub(r"[^A-Za-z0-9._/-]+", "_", relative)
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists():
            shutil.copy2(source, target)
        exported.append({"source_path": str(source), "export_path": str(target), "sha256": sha256_file(source), "bytes": source.stat().st_size})
    lowered_text = json.dumps(manifest, ensure_ascii=False).lower()
    risk_indicators = []
    for permission in permissions:
        normalized = permission.lower().replace("_", "")
        if permission == "<all_urls>" or normalized in RISKY_PERMISSIONS:
            risk_indicators.append(f"broad-or-sensitive-permission:{permission}")
    if any("<all_urls>" in item or "*://" in item for item in matches):
        risk_indicators.append("content-script-broad-url-match")
    for keyword in TARGET_KEYWORDS:
        if keyword in lowered_text:
            risk_indicators.append(f"target-keyword:{keyword}")
    try:
        file_count = sum(1 for item in manifest_dir.rglob("*") if item.is_file())
        total_bytes = sum(item.stat().st_size for item in manifest_dir.rglob("*") if item.is_file())
    except OSError:
        file_count = total_bytes = 0
    return {
        "record_type": "browser_extension",
        "extension_id": extension_id,
        "version_directory": version_dir,
        "manifest_path": str(path),
        "manifest_sha256": sha256_file(path),
        "manifest_version": manifest.get("manifest_version"),
        "extension_version": manifest.get("version"),
        "name": name,
        "description": description,
        "author": manifest.get("author", ""),
        "permissions": permissions,
        "content_script_matches": matches,
        "background_files": background_files,
        "content_script_files": content_files,
        "web_accessible_resources": web_accessible[:100],
        "file_count": file_count,
        "total_bytes": total_bytes,
        "risk_indicators": sorted(set(risk_indicators)),
        "exported_scripts": exported,
        "manual_next_step": "Extension manifest parsed in place. Review exported_scripts for exact JavaScript payloads, correlate broad host permissions/content-script matches with browser cache/history, and treat risk indicators as triage hints rather than proof of maliciousness.",
    }


def scan_browser_extensions(root_path: Path, output_dir: Path, max_extensions: int = 200) -> list[dict[str, Any]]:
    if not root_path.is_dir():
        return []
    rows: list[dict[str, Any]] = []
    export_root = output_dir / "browser_extension_exports"
    seen = set()
    for path in sorted(root_path.rglob("manifest.json")):
        if len(rows) >= max_extensions:
            break
        normalized = str(path).replace("\\", "/").lower()
        if "/extensions/" not in normalized:
            continue
        row = parse_extension_manifest(path, export_root)
        if row and row["manifest_path"] not in seen:
            seen.add(row["manifest_path"])
            rows.append(row)
    return rows

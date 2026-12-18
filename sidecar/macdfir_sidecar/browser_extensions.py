from __future__ import annotations

import hashlib
import json
import re
import shutil
import zipfile
from datetime import datetime, timezone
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



def iso_ms(value: Any) -> str:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return ""
    if number > 10_000_000_000:
        number /= 1000
    try:
        return datetime.fromtimestamp(number, tz=timezone.utc).isoformat()
    except (OSError, OverflowError, ValueError):
        return ""


def firefox_addon_row(addon: dict[str, Any], source: str, local_xpi_hashes: dict[str, str]) -> dict[str, Any]:
    locale = addon.get("defaultLocale") if isinstance(addon.get("defaultLocale"), dict) else {}
    permissions = []
    for key in ["userPermissions", "optionalPermissions"]:
        value = addon.get(key)
        if isinstance(value, dict):
            permissions.extend(str(item) for item in value.get("permissions") or [])
        elif isinstance(value, list):
            permissions.extend(str(item) for item in value)
    source_path = str(addon.get("path") or "")
    basename = Path(source_path).name.lower()
    risk = []
    for permission in permissions:
        normalized = permission.lower().replace("_", "")
        if permission == "<all_urls>" or normalized in RISKY_PERMISSIONS:
            risk.append(f"broad-or-sensitive-permission:{permission}")
    if str(addon.get("location") or "").lower() not in {"app-system-defaults", "app-system-share", "app-builtin", "app-profile"}:
        risk.append("unexpected-addon-location")
    if addon.get("foreignInstall"):
        risk.append("foreign-install")
    return {
        "record_type": "firefox_extension",
        "extension_id": str(addon.get("id") or ""),
        "extensions_json": source,
        "xpi_path_recorded": source_path,
        "xpi_sha256_if_present": local_xpi_hashes.get(basename, ""),
        "manifest_version": addon.get("manifestVersion"),
        "extension_version": addon.get("version"),
        "name": str(locale.get("name") or addon.get("name") or addon.get("id") or ""),
        "description": str(locale.get("description") or ""),
        "creator": str(locale.get("creator") or ""),
        "type": addon.get("type"),
        "location": addon.get("location"),
        "active": bool(addon.get("active")),
        "visible": bool(addon.get("visible")),
        "foreign_install": bool(addon.get("foreignInstall")),
        "signed_state": addon.get("signedState"),
        "install_timestamp_utc": iso_ms(addon.get("installDate")),
        "update_timestamp_utc": iso_ms(addon.get("updateDate")),
        "permissions": permissions,
        "install_telemetry": addon.get("installTelemetryInfo") if isinstance(addon.get("installTelemetryInfo"), dict) else {},
        "risk_indicators": sorted(set(risk)),
        "manual_next_step": "Firefox extensions.json inventory row. Correlate xpi_path_recorded/basename with exported XPI manifests and scripts; language packs and built-in Mozilla extensions are usually benign context, while foreign installs and broad permissions deserve review.",
    }


def parse_xpi_file(path: Path, export_root: Path, max_member_bytes: int = 1024 * 1024) -> dict[str, Any] | None:
    try:
        archive = zipfile.ZipFile(path)
    except Exception:
        return None
    try:
        names = archive.namelist()
        manifest_member = next((name for name in names if name.lower() == "manifest.json"), "")
        manifest = {}
        if manifest_member:
            try:
                manifest = json.loads(archive.read(manifest_member).decode("utf-8-sig", "replace"))
            except Exception:
                manifest = {}
        script_members = [name for name in names if name.lower().endswith((".js", ".mjs", ".html", ".htm"))][:80]
        safe_id = re.sub(r"[^A-Za-z0-9._-]+", "_", path.stem)
        export_dir = export_root / safe_id
        exported = []
        for member in script_members[:30]:
            info = archive.getinfo(member)
            if info.file_size > max_member_bytes:
                continue
            target = export_dir / re.sub(r"[^A-Za-z0-9._/-]+", "_", member)
            target.parent.mkdir(parents=True, exist_ok=True)
            if not target.exists():
                target.write_bytes(archive.read(member))
            exported.append({"archive_member": member, "export_path": str(target), "sha256": hashlib.sha256(target.read_bytes()).hexdigest(), "bytes": info.file_size})
        permissions = flatten_strings(manifest.get("permissions")) + flatten_strings(manifest.get("host_permissions")) if isinstance(manifest, dict) else []
        risk = [f"broad-or-sensitive-permission:{permission}" for permission in permissions if permission == "<all_urls>" or permission.lower().replace("_", "") in RISKY_PERMISSIONS]
        return {
            "record_type": "firefox_xpi_package",
            "xpi_path": str(path),
            "xpi_sha256": sha256_file(path),
            "bytes": path.stat().st_size,
            "member_count": len(names),
            "manifest_version": manifest.get("manifest_version") if isinstance(manifest, dict) else "",
            "extension_version": manifest.get("version") if isinstance(manifest, dict) else "",
            "name": str(manifest.get("name") or "") if isinstance(manifest, dict) else "",
            "permissions": permissions,
            "exported_scripts": exported,
            "risk_indicators": sorted(set(risk)),
            "manual_next_step": "Firefox XPI package inventoried in place. Manifest and script members are exported with hashes when present; compare basename/hash against Firefox extensions.json rows before attribution.",
        }
    finally:
        archive.close()


def scan_browser_extensions(root_path: Path, output_dir: Path, max_extensions: int = 200) -> list[dict[str, Any]]:
    if not root_path.is_dir():
        return []
    rows: list[dict[str, Any]] = []
    export_root = output_dir / "browser_extension_exports"
    seen = set()
    xpi_rows: list[dict[str, Any]] = []
    xpi_hashes: dict[str, str] = {}
    for path in sorted(root_path.rglob("*.xpi")):
        if len(xpi_rows) >= max_extensions:
            break
        normalized = str(path).replace("\\", "/").lower()
        if "/extensions" not in normalized and "firefox" not in normalized and ".mozilla" not in normalized:
            continue
        row = parse_xpi_file(path, export_root)
        if row:
            xpi_rows.append(row)
            xpi_hashes[path.name.lower()] = row["xpi_sha256"]
    for path in sorted(root_path.rglob("extensions.json")):
        normalized = str(path).replace("\\", "/").lower()
        if "firefox" not in normalized and ".mozilla" not in normalized and "profile" not in normalized:
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        addons = data.get("addons") if isinstance(data, dict) else []
        if isinstance(addons, list):
            for addon in addons[:max_extensions]:
                if isinstance(addon, dict):
                    rows.append(firefox_addon_row(addon, str(path), xpi_hashes))
    rows.extend(xpi_rows)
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

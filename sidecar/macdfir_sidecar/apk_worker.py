from __future__ import annotations

import hashlib
import json
import re
import sys
import zipfile
from pathlib import Path
from typing import Any

from loguru import logger
logger.remove()

from androguard.core.apk import APK

ASCII_STRING = re.compile(rb"[ -~]{5,}")
UTF16LE_STRING = re.compile(rb"(?:[ -~]\x00){5,}")
URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.I)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|cn|io|top|xyz|vip|me|cc|ru|in|dev|app)\b", re.I)
SECRET_RE = re.compile(r"(?i)(api[_-]?key|secret|token|password|passwd|access[_-]?key|private[_-]?key|authorization|cookie|session)")
FLAG_RE = re.compile(r"(?i)(?:flag|ctf|dasctf|nssctf|cyberpeace)\{[^\r\n}]{1,200}\}")
INTERESTING_API = [
    "DexClassLoader", "PathClassLoader", "Runtime", "exec(", "ProcessBuilder", "Cipher", "javax/crypto", "HttpURLConnection",
    "setJavaScriptEnabled", "addJavascriptInterface", "loadUrl", "WebView", "AccessibilityService", "DEVICE_ADMIN", "su", "/system/bin",
    "frida", "xposed", "substrate", "isDebuggerConnected", "emulator", "openssl", "Base64", "AES", "DES", "RSA",
]


def clean(value: Any, limit: int = 1000) -> str:
    return str(value or "")[:limit]


def interesting_kind(text: str) -> str:
    kinds = []
    if FLAG_RE.search(text):
        kinds.append("flag")
    if URL_RE.search(text):
        kinds.append("url")
    if IP_RE.search(text):
        kinds.append("ip")
    if DOMAIN_RE.search(text):
        kinds.append("domain")
    if SECRET_RE.search(text):
        kinds.append("secret_or_credential")
    if any(re.search(r"(?<![A-Za-z0-9_])" + re.escape(api) + r"(?![A-Za-z0-9_])", text, re.I) for api in INTERESTING_API):
        kinds.append("sensitive_api")
    return ",".join(kinds)


def strings_from_blob(blob: bytes, limit: int = 20000) -> list[str]:
    values = [match.group(0).decode("utf-8", "replace") for match in ASCII_STRING.finditer(blob)]
    values.extend(match.group(0).decode("utf-16le", "replace") for match in UTF16LE_STRING.finditer(blob))
    deduped = list(dict.fromkeys(value.strip() for value in values if value.strip()))
    return deduped[:limit]


def parse_apk(path_text: str) -> dict[str, Any]:
    path = Path(path_text)
    apk = APK(str(path))
    package = clean(apk.get_package(), 300)
    version_name = clean(apk.get_androidversion_name(), 100)
    version_code = clean(apk.get_androidversion_code(), 100)
    permissions = sorted(set(clean(item, 300) for item in apk.get_permissions() or [] if item))
    components = []
    for component_type, values in [
        ("activity", apk.get_activities() or []),
        ("service", apk.get_services() or []),
        ("receiver", apk.get_receivers() or []),
        ("provider", apk.get_providers() or []),
    ]:
        for value in values:
            components.append({"source_path": path.name, "package": package, "type": component_type, "name": clean(value, 500), "exported": "", "permission": ""})
    files = []
    dex_strings: list[str] = []
    try:
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                files.append({"source_path": path.name, "package": package, "file_name": info.filename, "size_bytes": info.file_size, "compressed_size": info.compress_size})
                if re.fullmatch(r"classes\d*\.dex", info.filename) and info.file_size <= 80 * 1024 * 1024:
                    try:
                        dex_strings.extend(strings_from_blob(archive.read(info), 15000))
                    except Exception:
                        pass
    except (OSError, zipfile.BadZipFile):
        pass
    dex_strings = list(dict.fromkeys(dex_strings))
    interesting = []
    for text in dex_strings:
        kind = interesting_kind(text)
        if kind:
            interesting.append({
                "source_path": path.name,
                "package": package,
                "kind": kind,
                "value": clean(text, 1000),
                "md5": hashlib.md5(text.encode("utf-8", "replace")).hexdigest(),
                "urls": URL_RE.findall(text)[:10],
                "ips": IP_RE.findall(text)[:10],
            })
    certificates = []
    for version, getter in [("v1", apk.get_certificates_v1), ("v2", apk.get_certificates_v2), ("v3", apk.get_certificates_v3), ("v31", apk.get_certificates_v31)]:
        try:
            values = getter() or []
        except Exception:
            values = []
        for cert in values:
            try:
                raw = cert.dump() if hasattr(cert, "dump") else bytes(cert)
            except Exception:
                raw = str(cert).encode()
            certificates.append({
                "source_path": path.name,
                "package": package,
                "scheme": version,
                "sha256": hashlib.sha256(raw).hexdigest(),
                "subject": clean(getattr(getattr(cert, "subject", ""), "human_friendly", getattr(cert, "subject", "")), 500),
                "issuer": clean(getattr(getattr(cert, "issuer", ""), "human_friendly", getattr(cert, "issuer", "")), 500),
                "serial": clean(getattr(cert, "serial_number", ""), 100),
            })
    sdk_targets = {"min_sdk": clean(apk.get_min_sdk_version(), 50), "target_sdk": clean(apk.get_target_sdk_version(), 50), "max_sdk": clean(apk.get_max_sdk_version(), 50)}
    summary = {
        "source_path": path.name,
        "package": package,
        "version_name": version_name,
        "version_code": version_code,
        "main_activity": clean(apk.get_main_activity(), 500),
        "permission_count": len(permissions),
        "component_count": len(components),
        "file_count": len(files),
        "interesting_string_count": len(interesting),
        "signed": bool(apk.is_signed()),
        "signed_v1": bool(apk.is_signed_v1()),
        "signed_v2": bool(apk.is_signed_v2()),
        "signed_v3": bool(apk.is_signed_v3()),
        "certificate_count": len(certificates),
        "app_name": clean(apk.get_app_name(), 300),
        **sdk_targets,
    }
    return {
        "path": str(path),
        "summary": [summary],
        "permissions": [{"source_path": path.name, "package": package, "permission": item} for item in permissions],
        "components": components,
        "certificates": certificates,
        "interesting_strings": interesting[:1000],
        "files": files[:5000],
    }


def main() -> int:
    if len(sys.argv) < 3:
        print("usage: apk_worker.py output.json apk...", file=sys.stderr)
        return 2
    output_path = Path(sys.argv[1])
    files = {}
    errors = []
    for path_text in sys.argv[2:]:
        try:
            files[path_text] = parse_apk(path_text)
        except Exception as exc:
            errors.append({"path": path_text, "error": str(exc)[:1000]})
    output_path.write_text(json.dumps({"files": files, "errors": errors}, ensure_ascii=False), encoding="utf-8")
    return 0 if files or not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())

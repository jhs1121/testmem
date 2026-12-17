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
HASH_RE = re.compile(r"\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b")
FLAG_RE = re.compile(r"(?i)(?:flag|ctf|dasctf|nssctf|cyberpeace)\{[^\r\n}]{1,200}\}")
MAX_HASH_BYTES = 1024 * 1024 * 1024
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
    if HASH_RE.fullmatch(text.strip()):
        kinds.append("hash_or_key")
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


PACKER_SIGNATURES = [
    {"name": "腾讯乐固/腾讯云加固", "markers": ["libtup.so", "libshella", "libshellx", "com.tencent.StubShell", "txshell", "tencentcloud protect"]},
    {"name": "360 加固保", "markers": ["libjiagu.so", "libjiagu_a64.so", "libprotectClassLoader.so", "com.qihoo.util", "qihoo360"]},
    {"name": "梆梆安全/Bangcle", "markers": ["libsecexe.so", "libsecmain.so", "com.secneo.apkwrapper", "bangcle"]},
    {"name": "百度加固", "markers": ["libbaiduprotect.so", "baiduprotect", "com.baidu.protect"]},
    {"name": "阿里聚安全/移动安全加固", "markers": ["libmobisec.so", "alimtars", "com.alipay.security"]},
    {"name": "爱加密", "markers": ["ijiami", "libexec.so", "libexecmain.so", "com.ijiami"]},
]
FRAMEWORK_SIGNATURES = [
    {"name": "DCloud/HBuilder/uni-app", "markers": ["io.dcloud", "dcloud", "plus.runtime", "plus.H5", "apps/__UNI__"]},
    {"name": "Cordova", "markers": ["org.apache.cordova", "cordova.js"]},
    {"name": "React Native", "markers": ["com.facebook.react", "index.android.bundle"]},
    {"name": "Flutter", "markers": ["libflutter.so", "flutter_assets"]},
    {"name": "Unity", "markers": ["com.unity3d.player", "libunity.so", "unity3d"]},
    {"name": "Cocos2d", "markers": ["libcocos2djs.so", "org.cocos2dx", "cocos2d"]},
    {"name": "Unreal Engine", "markers": ["libUE4.so", "com.epicgames", "unrealengine"]},
]


def detect_signature_names(names: list[str], markers: list[dict[str, str]]) -> list[dict[str, Any]]:
    rows = []
    for marker in markers:
        matched = sorted({name for candidate in marker["markers"] for name in names if candidate.lower() in name.lower()})
        if matched:
            rows.append({"name": marker["name"], "evidence": matched[:12], "confidence": "high" if len(matched) >= 2 else "medium"})
    return rows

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
    file_names: list[str] = []
    try:
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                files.append({"source_path": path.name, "package": package, "file_name": info.filename, "size_bytes": info.file_size, "compressed_size": info.compress_size})
                file_names.append(info.filename)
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
        decoded_value = ""
        stripped = text.strip()
        if re.fullmatch(r"[A-Za-z0-9+/=_-]{16,1000}", stripped):
            import base64
            for decoder, encoding_name in [
                (lambda value: base64.b64decode(value + "=" * (-len(value) % 4)), "base64"),
                (lambda value: base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)), "base64url"),
            ]:
                try:
                    decoded = decoder(stripped)
                except Exception:
                    continue
                if 8 <= len(decoded) <= 10000 and sum(32 <= byte < 127 or byte in (9, 10, 13) for byte in decoded) / len(decoded) > 0.85:
                    decoded_text = decoded.decode("utf-8", "replace")
                    decoded_kind = interesting_kind(decoded_text)
                    if decoded_kind or "{" in decoded_text or len(decoded_text.split()) >= 3:
                        decoded_value = decoded_text[:2000]
                        kind_parts = []
                        for part in ((kind + "," if kind else "") + "encoded_payload").split(","):
                            if part and part not in kind_parts:
                                kind_parts.append(part)
                        kind = ",".join(kind_parts)
                        break
        if kind or decoded_value:
            row = {
                "source_path": path.name,
                "package": package,
                "kind": kind or "encoded_payload",
                "value": clean(text, 1000),
                "md5": hashlib.md5(text.encode("utf-8", "replace")).hexdigest(),
                "urls": URL_RE.findall(text)[:10],
                "ips": IP_RE.findall(text)[:10],
            }
            if decoded_value:
                row["decoded_value"] = decoded_value
                row["decoded_urls"] = URL_RE.findall(decoded_value)[:10]
                row["decoded_ips"] = IP_RE.findall(decoded_value)[:10]
            interesting.append(row)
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
    detection_names = file_names + dex_strings[:5000]
    packer_detections = detect_signature_names(detection_names, PACKER_SIGNATURES)
    framework_detections = detect_signature_names(detection_names, FRAMEWORK_SIGNATURES)
    if package.startswith("plus.") and not any(row["name"] == "DCloud/HBuilder/uni-app" for row in framework_detections):
        framework_detections.append({"name": "DCloud/HBuilder/uni-app", "evidence": [f"package:{package}"], "confidence": "medium"})
    dcloud_appid = ""
    if package.startswith("plus."):
        suffix = package.removeprefix("plus.")
        if suffix.startswith("H5"):
            dcloud_appid = suffix
    try:
        file_sha256 = hashlib.sha256(path.read_bytes()).hexdigest() if path.stat().st_size <= MAX_HASH_BYTES else ""
    except OSError:
        file_sha256 = ""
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
        "sha256": file_sha256,
        "packer_detections": packer_detections,
        "packer_names": [row["name"] for row in packer_detections],
        "framework_detections": framework_detections,
        "framework_names": [row["name"] for row in framework_detections],
        "dcloud_appid": dcloud_appid,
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

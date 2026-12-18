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
FLAG_RE = re.compile(r"(?i)(?:[a-z][a-z0-9_]{2,32})\{[^\r\n}]{3,200}\}")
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

def caesar_shift_text(text: str, shift: int) -> str:
    output = []
    for char in text:
        if "a" <= char <= "z":
            output.append(chr((ord(char) - ord("a") - shift) % 26 + ord("a")))
        else:
            output.append(char)
    return "".join(output)


def caesar_flag_candidates(text: str) -> list[dict[str, Any]]:
    candidates = []
    if not re.search(r"[A-Za-z]{3,12}\{[ -~]{4,180}\}", text):
        return candidates
    for match in re.finditer(r"[A-Za-z]{3,12}\{[ -~]{4,180}\}", text):
        token = match.group(0)
        for shift in range(1, 26):
            decoded = caesar_shift_text(token, shift)
            if re.match(r"(?i)(?:flagy|flag|ctf|dasctf|nssctf|cyberpeace)\{", decoded):
                candidates.append({"shift": shift, "encoded": token, "decoded": decoded})
                break
    return candidates


def elf_sections(data: bytes) -> dict[str, bytes]:
    sections: dict[str, bytes] = {}
    try:
        if len(data) < 64 or not data.startswith(b"\x7fELF"):
            return sections
        elf64 = data[4] == 2
        endian = "<" if data[5] == 1 else ">"
        import struct
        if elf64:
            e_shoff = struct.unpack_from(endian + "Q", data, 0x28)[0]
            e_shentsize = struct.unpack_from(endian + "H", data, 0x3A)[0]
            e_shnum = struct.unpack_from(endian + "H", data, 0x3C)[0]
            e_shstrndx = struct.unpack_from(endian + "H", data, 0x3E)[0]
            header_format = endian + "IIQQQQIIQQ"
        else:
            e_shoff = struct.unpack_from(endian + "I", data, 0x20)[0]
            e_shentsize = struct.unpack_from(endian + "H", data, 0x2E)[0]
            e_shnum = struct.unpack_from(endian + "H", data, 0x30)[0]
            e_shstrndx = struct.unpack_from(endian + "H", data, 0x32)[0]
            header_format = endian + "IIIIIIIIII"
        if not (0 < e_shnum < 512 and e_shoff + e_shentsize * e_shnum <= len(data)):
            return sections
        headers = [struct.unpack_from(header_format, data, e_shoff + index * e_shentsize) for index in range(e_shnum)]
        shstr = headers[e_shstrndx]
        strings = data[int(shstr[4]):int(shstr[4]) + int(shstr[5])]
        for values in headers:
            end = strings.find(b"\x00", int(values[0]))
            if end < 0:
                continue
            name = strings[int(values[0]):end].decode("utf-8", "replace")
            offset, size = int(values[4]), int(values[5])
            if name and 0 <= offset <= len(data) and 0 < size <= len(data) - offset:
                sections[name] = data[offset:offset + size]
    except Exception:
        pass
    return sections


def entropy_byte_windows(data: bytes, lengths: tuple[int, ...] = (24, 32, 38, 48, 64), limit: int = 8) -> list[dict[str, Any]]:
    import math
    windows = []
    for length in lengths:
        if len(data) < length:
            continue
        best = []
        step = 1 if len(data) <= 8192 else 4
        for offset in range(0, len(data) - length + 1, step):
            blob = data[offset:offset + length]
            counts = [blob.count(bytes([value])) for value in range(256)]
            entropy = -sum((count / length) * math.log2(count / length) for count in counts if count)
            printable = sum(32 <= value < 127 for value in blob) / length
            if entropy >= 4.2 and printable <= 0.72:
                best.append((entropy, printable, offset, blob))
        for entropy, printable, offset, blob in sorted(best, reverse=True)[:3]:
            windows.append({"offset": offset, "length": length, "entropy": round(entropy, 3), "printable_ratio": round(printable, 3), "hex": blob.hex()})
    deduped = []
    seen = set()
    for row in sorted(windows, key=lambda item: (item["entropy"], item["length"]), reverse=True):
        key = (row["offset"], row["length"])
        if key not in seen:
            seen.add(key)
            deduped.append(row)
    return deduped[:limit]


def export_native_libraries(path: Path, archive: zipfile.ZipFile, output_root: Path | None) -> list[dict[str, Any]]:
    if output_root is None:
        return []
    rows = []
    for info in archive.infolist():
        if not (info.filename.startswith("lib/") and info.filename.endswith(".so") and info.file_size <= 100 * 1024 * 1024):
            continue
        try:
            data = archive.read(info)
        except Exception:
            continue
        safe_apk = re.sub(r"[^A-Za-z0-9_.-]+", "_", path.name)
        safe_lib = re.sub(r"[^A-Za-z0-9_.-]+", "_", info.filename)
        target_dir = output_root / "apk_native" / safe_apk
        target_dir.mkdir(parents=True, exist_ok=True)
        library_path = target_dir / safe_lib
        try:
            library_path.write_bytes(data)
        except OSError:
            continue
        sections = elf_sections(data)
        rodata = sections.get(".rodata", b"") or data[:min(len(data), 8192)]
        rodata_hex_path = target_dir / (safe_lib + ".rodata.hex")
        rodata_strings_path = target_dir / (safe_lib + ".rodata.strings.txt")
        strings = [match.group(0).decode("utf-8", "replace") for match in re.finditer(rb"[ -~]{4,128}", rodata)]
        try:
            rodata_hex_path.write_text("\n".join(rodata[index:index + 32].hex() for index in range(0, len(rodata), 32)) + "\n", encoding="utf-8")
            rodata_strings_path.write_text("\n".join(strings) + "\n", encoding="utf-8")
        except OSError:
            pass
        key_candidates = [value for value in strings if 5 <= len(value) <= 24 and not any(token in value.lower() for token in ("java_", "jni_", ".so", "clang", "linker", "note for ai", "players", "capture the flag"))][:30]
        rows.append({
            "source_path": path.name,
            "library": info.filename,
            "size_bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "exported_library": str(library_path),
            "rodata_hex_file": str(rodata_hex_path),
            "rodata_strings_file": str(rodata_strings_path),
            "section_names": sorted(sections)[:80],
            "rodata_size": len(rodata),
            "ascii_key_candidates": key_candidates,
            "entropy_windows": entropy_byte_windows(rodata),
            "manual_next_step": "Open the exported .so in Ghidra/rizin, inspect JNI exports, then use the preserved .rodata.hex offsets and ascii_key_candidates as key/table intermediates. Do not assume candidate ordering; validate against the exported native instructions.",
        })
    return rows


def resource_string_values(apk: APK) -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        resources = apk.get_android_resources()
        package_name = apk.get_package()
        xml_value = resources.get_string_resources(package_name) if package_name else b""
        if isinstance(xml_value, bytes):
            xml_text = xml_value.decode("utf-8", "replace")
        else:
            xml_text = str(xml_value or "")
        import xml.etree.ElementTree as ET
        root = ET.fromstring(xml_text)
        for item in root.findall("string"):
            name = item.get("name") or ""
            text = "".join(item.itertext())
            if name and text:
                values[name] = text
    except Exception:
        pass
    return values


def parse_fill_array_payloads(disassembly_text: str) -> list[dict[str, Any]]:
    rows = []
    for match in re.finditer(r"fill-array-data-payload[^\n]*\|((?:\s*\\x[0-9a-fA-F]{2})+)", disassembly_text):
        hex_text = "".join(re.findall(r"\\x([0-9a-fA-F]{2})", match.group(1)))
        try:
            payload = bytes.fromhex(hex_text)
        except ValueError:
            continue
        if 8 <= len(payload) <= 2048:
            rows.append({"payload": payload, "offset": match.start(), "length": len(payload)})
    return rows


def repeating_xor_flag_candidates(payload: bytes, keys: list[str], flag_re: re.Pattern[str]) -> list[dict[str, Any]]:
    candidates = []
    seen = set()
    for key_text in keys:
        key = key_text.encode("utf-8", "replace")
        if not (2 <= len(key) <= 256):
            continue
        decoded = bytes(value ^ key[index % len(key)] for index, value in enumerate(payload))
        try:
            text = decoded.decode("utf-8")
        except UnicodeDecodeError:
            continue
        for match in flag_re.finditer(text):
            token = match.group(0)
            if (token, key_text) in seen:
                continue
            seen.add((token, key_text))
            candidates.append({"key": key_text, "decoded": token, "full_text": text[:2000], "transform": "dex-fill-array/repeating-xor-key"})
    return candidates


def solve_dex_array_xcandidates(disassembly_rows: list[dict[str, Any]], resource_values: dict[str, str]) -> list[dict[str, Any]]:
    resource_keys = [value for name, value in resource_values.items() if re.search(r"key|pass|secret|token|dispatch|auth|seed", name, re.I) or 4 <= len(value) <= 64]
    candidates: list[dict[str, Any]] = []
    for row in disassembly_rows:
        file_name = str(row.get("file") or "")
        try:
            text = Path(file_name).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        const_strings = [match.group(1) for match in re.finditer(r'const-string(?:/jumbo)?\s+v\d+,\s+"((?:[^"\\]|\\.){2,200})"', text)]
        keys = list(dict.fromkeys(resource_keys + const_strings))
        for array_row in parse_fill_array_payloads(text):
            for solved in repeating_xor_flag_candidates(array_row["payload"], keys, FLAG_RE):
                candidates.append({**solved, "class_name": row.get("class_name", ""), "array_length": array_row["length"], "array_hex": array_row["payload"].hex(), "disassembly_file": file_name})
    return candidates


def write_apk_disassembly(path: Path, package: str, output_root: Path) -> list[dict[str, Any]]:
    try:
        from androguard.misc import AnalyzeAPK
    except Exception:
        return []
    try:
        _apk, _dexes, analysis = AnalyzeAPK(str(path))
    except Exception:
        return []
    package_prefix = "L" + package.replace(".", "/") + "/" if package else "L"
    grouped: dict[str, list[Any]] = {}
    try:
        methods = list(analysis.get_internal_methods())
    except Exception:
        methods = []
    for method_analysis in methods:
        class_name = str(getattr(method_analysis, "class_name", "") or "")
        if package and not class_name.startswith(package_prefix):
            continue
        if "/R$" in class_name or class_name.endswith("/R;") or class_name.endswith("/BuildConfig;"):
            continue
        grouped.setdefault(class_name, []).append(method_analysis)
    if not grouped:
        return []
    disassembly_dir = output_root / "apk_disassembly" / re.sub(r"[^A-Za-z0-9_.-]+", "_", path.name)
    disassembly_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    for class_name, methods in sorted(grouped.items())[:80]:
        safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", class_name.strip("L;"))[:180] + ".smali.txt"
        target = disassembly_dir / safe_name
        lines = [f"# class {class_name}", ""]
        instruction_count = 0
        method_count = 0
        for method_analysis in methods[:40]:
            method_count += 1
            lines.append(f"## {getattr(method_analysis, 'full_name', '')} {getattr(method_analysis, 'descriptor', '')}")
            try:
                instructions = list(method_analysis.get_method().get_instructions())
            except Exception:
                instructions = []
            for instruction in instructions[:350]:
                instruction_count += 1
                lines.append(f"{instruction.get_name()} {instruction.get_output()}")
            if len(instructions) > 350:
                lines.append(f"# truncated after 350 of {len(instructions)} instructions")
            lines.append("")
        try:
            target.write_text("\n".join(lines) + "\n", encoding="utf-8", errors="replace")
        except OSError:
            continue
        rows.append({"source_path": path.name, "package": package, "class_name": class_name, "file": str(target), "method_count": method_count, "instruction_count": instruction_count})
    return rows


def parse_apk(path_text: str, output_root: Path | None = None) -> dict[str, Any]:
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
    native_intermediates: list[dict[str, Any]] = []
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
            native_intermediates = export_native_libraries(path, archive, output_root)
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
    seen_derived = set()
    for text in dex_strings:
        for candidate in caesar_flag_candidates(text):
            key = (candidate["encoded"], candidate["decoded"], candidate["shift"])
            if key in seen_derived:
                continue
            seen_derived.add(key)
            interesting.append({
                "source_path": path.name,
                "package": package,
                "kind": "derived_flag_candidate",
                "value": clean(candidate["encoded"], 1000),
                "decoded_value": clean(candidate["decoded"], 1000),
                "transform": f"lowercase-caesar-shift-back-{candidate['shift']}",
                "shift": candidate["shift"],
                "md5": hashlib.md5(candidate["decoded"].encode("utf-8", "replace")).hexdigest(),
                "urls": URL_RE.findall(candidate["decoded"])[:10],
                "ips": IP_RE.findall(candidate["decoded"])[:10],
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
    resource_values = resource_string_values(apk)
    for resource_name, resource_value in sorted(resource_values.items()):
        resource_kind = interesting_kind(resource_value)
        if re.search(r"key|pass|secret|token|dispatch|auth|seed", resource_name, re.I):
            resource_kind = (resource_kind + "," if resource_kind else "") + "resource_key_candidate"
        if resource_kind:
            interesting.append({"source_path": path.name, "package": package, "kind": resource_kind, "value": clean(resource_value, 1000), "resource_name": resource_name, "md5": hashlib.md5(resource_value.encode("utf-8", "replace")).hexdigest(), "urls": URL_RE.findall(resource_value)[:10], "ips": IP_RE.findall(resource_value)[:10]})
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
    disassembly = write_apk_disassembly(path, package, output_root) if output_root else []
    if disassembly:
        summary["disassembly_classes"] = len(disassembly)
        summary["disassembly_instructions"] = sum(row.get("instruction_count", 0) for row in disassembly)
        for solved in solve_dex_array_xcandidates(disassembly, resource_values):
            interesting.append({"source_path": path.name, "package": package, "kind": "derived_flag_candidate", "value": solved["array_hex"], "decoded_value": clean(solved["decoded"], 1000), "transform": solved["transform"], "xor_key_material": solved["key"], "array_length": solved["array_length"], "class_name": solved["class_name"], "array_hex": solved["array_hex"], "disassembly_file": solved["disassembly_file"], "md5": hashlib.md5(solved["decoded"].encode("utf-8", "replace")).hexdigest(), "urls": URL_RE.findall(solved["decoded"])[:10], "ips": IP_RE.findall(solved["decoded"])[:10]})
        summary["interesting_string_count"] = len(interesting)
    return {
        "path": str(path),
        "summary": [summary],
        "disassembly": disassembly,
        "permissions": [{"source_path": path.name, "package": package, "permission": item} for item in permissions],
        "components": components,
        "certificates": certificates,
        "interesting_strings": interesting[:1000],
        "files": files[:5000],
        "native_intermediates": native_intermediates[:500],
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
            files[path_text] = parse_apk(path_text, output_path.parent)
        except Exception as exc:
            errors.append({"path": path_text, "error": str(exc)[:1000]})
    output_path.write_text(json.dumps({"files": files, "errors": errors}, ensure_ascii=False), encoding="utf-8")
    return 0 if files or not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())

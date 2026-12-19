from __future__ import annotations

from collections import defaultdict

import base64
import io
import json
import dis
import hashlib
import marshal
import types
import contextlib
import ast
import gzip
import math
import re
import sys
import struct
import zipfile
import zlib
from email import policy
from email.parser import BytesParser
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

try:
    from rsa_crypto import scan_rsa_material
except ImportError:
    scan_rsa_material = None

try:
    import pefile
except Exception:
    pefile = None
try:
    import dnfile
except Exception:
    dnfile = None
try:
    from xdis import load_module as xdis_load_module
    from xdis.disasm import disassemble_file as xdis_disassemble_file
except Exception:
    xdis_load_module = xdis_disassemble_file = None
try:
    from pypdf import PdfReader
except Exception:
    PdfReader = None
try:
    from androguard.core.apk import APK
except Exception:
    APK = None

ASCII_RE = re.compile(rb"[ -~]{4,}")
URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
INTERESTING_TOKENS = ("http", "ftp", "flag{", "password", "passwd", "secret", "token", "apikey", "api_key", "key", "cmd", "powershell", "bash", "curl", "wget", "socket", "connect", "xor", "decrypt", "encrypt", ".dll", ".exe", "\\", "/")
ANALYSIS_EXTENSIONS = {".exe", ".dll", ".sys", ".apk", ".elf", ".so", ".bin", ".pdf", ".docx", ".xlsx", ".pptx", ".eml", ".ics", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".py", ".pyc", ".sh", ".zsh", ".plist"}
MAX_FILE_BYTES = 100 * 1024 * 1024
MAX_XOR_BYTES = 256 * 1024


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    result = 0.0
    for count in counts:
        if count:
            p = count / len(data)
            result -= p * math.log2(p)
    return round(result, 4)


def extract_strings(data: bytes, limit: int = 1200) -> list[str]:
    values = [match.group().decode("utf-8", "replace") for match in ASCII_RE.finditer(data[:20 * 1024 * 1024])]
    utf16_values = []
    for match in re.finditer(rb"(?:[ -~]\x00){4,}", data[:10 * 1024 * 1024]):
        try:
            utf16_values.append(match.group().decode("utf-16le", "replace"))
        except UnicodeDecodeError:
            pass
    seen = set()
    output = []
    for value in values + utf16_values:
        value = value.strip()
        if len(value) < 4 or value in seen:
            continue
        seen.add(value)
        output.append(value)
        if len(output) >= limit:
            break
    return output


def interesting_string(value: str) -> bool:
    lowered = value.lower()
    return bool(URL_RE.search(value) or IP_RE.search(value) or any(token in lowered for token in INTERESTING_TOKENS))



def classify_interesting_string(value: str) -> list[str]:
    lowered = value.lower()
    categories: list[str] = []
    if re.search(r"powershell(?:\.exe)?\s", lowered) or re.search(r"\b(?:iex|invoke-expression|frombase64string)\b", lowered):
        categories.append("powershell_command_candidate")
    if re.search(r"\b(?:cmd(?:\.exe)?\s+/c|del\s+/|erase\s+|deletefile|movefileex|self[-_ ]?delete)\b", lowered):
        categories.append("delete_or_self_delete_candidate")
    if re.fullmatch(r"[0-9a-fA-F]{16,64}", value.strip()):
        categories.append("hex_key_or_material_candidate")
    if re.fullmatch(r"[A-Za-z0-9+/]{16,88}={0,2}", value.strip()) and len(value.strip()) % 4 == 0:
        categories.append("base64_key_or_payload_candidate")
    if URL_RE.search(value):
        categories.append("url")
    if IP_RE.search(value):
        categories.append("ip")
    if "flag{" in lowered:
        categories.append("flag_candidate")
    return categories


def locate_string_offset(data: bytes, value: str) -> str:
    for encoding in ("utf-8", "utf-16le"):
        try:
            position = data.find(value.encode(encoding))
        except Exception:
            continue
        if position >= 0:
            return hex(position)
    return ""


def kind_for(path: Path, data: bytes) -> str:
    suffix = path.suffix.lower()
    if data.startswith(b"MZ"):
        return "pe"
    if data.startswith(b"\x7fELF"):
        return "elf"
    if data[:4] in {b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf", b"\xbe\xba\xfe\xca", b"\xbf\xba\xfe\xca"}:
        return "macho"
    if suffix == ".plist":
        return "plist"
    if suffix == ".apk" or (data.startswith(b"PK\x03\x04") and suffix == ".apk"):
        return "apk"
    if data.startswith(b"%PDF"):
        return "pdf"
    if suffix in {".docx", ".xlsx", ".pptx"} and data.startswith(b"PK\x03\x04"):
        return suffix.lstrip(".")
    if suffix == ".eml":
        return "email"
    if suffix == ".ics":
        return "calendar"
    if suffix == ".pyc":
        return "python_bytecode"
    if data.startswith(b"PK\x03\x04"):
        return "zip"
    return "binary"


def xml_texts(data: bytes) -> list[str]:
    try:
        root = ElementTree.fromstring(data)
    except ElementTree.ParseError:
        return []
    return [str(item).strip() for item in root.itertext() if str(item).strip()]


def office_document(path: Path) -> tuple[dict[str, Any], list[str]]:
    metadata: dict[str, Any] = {}
    texts: list[str] = []
    try:
        with zipfile.ZipFile(path) as archive:
            for meta_name in ["docProps/core.xml", "docProps/app.xml"]:
                if meta_name in archive.namelist():
                    for value in xml_texts(archive.read(meta_name)):
                        if len(value) < 500:
                            metadata.setdefault("properties", []).append(value)
            interesting_parts = {
                "docx": ["word/document.xml"],
                "pptx": [],
                "xlsx": ["xl/sharedStrings.xml"],
            }
            kind = path.suffix.lower().lstrip(".")
            names = interesting_parts.get(kind, [])
            if kind == "pptx":
                names = sorted(name for name in archive.namelist() if name.startswith("ppt/slides/slide") and name.endswith(".xml"))[:100]
            for name in names:
                if name in archive.namelist():
                    texts.extend(xml_texts(archive.read(name)))
    except (zipfile.BadZipFile, OSError) as exc:
        metadata["error"] = str(exc)[:300]
    return metadata, texts


def pdf_document(path: Path) -> tuple[dict[str, Any], list[str]]:
    if PdfReader is None:
        return {"error": "pypdf unavailable"}, []
    try:
        reader = PdfReader(str(path))
        metadata = {str(key).lstrip("/"): str(value) for key, value in (reader.metadata or {}).items()}
        metadata["page_count"] = len(reader.pages)
        texts = []
        for index, page in enumerate(reader.pages[:100], 1):
            try:
                text = page.extract_text() or ""
            except Exception:
                text = ""
            if text.strip():
                texts.append(f"--- page {index} ---\n{text[:20000]}")
        return metadata, texts
    except Exception as exc:
        return {"error": str(exc)[:500]}, []


def email_document(path: Path) -> tuple[dict[str, Any], list[str]]:
    try:
        message = BytesParser(policy=policy.default).parsebytes(path.read_bytes())
        metadata = {key.lower(): str(message.get(key, "")) for key in ["From", "To", "Cc", "Subject", "Date", "Message-ID"]}
        metadata["attachments"] = [part.get_filename() for part in message.iter_attachments()]
        texts = []
        if message.is_multipart():
            for part in message.walk():
                if part.get_content_type() == "text/plain":
                    texts.append(part.get_content()[:50000])
        else:
            texts.append(message.get_content()[:50000])
        return metadata, texts
    except Exception as exc:
        return {"error": str(exc)[:500]}, []


def calendar_document(path: Path) -> tuple[dict[str, Any], list[str]]:
    try:
        lines = []
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if raw.startswith((" ", "\t")) and lines:
                lines[-1] += raw[1:]
            else:
                lines.append(raw)
        events = []
        current: dict[str, str] = {}
        in_event = False
        for line in lines:
            upper = line.upper()
            if upper == "BEGIN:VEVENT":
                current = {}
                in_event = True
            elif upper == "END:VEVENT" and in_event:
                events.append(current)
                in_event = False
            elif in_event and ":" in line:
                key, value = line.split(":", 1)
                key = key.split(";", 1)[0]
                if key in {"SUMMARY", "DTSTART", "DTEND", "LOCATION", "ORGANIZER", "ATTENDEE", "DESCRIPTION", "UID"}:
                    current.setdefault(key, value)
        return {"event_count": len(events), "events": events[:200]}, [json.dumps(event, ensure_ascii=False) for event in events]
    except Exception as exc:
        return {"error": str(exc)[:500]}, []


def analyze_pe(path: Path, data: bytes) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    info: dict[str, Any] = {}
    imports: list[dict[str, Any]] = []
    if pefile is None:
        info["error"] = "pefile unavailable"
        return info, imports
    try:
        pe = pefile.PE(data=data, fast_load=False)
        info.update({
            "machine": hex(pe.FILE_HEADER.Machine),
            "bits": 64 if pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS else 32,
            "compile_timestamp": int(pe.FILE_HEADER.TimeDateStamp),
            "entrypoint": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
            "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
            "subsystem": pe.OPTIONAL_HEADER.Subsystem,
            "imphash": pe.get_imphash(),
            "sections": [{"name": section.Name.rstrip(b"\x00").decode("utf-8", "replace"), "virtual_size": int(section.Misc_VirtualSize), "raw_size": int(section.SizeOfRawData), "entropy": round(float(section.get_entropy()), 3), "characteristics": hex(section.Characteristics)} for section in pe.sections],
        })
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll = entry.dll.decode("utf-8", "replace")
                for item in entry.imports:
                    imports.append({"dll": dll, "function": item.name.decode("utf-8", "replace") if item.name else f"ordinal_{item.ordinal}", "ordinal": item.ordinal, "iat": hex(item.address)})
    except Exception as exc:
        info["error"] = str(exc)[:500]
    return info, imports

MACHO_CPU_TYPES = {0x01000007: "x86_64", 0x0100000C: "arm64", 0x00000007: "x86", 0x0000000C: "arm"}
MACHO_FILE_TYPES = {1: "object", 2: "executable", 6: "dylib", 8: "bundle", 10: "dylinker", 11: "kext_bundle"}
MACHO_DYLIB_COMMANDS = {0xC: "load_dylib", 0xD: "id_dylib", 0x18: "load_weak_dylib", 0x1F: "reexport_dylib", 0x80000018: "load_upward_dylib", 0x8000001F: "reexport_dylib"}
MACHO_FLAG_NAMES = ((0x1, "noundefs"), (0x4, "dyldlink"), (0x2000, "twolevel"), (0x100000, "binds_to_weak"), (0x200000, "pie"), (0x400000, "dead_strippable"))


def cstring(data: bytes, offset: int, limit: int = 512) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + limit))
    if end < 0:
        end = min(len(data), offset + limit)
    return data[offset:end].decode("utf-8", "replace")


def parse_macho_slice(data: bytes, base_offset: int = 0, size: int = 0) -> dict[str, Any]:
    if base_offset + 28 > len(data):
        return {"error": "truncated Mach-O header"}
    magic = data[base_offset:base_offset + 4]
    if magic in {b"\xcf\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"}:
        endian, is64 = "<", True
    elif magic in {b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"}:
        endian, is64 = "<", False
    elif magic in {b"\xfe\xed\xfa\xcf"}:
        endian, is64 = ">", True
    elif magic in {b"\xfe\xed\xfa\xce"}:
        endian, is64 = ">", False
    else:
        return {"error": "not a thin Mach-O slice"}
    header_format = endian + ("IIIIIIII" if is64 else "IIIIIII")
    try:
        header = struct.unpack_from(header_format, data, base_offset)
    except struct.error:
        return {"error": "truncated Mach-O header fields"}
    _, cpu_type, cpu_subtype, filetype, ncmds, sizeofcmds, flags = header[:7]
    pos = base_offset + (32 if is64 else 28)
    end_commands = min(len(data), pos + sizeofcmds)
    dylibs: list[dict[str, Any]] = []
    sections: list[dict[str, Any]] = []
    uuid = ""
    entry_offset = ""
    cryptid = 0
    symtab = None
    code_signature = {}
    build_version = {}
    command_kinds: dict[str, int] = {}
    for _index in range(min(ncmds, 2000)):
        if pos + 8 > end_commands:
            break
        try:
            cmd, cmdsize = struct.unpack_from(endian + "II", data, pos)
        except struct.error:
            break
        if cmdsize < 8 or pos + cmdsize > len(data) + 8:
            break
        command_kinds[hex(cmd)] = command_kinds.get(hex(cmd), 0) + 1
        if cmd in MACHO_DYLIB_COMMANDS and cmdsize >= 24:
            try:
                name_offset = struct.unpack_from(endian + "I", data, pos + 8)[0]
                name = cstring(data, pos + name_offset)
                if name and name not in [row["name"] for row in dylibs]:
                    dylibs.append({"name": name, "command": MACHO_DYLIB_COMMANDS[cmd]})
            except struct.error:
                pass
        elif cmd in {0x19, 0x1}:  # LC_SEGMENT_64 / LC_SEGMENT
            is_segment64 = cmd == 0x19
            try:
                if is_segment64:
                    seg = struct.unpack_from(endian + "16sQQQQiiII", data, pos + 8)
                    segname, _vmaddr, _vmsize, _fileoff, _filesize, _maxprot, _initprot, nsects, _segflags = seg
                    section_pos = pos + 72
                    section_size = 80
                    section_format = endian + "16s16sQQIIIIIIII"
                else:
                    seg = struct.unpack_from(endian + "16sIIIIiiII", data, pos + 8)
                    segname, _vmaddr, _vmsize, _fileoff, _filesize, _maxprot, _initprot, nsects, _segflags = seg
                    section_pos = pos + 56
                    section_size = 68
                    section_format = endian + "16s16sIIIIIIIII"
                segment_name = segname.rstrip(b"\x00").decode("utf-8", "replace")
                for section_index in range(min(nsects, 200)):
                    if section_pos + section_size > len(data):
                        break
                    values = struct.unpack_from(section_format, data, section_pos)
                    sectname = values[0].rstrip(b"\x00").decode("utf-8", "replace")
                    secseg = values[1].rstrip(b"\x00").decode("utf-8", "replace")
                    if is_segment64:
                        _addr, secsize, secoffset = values[2], values[3], values[4]
                        secflags = values[8]
                    else:
                        _addr, secsize, secoffset = values[2], values[3], values[4]
                        secflags = values[8]
                    section_bytes = data[base_offset + secoffset:base_offset + secoffset + min(secsize, 1024 * 1024)] if secoffset < len(data) else b""
                    sections.append({"segment": secseg or segment_name, "section": sectname, "offset": base_offset + secoffset, "size": int(secsize), "entropy": entropy(section_bytes), "flags": hex(secflags)})
                    section_pos += section_size
            except (struct.error, ValueError):
                pass
        elif cmd == 0x1B and cmdsize >= 24:
            uuid_bytes = data[pos + 8:pos + 24]
            uuid = uuid_bytes.hex()
        elif cmd == 0x80000028 and cmdsize >= 24:
            try:
                entry = struct.unpack_from(endian + "Q", data, pos + 8)[0]
                entry_offset = hex(entry)
            except struct.error:
                pass
        elif cmd in {0x21, 0x2C} and cmdsize >= 20:
            try:
                cryptid = struct.unpack_from(endian + "I", data, pos + 16)[0]
            except struct.error:
                pass
        elif cmd == 0x2 and cmdsize >= 24:
            try:
                symoff, nsyms, stroff, strsize = struct.unpack_from(endian + "IIII", data, pos + 8)
                symtab = (symoff, nsyms, stroff, strsize)
            except struct.error:
                pass
        elif cmd == 0x1D and cmdsize >= 16:
            try:
                sigoff, sigsize = struct.unpack_from(endian + "II", data, pos + 8)
                code_signature = {"offset": base_offset + sigoff, "size": sigsize}
            except struct.error:
                pass
        elif cmd == 0x32 and cmdsize >= 24:
            try:
                platform, minos, sdk, ntools = struct.unpack_from(endian + "IIII", data, pos + 8)
                build_version = {"platform": platform, "minos_raw": hex(minos), "sdk_raw": hex(sdk), "tool_count": ntools}
            except struct.error:
                pass
        pos += cmdsize
    undefined_symbols: list[str] = []
    if symtab:
        symoff, nsyms, stroff, strsize = symtab
        item_size = 16 if is64 else 12
        nlist_format = endian + ("IBBHQ" if is64 else "IBBHI")
        for index in range(min(nsyms, 20000)):
            item_pos = base_offset + symoff + index * item_size
            if item_pos + item_size > len(data):
                break
            try:
                values = struct.unpack_from(nlist_format, data, item_pos)
            except struct.error:
                break
            n_strx, n_type, n_sect = values[0], values[1], values[2]
            if n_strx <= 0 or n_strx >= strsize or not (n_type & 0x01) or n_sect != 0:
                continue
            name = cstring(data, base_offset + stroff + n_strx, 256).lstrip("_")
            if name and name not in undefined_symbols:
                undefined_symbols.append(name)
    section_entropy_values = [float(row.get("entropy") or 0) for row in sections if row.get("size", 0) > 1024]
    return {
        "cpu_type": MACHO_CPU_TYPES.get(cpu_type, hex(cpu_type)),
        "cpu_subtype": hex(cpu_subtype),
        "filetype": MACHO_FILE_TYPES.get(filetype, hex(filetype)),
        "bits": 64 if is64 else 32,
        "flags": [name for bit, name in MACHO_FLAG_NAMES if flags & bit],
        "ncmds": int(ncmds),
        "dylibs": dylibs,
        "dylib_names": [row["name"] for row in dylibs],
        "sections": sections[:100],
        "section_count": len(sections),
        "uuid_hex": uuid,
        "entry_offset": entry_offset,
        "encrypted_cryptid": cryptid,
        "code_signature": code_signature,
        "build_version": build_version,
        "undefined_imports": undefined_symbols[:1000],
        "undefined_import_count": len(undefined_symbols),
        "max_section_entropy": max(section_entropy_values) if section_entropy_values else 0,
        "slice_offset": base_offset,
        "slice_size": size,
    }


def analyze_macho(data: bytes) -> dict[str, Any]:
    info: dict[str, Any] = {"macho_format": "thin", "architectures": []}
    slices: list[tuple[int, int, str]] = []
    if data[:4] in {b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"} and len(data) >= 8:
        is64fat = data[:4] == b"\xca\xfe\xba\xbf"
        nfat = struct.unpack_from(">I", data, 4)[0]
        arch_size = 32 if is64fat else 20
        for index in range(min(nfat, 32)):
            pos = 8 + index * arch_size
            if pos + arch_size > len(data):
                break
            if is64fat:
                cputype, _subtype, offset, size, _align, _reserved = struct.unpack_from(">IIQQII", data, pos)
            else:
                cputype, _subtype, offset, size, _align = struct.unpack_from(">IIIII", data, pos)
            slices.append((int(offset), int(size), MACHO_CPU_TYPES.get(cputype, hex(cputype))))
        info["macho_format"] = "universal"
    else:
        slices.append((0, len(data), ""))
    for offset, size, arch in slices:
        parsed = parse_macho_slice(data, offset, size)
        if arch and not parsed.get("cpu_type"):
            parsed["cpu_type"] = arch
        if not parsed.get("error"):
            info["architectures"].append(parsed)
    info["architecture_count"] = len(info["architectures"])
    info["architecture_names"] = sorted({str(row.get("cpu_type", "")) for row in info["architectures"] if row.get("cpu_type")})
    info["universal_binary"] = len(info["architectures"]) > 1
    if info["architectures"]:
        first = info["architectures"][0]
        for key in ("filetype", "bits", "flags", "uuid_hex", "entry_offset", "encrypted_cryptid", "max_section_entropy"):
            info[key] = first.get(key, "")
        info["dylib_names"] = sorted({name for row in info["architectures"] for name in row.get("dylib_names", [])})
        info["undefined_imports"] = sorted({name for row in info["architectures"] for name in row.get("undefined_imports", [])})[:1000]
        info["undefined_import_count"] = len(info["undefined_imports"])
        info["signed"] = any((row.get("code_signature") or {}).get("size") for row in info["architectures"])
    return info


def macho_behavior_tags(strings: list[str], info: dict[str, Any]) -> list[str]:
    joined = "\n".join(strings).lower()
    tags: list[str] = []
    if info.get("universal_binary") and {"x86_64", "arm64"}.issubset(set(info.get("architecture_names", []))):
        tags.append("universal_x86_arm64_binary")
    if float(info.get("max_section_entropy") or 0) >= 7.2:
        tags.append("high_entropy_or_packed_section")
    if len(info.get("dylib_names") or []) <= 3 and int(info.get("undefined_import_count") or 0) < 80:
        tags.append("low_import_surface_possible_packed_or_statically_linked")
    if "launchdaemons" in joined or "launchagents" in joined:
        tags.append("launchd_persistence_reference")
    if any(token in joined for token in ("keychain", "bitwarden", "telegram", "filegrabber", "zsh_history", "wallets", "aws", "gcloud", "filezilla", "docker")):
        tags.append("credential_or_data_collection_reference")
    if any(token in joined for token in ("xattr -c", "com.apple.quarantine", "chmod +x")):
        tags.append("quarantine_evasion_or_dropper_execution_reference")
    if re.search(r"/api/(?:feed|bots|tasks|metrics)/", joined):
        tags.append("stealer_c2_api_path_reference")
    dylibs_joined = "\n".join(info.get("dylib_names") or []).lower()
    if "libpam" in dylibs_joined:
        tags.append("pam_linked_system_password_prompt_capability")
    if "security.framework" in dylibs_joined:
        tags.append("security_framework_keychain_access_capability")
    if re.search(r"\bchainlist\b|eth_call|/rpcs\.json|0x[0-9a-f]{40}", joined):
        tags.append("blockchain_rpc_c2_resolution_reference")
    if re.search(r"/tmp/[a-z0-9]{6,}|userinformation|keychain-db|login keychain", joined):
        tags.append("macos_stealer_staging_reference")
    return tags



def decode_printf_escapes(value: str) -> str:
    output = bytearray()
    index = 0
    while index < len(value):
        if value[index] != "\\":
            output.extend(value[index].encode("utf-8", "replace"))
            index += 1
            continue
        index += 1
        if index >= len(value):
            break
        if value[index] in "01234567":
            digits = value[index:index + 3]
            used = 0
            for char in digits:
                if char in "01234567" and used < 3:
                    used += 1
                else:
                    break
            output.append(int(digits[:used], 8) & 0xFF)
            index += used
        elif value[index] == "x" and index + 2 < len(value):
            try:
                output.append(int(value[index + 1:index + 3], 16))
                index += 3
            except ValueError:
                index += 1
        else:
            escapes = {"n": 10, "r": 13, "t": 9, "\\": 92, "'": 39, '"': 34}
            output.append(escapes.get(value[index], ord(value[index])) & 0xFF)
            index += 1
    return output.decode("utf-8", "replace")


def safe_shell_arithmetic(expression: str) -> int | None:
    try:
        tree = ast.parse(expression.strip(), mode="eval")
    except SyntaxError:
        return None
    def walk(node: ast.AST) -> int:
        if isinstance(node, ast.Expression):
            return walk(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, int):
            return int(node.value)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
            value = walk(node.operand)
            return value if isinstance(node.op, ast.UAdd) else -value
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.Mod, ast.LShift, ast.RShift, ast.BitOr, ast.BitAnd, ast.BitXor)):
            left, right = walk(node.left), walk(node.right)
            if isinstance(node.op, ast.Add): return left + right
            if isinstance(node.op, ast.Sub): return left - right
            if isinstance(node.op, ast.Mult): return left * right
            if isinstance(node.op, ast.Div): return int(left / right) if right else 0
            if isinstance(node.op, ast.Mod): return left % right if right else 0
            if isinstance(node.op, ast.LShift): return left << right
            if isinstance(node.op, ast.RShift): return left >> right
            if isinstance(node.op, ast.BitOr): return left | right
            if isinstance(node.op, ast.BitAnd): return left & right
            if isinstance(node.op, ast.BitXor): return left ^ right
        raise ValueError("unsupported arithmetic")
    try:
        return walk(tree)
    except Exception:
        return None


def parse_shell_static_variables(text: str) -> tuple[dict[str, str], dict[str, list[str]]]:
    scalars: dict[str, str] = {}
    arrays: dict[str, list[str]] = {}
    for _pass in range(5):
        changed = False
        for match in re.finditer(r"(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)=(['\"])(.*?)\2\s*$", text):
            name, _quote, value = match.groups()
            if "$" in value:
                value = substitute_shell_vars(value, scalars, arrays, substitute_arrays=False)
            if name not in scalars or scalars[name] != value:
                scalars[name] = value
                changed = True
        for match in re.finditer(r"(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)=([^\s#'\"()]+)\s*(?:#.*)?$", text):
            name, value = match.groups()
            if "$" not in value and len(value) <= 200 and name not in scalars:
                scalars[name] = value
                changed = True
        for match in re.finditer(r"(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)=\$\(printf\s+(['\"])(.*?)\2\)\s*$", text):
            name, _quote, value = match.groups()
            decoded = decode_printf_escapes(value)
            if name not in scalars or scalars[name] != decoded:
                scalars[name] = decoded
                changed = True
        for match in re.finditer(r"(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)=\$\(\((.*?)\)\)\s*(?:\s+#.*)?$", text):
            name, expression = match.groups()
            expr = expression
            expr = re.sub(r"\$\{#([A-Za-z_][A-Za-z0-9_]*)\}", lambda m: str(len(scalars.get(m.group(1), ""))), expr)
            expr = re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", lambda m: scalars.get(m.group(1) or m.group(2), "0"), expr)
            value = safe_shell_arithmetic(expr)
            if value is not None and scalars.get(name) != str(value):
                scalars[name] = str(value)
                changed = True
        for match in re.finditer(r"(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)=\(\s*((?:\s*['\"][^'\"]*['\"])+)\s*\)\s*$", text):
            name, blob = match.groups()
            values = []
            for item in re.finditer(r"['\"]([^'\"]*)['\"]", blob):
                values.append(substitute_shell_vars(item.group(1), scalars, arrays, substitute_arrays=False))
            if arrays.get(name) != values:
                arrays[name] = values
                changed = True
        if not changed:
            break
    return scalars, arrays


def substitute_shell_vars(text: str, scalars: dict[str, str], arrays: dict[str, list[str]], substitute_arrays: bool = True) -> str:
    if substitute_arrays:
        text = re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\[@\]\}", lambda m: "".join(arrays.get(m.group(1), [])), text)
    text = re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", lambda m: scalars.get(m.group(1), m.group(0)), text)
    text = re.sub(r"\$([A-Za-z_][A-Za-z0-9_]*)", lambda m: scalars.get(m.group(1), m.group(0)), text)
    return text


def static_decode_openssl_shell_payloads(text: str, output_dir: Path, relative: str) -> tuple[list[dict[str, Any]], str]:
    """Resolve simple shell variable/hex/OpenSSL pipelines without execution.

    The pattern is intentionally narrow: it only evaluates scalar assignments,
    printf escape decoding, shell arithmetic, md5 hex digests, xxd -r -p hex
    decoding, AES-CTR and gzip when every parameter is present in the script.
    """
    scalars, arrays = parse_shell_static_variables(text)
    resolved = substitute_shell_vars(text, scalars, arrays)
    # Resolve simple `var=$(printf '%s' "$number" | md5)` assignments.
    for match in list(re.finditer(r"([A-Za-z_][A-Za-z0-9_]*)=\$\(\s*printf\s+['\"]%s['\"]\s+\"?([^\"|\s]+)\"?\s*\|\s*md5\s*\)", resolved)):
        name, value = match.groups()
        scalars[name] = hashlib.md5(value.encode()).hexdigest()
    resolved = substitute_shell_vars(text, scalars, arrays)
    rows: list[dict[str, Any]] = []
    pattern = re.compile(
        r"printf\s+['\"]%s['\"]\s+\"?([0-9A-Fa-f]{128,2000000})\"?\s*\|\s*xxd\s+-r\s+-p\s*\|\s*openssl\s+enc\s+-d\s+-aes-128-ctr\s+-K\s+\"?([0-9A-Fa-f]{32})\"?\s+-iv\s+\"?([0-9A-Fa-f]{32})\"?\s*\|\s*gunzip",
        re.S,
    )
    safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", Path(relative).name)[:100] or "script"
    for index, match in enumerate(pattern.finditer(resolved)):
        hex_text, key_hex, iv_hex = match.groups()
        try:
            ciphertext = bytes.fromhex(hex_text)
            compressed = aes_ctr_decrypt(ciphertext, bytes.fromhex(key_hex), bytes.fromhex(iv_hex))
            decoded = gzip.decompress(compressed)
        except Exception as exc:
            rows.append({"kind": "shell_static_decode_error", "path": relative, "error": str(exc)[:300], "transform": "shell-vars/xxd-reverse/aes-128-ctr/gunzip"})
            continue
        digest = hashlib.sha256(decoded).hexdigest()
        export = output_dir / f"shell_decoded_{safe_name}_{index}_{digest[:12]}.zsh"
        export.write_bytes(decoded)
        key_export = output_dir / f"CONTROLLED_KEY_shell_decoded_{safe_name}_{index}_{digest[:12]}.txt"
        key_export.write_text("Controlled malware-analysis key material. Do not redistribute outside the case.\n" + key_hex + "\n", encoding="utf-8")
        key_export.chmod(0o600)
        rows.append({
            "kind": "shell_static_decoded_payload",
            "path": relative,
            "transform": "shell-var-resolution/shell-arithmetic/md5-key/xxd-reverse/aes-128-ctr/gunzip",
            "ciphertext_bytes": len(ciphertext),
            "decoded_bytes": len(decoded),
            "decoded_sha256": digest,
            "key_sha256": hashlib.sha256(bytes.fromhex(key_hex)).hexdigest(),
            "iv_hex": iv_hex,
            "export_path": str(export),
            "export_file": export.name,
            "key_export_path": str(key_export),
            "key_export_file": key_export.name,
            "decoded_preview": decoded[:2500].decode("utf-8", "replace"),
            "manual_next_step": "Payload was decoded statically without eval or shell execution. Review the exported script in a text editor/disassembler; do not execute it. Original ciphertext bytes are recoverable from the source script using the recorded transform chain.",
        })
    heredoc_pattern = re.compile(
        r"(?ms)([A-Za-z_][A-Za-z0-9_]*)=\$\(\s*base64\s+(?:-D|-d|--decode)\s+<<['\"]([^'\"]+)['\"]\s*\|\s*(?:gunzip|gzip\s+-d)\s*\n(.*?)\n\2\s*\n\s*\)"
    )
    for heredoc_index, match in enumerate(heredoc_pattern.finditer(text), 1):
        variable, _tag, encoded = match.groups()
        try:
            compact = re.sub(r"\s+", "", encoded)
            compressed = base64.b64decode(compact, validate=True)
            if len(compressed) > 50 * 1024 * 1024:
                raise ValueError("compressed heredoc payload too large")
            decoded = gzip.decompress(compressed)
            if len(decoded) > 100 * 1024 * 1024:
                raise ValueError("decoded heredoc payload too large")
        except Exception as exc:
            rows.append({"kind": "shell_static_decode_error", "path": relative, "error": str(exc)[:300], "transform": "heredoc-base64/gunzip/command-substitution"})
            continue
        digest = hashlib.sha256(decoded).hexdigest()
        scriptish = decoded.startswith((b"#!", b"try", b"on ", b"property")) or b"do shell script" in decoded[:4096] or b"curl " in decoded[:4096] or b"osascript" in decoded[:4096]
        extension = ".zsh" if scriptish else ".bin"
        export = output_dir / f"shell_decoded_{safe_name}_heredoc{heredoc_index}_{digest[:12]}{extension}"
        export.write_bytes(decoded)
        rows.append({
            "kind": "shell_static_decoded_payload",
            "path": relative,
            "transform": "heredoc-base64/gunzip/command-substitution",
            "shell_variable": variable,
            "encoded_bytes": len(compact),
            "compressed_bytes": len(compressed),
            "decoded_bytes": len(decoded),
            "decoded_sha256": digest,
            "export_path": str(export),
            "export_file": export.name,
            "decoded_preview": decoded[:2500].decode("utf-8", "replace"),
            "manual_next_step": "Heredoc base64+gzip payload was decoded statically without eval or shell execution. Review the exported script/payload offline; do not run osascript, zsh, curl or embedded shell commands. The transform chain exactly preserves how the original loader concealed this stage.",
        })
    return rows, resolved


def aes_ctr_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        cipher = Cipher(algorithms.AES(key), modes.CTR(iv))
        decryptor = cipher.decryptor()
        return decryptor.update(data) + decryptor.finalize()
    except ImportError as exc:
        raise RuntimeError("cryptography unavailable") from exc

def analyze_cmd_variable_splicing(path: Path, data: bytes, relative: str) -> list[dict[str, Any]]:
    """Statically reconstruct cmd.exe delayed-expansion variable splicing.

    Guildma/Astaroth-style LNK droppers fragment commands into single or few
    character `set _x=` pieces and reassemble them with `!_x!` references so
    that plain string scans miss URLs and commands. The expansion logic is
    deterministic string substitution, so it is safe to evaluate statically
    without executing anything: collect set-assignments in order, expand
    nested references iteratively, then substitute references in the final
    command tail.
    """
    if len(data) > 2 * 1024 * 1024:
        return []
    texts = [data.decode("latin-1", "replace")]
    if b"s\x00e\x00t\x00" in data[:200000] or b"\x00" in data[:200]:
        texts.append(data.decode("utf-16-le", "replace"))
    rows: list[dict[str, Any]] = []
    # find cmd-splicing regions: at least 4 set assignments using short var names
    # plus delayed-expansion references, inside a bounded window
    for text in texts:
      for match in re.finditer(r"((?:\(?\s*set\s+[A-Za-z_]\w*=[^&\r\n)]{1,40}&){3,}[^\r\n]{0,1500})", text, re.IGNORECASE):
        region = match.group(1)
        if "!" not in region:
            continue
        assignments: dict[str, str] = {}
        order: list[str] = []
        for set_match in re.finditer(r"set\s+([A-Za-z_]\w*)=([^&\s)]{0,40})", region, re.IGNORECASE):
            name, value = set_match.group(1), set_match.group(2)
            assignments[name] = value
            order.append(name)
        if len(assignments) < 4:
            continue

        def expand(value: str, depth: int = 0) -> str:
            if depth > 6:
                return value

            def replace_ref(ref_match: re.Match[str]) -> str:
                return assignments.get(ref_match.group(1), "")

            expanded = re.sub(r"!([A-Za-z_]\w*)!", replace_ref, value)
            if "!" in expanded and expanded != value:
                return expand(expanded, depth + 1)
            return expanded

        variables = {name: expand(value) for name, value in assignments.items()}
        # reconstruct the command tail: substitute every !var! reference in the region
        reconstructed = expand(region)
        reconstructed = re.sub(r"\(\s*set\s+[A-Za-z_]\w*=[^&)]*&?\s*\)", " ", reconstructed)
        reconstructed = re.sub(r"\s+", " ", reconstructed).strip()
        urls = sorted(set(re.findall(r"https?://[^\s\"'<>)]+", reconstructed, re.IGNORECASE)))
        # also catch scheme-split urls: scheme variable then literal ://
        if not urls:
            scheme_join = re.sub(r"(https?)::?//", r"\1://", reconstructed)
            urls = sorted(set(re.findall(r"https?://[^\s\"'<>)]+", scheme_join, re.IGNORECASE)))
        interesting_vars = {name: val for name, val in variables.items() if len(val) >= 3}
        rows.append({
            "path": relative,
            "kind": "cmd_variable_splicing_decode",
            "offset": match.start(),
            "variable_count": len(assignments),
            "variable_map": interesting_vars,
            "reconstructed_command": reconstructed[:2000],
            "urls": urls[:10],
            "severity": "high" if urls else "medium",
            "manual_next_step": "Static reconstruction of delayed-expansion splicing. Verify the reconstructed command against %variable% for-loop substrings manually; cmd substring syntax (%G:~x,y%) is not fully evaluated here. URLs are the highest-value pivot.",
        })
        if len(rows) >= 5:
            break
    return rows



def analyze_html_injection(path: Path, data: bytes, relative: str) -> list[dict[str, Any]]:
    """Detect hidden iframe injection and exploit-kit configuration in HTML.

    Exploit-kit chains typically start with a page injecting an off-screen
    iframe to the kit landing page. Zero-size, off-screen or visibility-hidden
    iframes pointing at external origins are high-fidelity injection evidence.
    Static analysis only; nothing is rendered or executed.
    """
    suffix = path.suffix.lower()
    sample = data[:200000]
    looks_html = suffix in {".html", ".htm"} or b"<html" in sample[:2000].lower() or b"<iframe" in sample.lower()
    if not looks_html or len(data) > 5 * 1024 * 1024:
        return []
    text = data.decode("utf-8", "replace")
    q = chr(34) + chr(39)
    rows: list[dict[str, Any]] = []
    iframes: list[dict[str, Any]] = []
    attr_re = lambda name, attrs: (re.search(name + r'\s*=\s*[' + chr(34) + chr(39) + r']\s*([^'+chr(34)+chr(39)+r']+)', attrs, re.IGNORECASE))
    for match in re.finditer(r'<iframe\b([^>]*)>', text, re.IGNORECASE):
        attrs = match.group(1)
        src_m = attr_re("src", attrs)
        style_m = attr_re("style", attrs)
        style = style_m.group(1) if style_m else ""
        hidden: list[str] = []
        lowered = (attrs + " " + style).lower()
        squash = lowered.replace(" ", "")
        if re.search(r'(?:left|top)\s*:\s*-\d+', lowered):
            hidden.append("off_screen_position")
        if re.search(r'(?:width|height)\s*[=:]\s*\D?0', lowered):
            hidden.append("zero_size")
        if "display:none" in squash:
            hidden.append("display_none")
        if "visibility:hidden" in squash:
            hidden.append("visibility_hidden")
        if re.search(r'opacity\s*:\s*0(?:\.0+)?[;$]', lowered):
            hidden.append("zero_opacity")
        iframes.append({"src": src_m.group(1) if src_m else "", "hidden_signals": hidden})
    dynamic: list[dict[str, Any]] = []
    for block in re.finditer(r"createElement\(\s*[\"\x27]iframe[\"\x27]\s*\)(.{0,900})", text, re.IGNORECASE | re.DOTALL):
        chunk = block.group(1)
        src_m = re.search(r'\.src\s*=\s*["\x27]([^"\x27]+)', chunk)
        dyn: list[str] = []
        if re.search(r'(?:left|top)\s*:\s*-\d+', chunk):
            dyn.append("off_screen_position")
        if re.search(r'(?:width|height)\s*[=:]\s*\D?0', chunk):
            dyn.append("zero_size")
        if src_m or dyn:
            dynamic.append({"src": src_m.group(1) if src_m else "", "hidden_signals": dyn})
    exfil_markers = [m for m in ("__LAB_EXFIL_DOMAIN__", "LDY_CONFIG", "exfilDomain", "exfil_domain") if m in text]
    config_refs = sorted(set(re.findall(r'<script[^>]+src\s*=\s*["\x27]([^"\x27]*(?:config|payload|stage|vdm)[^"\x27]*)["\x27]', text, re.IGNORECASE)))[:10]
    suspicious = [f for f in iframes + dynamic if f["hidden_signals"]]
    if not suspicious and not exfil_markers:
        return []
    rows.append({
        "path": relative,
        "kind": "html_injection_analysis",
        "hidden_iframes": suspicious[:10],
        "hidden_iframe_count": len(suspicious),
        "total_iframes": len(iframes) + len(dynamic),
        "iframe_srcs": sorted({f["src"] for f in iframes + dynamic if f.get("src")})[:10],
        "exfil_config_markers": exfil_markers,
        "config_script_refs": config_refs,
        "severity": "high" if suspicious else "medium",
        "manual_next_step": "Hidden iframes pointing off-origin are exploit-kit or malvertising injection evidence. Follow the iframe src chain, retrieve referenced config scripts and treat exfil-domain markers as direct C2 pivots. Pages are never rendered; verify dynamically only in a sandbox.",
    })
    return rows


def decode_applescript_charid_arrays(text: str) -> list[dict[str, Any]]:
    """Decode AppleScript character-id arithmetic integer arrays.

    Mac stealers encode embedded shell commands as comma-separated integer
    lists and decode them at runtime with `character id ((c as integer) + N)`.
    The transformation is addition modulo-free over ASCII, so static decoding
    is deterministic: apply the same +N the script declares, or brute force
    small shifts when the script text is unavailable. Never executed.
    """
    rows: list[dict[str, Any]] = []
    declared_shift = 0
    shift_match = re.search(r"character\s+id\s*\(\s*\(?\s*c\s+as\s+integer\s*\)?\s*([+-])\s*(\d+)", text, re.IGNORECASE)
    if shift_match:
        sign = 1 if shift_match.group(1) == "+" else -1
        declared_shift = sign * int(shift_match.group(2))
    arrays_seen: set[str] = set()
    for array_match in re.finditer(r"\{(\s*\d{1,3}\s*(?:,\s*\d{1,3}\s*){10,})\}", text):
        body = array_match.group(1)
        key = body[:80]
        if key in arrays_seen:
            continue
        arrays_seen.add(key)
        try:
            numbers = [int(part.strip()) for part in body.split(",") if part.strip()]
        except ValueError:
            continue
        if len(numbers) < 11 or any(n > 200 for n in numbers):
            continue
        candidates: list[tuple[int, bytes, float]] = []
        shifts = [declared_shift] if declared_shift else []
        shifts.extend(shift for shift in range(-16, 17) if shift not in shifts)
        for shift in shifts:
            decoded = bytes(((n + shift) % 256) for n in numbers)
            printable = sum(1 for byte in decoded if 32 <= byte < 127 or byte in (9, 10, 13)) / len(decoded)
            candidates.append((shift, decoded, printable))
        candidates.sort(key=lambda item: -item[2])
        best_shift, best, best_ratio = candidates[0]
        if best_ratio < 0.85:
            continue
        rows.append({
            "array_offset": array_match.start(),
            "array_length": len(numbers),
            "declared_shift": declared_shift,
            "applied_shift": best_shift,
            "shift_matches_script": best_shift == declared_shift if declared_shift else None,
            "printable_ratio": round(best_ratio, 3),
            "decoded_preview": best[:300].decode("utf-8", "replace"),
            "decoded_text": best.decode("utf-8", "replace"),
        })
    return rows


def analyze_applescript_charid_layers(path: Path, data: bytes, relative: str, output_dir: Path) -> list[dict[str, Any]]:
    """Recursively peel base64/osascript layers and decode character-id arrays.

    The Essential macOS stealer chain nests layers: the initial base64 decodes
    to AppleScript whose arrays build a plist containing another base64
    osascript payload, which itself carries further arrays with the curl and
    blockchain-RPC bootstrap logic. Decoding is deterministic substitution, so
    recursion is safe and never executes anything. Every layer is exported.
    """
    if len(data) > 3 * 1024 * 1024:
        return []
    text = data.decode("utf-8", "replace")
    handoff_dir = output_dir / "applescript_decode_handoff"
    queue: list[tuple[str, str]] = [("raw", text)]
    seen_texts: set[int] = set()
    all_arrays: list[dict[str, Any]] = []
    layer_summaries: list[dict[str, Any]] = []
    all_urls: list[str] = []
    depth = 0
    exported_files: list[str] = []
    while queue and depth < 5:
        depth += 1
        next_queue: list[tuple[str, str]] = []
        for layer_name, layer_text in queue:
            text_hash = hash(layer_text[:5000])
            if text_hash in seen_texts:
                continue
            seen_texts.add(text_hash)
            array_rows = decode_applescript_charid_arrays(layer_text)
            decoded_fragments: list[str] = []
            for item in array_rows:
                item["layer"] = layer_name
                all_arrays.append(item)
                decoded_fragments.append(item["decoded_text"])
                all_urls.extend(re.findall(r"https?://[^\s\"\'<>)\']+", item["decoded_text"]))
            if array_rows:
                layer_summaries.append({"layer": layer_name, "array_count": len(array_rows), "total_decoded_chars": sum(len(f) for f in decoded_fragments)})
                handoff_dir.mkdir(parents=True, exist_ok=True)
                safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", Path(relative).name + "." + layer_name.replace("@", "_"))
                export = handoff_dir / (safe[:150] + ".decoded.txt")
                export.write_text("\n".join(decoded_fragments), encoding="utf-8")
                exported_files.append(str(export))
            # scan this layer's decoded fragments AND the layer text itself for nested base64 payloads
            for nested_source in decoded_fragments + [layer_text]:
                for blob_match in re.finditer(r"[A-Za-z0-9+/\n\r]{200,}={0,2}", nested_source):
                    blob = re.sub(r"\s+", "", blob_match.group(0))
                    if len(blob) < 200 or len(blob) % 4:
                        continue
                    try:
                        decoded = base64.b64decode(blob, validate=True)
                    except Exception:
                        continue
                    decoded_text = decoded.decode("utf-8", "replace")
                    lowered = decoded_text.lower()
                    if any(marker in lowered for marker in ("character id", "do shell script", "on b(", "repeat with", "osascript")):
                        next_queue.append((layer_name + "/b64nested", decoded_text))
                    elif re.search(r"\{\s*\d{1,3}\s*(?:,\s*\d{1,3}\s*){10,}\}", decoded_text):
                        next_queue.append((layer_name + "/b64arrays", decoded_text))
        queue = next_queue
    if not all_arrays:
        return []
    key_strings: list[str] = []
    interesting = re.compile(r"(https?://[^\s\"\'<>)\']+|0x[0-9a-fA-F]{40}|eth_call|chainlist|LaunchAgents/[^\s\"\']+|com\.[A-Za-z0-9_.-]{6,}|/tmp/[A-Za-z0-9_./-]{4,}|curl [^\n\"\']{0,120})")
    for item in all_arrays:
        key_strings.extend(interesting.findall(item["decoded_text"])[:30])
    return [{
        "path": relative,
        "kind": "applescript_charid_decode",
        "layer_count": len(layer_summaries),
        "layers": layer_summaries,
        "array_count": len(all_arrays),
        "arrays": all_arrays[:30],
        "combined_urls": sorted(set(all_urls))[:30],
        "key_strings": sorted(set(key_strings))[:80],
        "decoded_exports": exported_files,
        "recursion_depth_reached": depth,
        "severity": "high",
        "manual_next_step": "Every decoded layer is exported in applescript_decode_handoff/. Read layers in order: early layers establish persistence (LaunchAgents plist), nested base64 layers carry the payload logic (curl exfil, blockchain-RPC bootstrap, osascript re-entry). key_strings extracts URLs, contract addresses, plist labels and staging paths directly.",
    }]


ABUSED_TOOLING_SIGNATURES: tuple[tuple[str, str, str], ...] = (
    ("wppconnect-team/wa-js", "wppconnect_whatsapp_automation", "WhatsApp Web automation library; malware uses it for WhatsApp spam propagation and session hijacking"),
    ("wppconnect", "wppconnect_whatsapp_automation", "WhatsApp Web automation; abuse indicates WhatsApp propagation module"),
    ("puppeteer", "puppeteer_browser_automation", "headless Chrome automation; abuse indicates UI redress/credential theft automation"),
    ("playwright", "playwright_browser_automation", "browser automation framework; abuse indicates UI automation"),
)
ABUSED_DRIVER_NAMES = {"msedgedriver.exe", "chromedriver.exe", "geckodriver.exe"}


def analyze_abused_legitimate_tooling(path: Path, data: bytes, relative: str) -> list[dict[str, Any]]:
    """Identify legitimate automation libraries abused inside malware toolsets.

    Guildma/Astaroth bundles wppconnect wa.js for WhatsApp spam plus a WebDriver
    binary for browser UI automation. The library itself is legitimate; the
    signal is its presence inside an intrusion toolset. Filename- and
    banner-based identification only.
    """
    rows: list[dict[str, Any]] = []
    name_lowered = Path(relative).name.lower()
    user_writable = any(token in relative.lower() for token in ("users", "appdata", "temp", "tmp", "public", "documents", "downloads", ".cache"))
    if name_lowered in ABUSED_DRIVER_NAMES and user_writable:
        rows.append({
            "path": relative,
            "kind": "abused_legitimate_tooling",
            "tool": "webdriver_browser_automation",
            "evidence": "webdriver binary in user-writable location",
            "severity": "medium",
            "manual_next_step": "WebDriver binaries outside browser installation directories enable malware-driven browser UI automation (form filling, session riding). Correlate with parent-process and automation-script evidence.",
        })
    sample = data[:8192].decode("utf-8", "replace") if len(data) < 30 * 1024 * 1024 else ""
    if sample and path.suffix.lower() in {".js", ".txt", ""} or name_lowered.endswith(".js"):
        for marker, tool, description in ABUSED_TOOLING_SIGNATURES:
            if marker in sample:
                rows.append({
                    "path": relative,
                    "kind": "abused_legitimate_tooling",
                    "tool": tool,
                    "evidence": f"library banner {marker} present",
                    "description": description,
                    "severity": "medium",
                    "manual_next_step": "Legitimate library inside an intrusion toolset. Identify which victim-facing feature it automates (messaging spam, browser sessions) and extract configuration/endpoints the malware passes to it.",
                })
                break
    return rows


def analyze_encoded_payload_containers(path: Path, data: bytes, relative: str, output_dir: Path) -> list[dict[str, Any]]:
    """Extract payloads carried as reversed-base64 text or image-appended base64.

    Loader chains hide .NET executables as reversed base64 blobs (padding ==
    at the start of the blob) and append base64 to otherwise valid images with
    end markers like -BaseEnd. Both transforms are deterministic offline
    decoding - no execution. When the decoded payload is itself a .NET PE,
    XWorm-style config extraction runs inline so keys reach the controlled
    vault in the same job.
    """
    if len(data) > 30 * 1024 * 1024:
        return []
    rows: list[dict[str, Any]] = []
    handoff_dir = output_dir / "encoded_payload_handoff"
    name_safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", Path(relative).name)[:80]

    def export_payload(payload: bytes, transform: str, offset: int, source_note: str) -> dict[str, Any] | None:
        magic = payload[:4]
        kind = ""
        if magic.startswith(b"MZ"):
            kind = "pe"
        elif magic.startswith(b"\x7fELF"):
            kind = "elf"
        elif magic.startswith((b"PK\x03\x04",)):
            kind = "zip"
        elif magic.startswith(bytes([0xCA, 0xFE, 0xBA, 0xBE])) or magic.startswith(bytes([0xFE, 0xED, 0xFA])):
            kind = "macho"
        if not kind:
            return None
        handoff_dir.mkdir(parents=True, exist_ok=True)
        export = handoff_dir / f"{name_safe}.{transform.replace('/', '_')}.bin"
        export.write_bytes(payload)
        row: dict[str, Any] = {
            "path": relative,
            "kind": "encoded_payload_container",
            "transform": transform,
            "payload_kind": kind,
            "payload_size": len(payload),
            "payload_sha256": hashlib.sha256(payload).hexdigest(),
            "payload_offset": offset,
            "payload_export": str(export),
            "source_note": source_note,
            "severity": "high",
            "manual_next_step": "Decoded payload exported with exact transform chain. It was NOT present as a plain file on disk - host-side forensic timelines should reference the container file. Feed the export into PE/.NET analysis for config extraction.",
        }
        # inline .NET XWorm config extraction so keys land in the same job vault
        if kind == "pe" and b"BSJB" in payload[:1024 * 1024]:
            try:
                config_row, _key = analyze_xworm_dotnet_config(payload, f"{relative}@{transform}", output_dir)
                if config_row:
                    row["embedded_dotnet_config"] = {k: v for k, v in config_row.items() if k in {"mutex", "config_keys", "c2_hosts", "key_recovered"}}
                    row["dotnet_config_extracted"] = True
            except Exception:
                pass
        return row

    # 1) reversed-base64 text blobs: padding at the start is the tell
    try:
        text = data.decode("utf-8-sig", "replace")
    except Exception:
        text = ""
    if text:
        stripped = text.strip()
        if re.match(r"^={0,2}[A-Za-z0-9+/\s]{200,}$", stripped) and stripped.startswith("="):
            blob = re.sub(r"\s+", "", stripped)
            reversed_blob = blob[::-1]
            pad = len(reversed_blob) % 4
            if pad:
                reversed_blob += "=" * (4 - pad)
            try:
                decoded = base64.b64decode(reversed_blob)
                row = export_payload(decoded, "reversed-base64", 0, "base64 blob with leading padding - reversed then decoded")
                if row:
                    rows.append(row)
            except Exception:
                pass
        # forward base64 blobs in text files (large, standalone)
        elif re.fullmatch(r"[A-Za-z0-9+/\s]{4000,}={0,2}", stripped) and path.suffix.lower() in {".txt", ".b64", ".dat"}:
            blob = re.sub(r"\s+", "", stripped)
            try:
                decoded = base64.b64decode(blob + "=" * ((4 - len(blob) % 4) % 4))
                row = export_payload(decoded, "base64-text-blob", 0, "standalone base64 text blob")
                if row:
                    rows.append(row)
            except Exception:
                pass

    # 2) image-appended base64 payloads
    image_magics = (b"\xff\xd8\xff", b"\x89PNG", b"GIF8", b"BM")
    if data[:3] in image_magics or data[:4] in image_magics or data[:2] == b"BM":
        # scan last 30% for long base64 runs optionally terminated by markers
        tail_start = len(data) - max(len(data) // 3, 200000)
        tail = data[min(tail_start, len(data) - 1000):]
        for match in re.finditer(rb"[A-Za-z0-9+/]{400,}={0,2}(?:\s*[-_]?[Bb]ase[Ee]nd)?", tail):
            blob = match.group(0)
            blob = re.sub(rb"[-_]?[Bb]ase[Ee]nd$", b"", blob)
            try:
                decoded = base64.b64decode(blob + b"=" * ((4 - len(blob) % 4) % 4))
            except Exception:
                continue
            row = export_payload(decoded, "image-appended-base64", tail_start + match.start(), "base64 payload appended after image data")
            if row:
                rows.append(row)
                break
    return rows


def analyze_meshagent_config(path: Path, data: bytes, relative: str) -> list[dict[str, Any]]:
    """Parse MeshCentral MeshAgent .msh configuration files.

    MeshAgent persists its server configuration in a plaintext key=value .msh
    file next to the agent binary. MeshServer is the exact C2 websocket URL;
    MeshID/ServerID identify the tenant group and server instance and are
    high-value pivots. MeshAgent is legitimate RMM software, so rows are
    infrastructure evidence rather than maliciousness verdicts.
    """
    if path.suffix.lower() != ".msh" or len(data) > 1024 * 1024:
        return []
    text = data.decode("utf-8", "replace")
    if "MeshServer=" not in text and "MeshID=" not in text:
        return []
    config: dict[str, str] = {}
    for line in text.splitlines()[:200]:
        if "=" not in line or line.startswith("translation="):
            continue
        key, _, value = line.strip().partition("=")
        if key and re.fullmatch(r"[A-Za-z0-9_]+", key):
            config[key] = value.strip()
    mesh_server = config.get("MeshServer", "")
    return [{
        "path": relative,
        "kind": "meshagent_config",
        "mesh_server": mesh_server,
        "mesh_id": config.get("MeshID", ""),
        "server_id": config.get("ServerID", ""),
        "mesh_name": config.get("MeshName", ""),
        "config_keys": sorted(config),
        "severity": "high" if mesh_server else "medium",
        "answer_candidate": mesh_server,
        "manual_next_step": "MeshServer is the exact agent C2 websocket endpoint. MeshID/ServerID pivot into MeshCentral server-side device group records if server access is ever obtained. Verify against authorized RMM inventory; unsolicited MeshAgent presence is a common intrusion channel.",
    }]


def analyze_dll_sideloading_directories(targets: list[dict[str, str]]) -> list[dict[str, Any]]:
    """Flag user-writable directories mixing executables with DLLs.

    DLL side-loading chains drop a legitimate signed EXE plus a malicious DLL
    using the import name the EXE searches for, typically in Documents/Temp/
    AppData/Downloads/Public. Directory-level co-occurrence is a lead for
    manual import-name verification, not proof of side-loading.
    """
    user_writable = ("documents", "downloads", "desktop", "appdata", "temp", "tmp", "public", "users-")
    dirs: dict[str, dict[str, list[str]]] = defaultdict(lambda: {"exe": [], "dll": [], "other": []})
    for item in targets:
        relative = item["relative"]
        parent = str(Path(relative).parent)
        lowered = relative.lower()
        if lowered.endswith((".exe", ".exe.bin")):
            dirs[parent]["exe"].append(relative)
        elif lowered.endswith((".dll", ".dll.bin")) or ".dll" in Path(relative).name.lower():
            dirs[parent]["dll"].append(relative)
    rows: list[dict[str, Any]] = []
    for parent, slot in sorted(dirs.items()):
        if not slot["exe"] or not slot["dll"]:
            continue
        if not any(token in parent.lower() for token in user_writable):
            continue
        dlls = sorted(slot["dll"])
        rows.append({
            "kind": "dll_sideloading_directory_candidate",
            "directory": parent,
            "executables": sorted(slot["exe"]),
            "dlls": dlls[:30],
            "dll_count": len(dlls),
            "severity": "medium",
            "manual_next_step": "Side-loading verification is manual: dump the EXE import table (reverse_imports.jsonl) and check whether any same-directory DLL name matches an imported DLL. System DLL names (msvcp/ucrtbase/vcruntime/concrt/mfc) co-located with the EXE are normal for portable apps; non-system or oddly named DLLs matching imports are the side-loading candidates.",
        })
    return rows


def analyze_launchd_plist_persistence(path: Path, data: bytes, relative: str) -> list[dict[str, Any]]:

    """Structural analysis of launchd plist persistence.

    Detects Apple-masquerade labels pointing at non-system executables,
    interpreter-launched hidden scripts, root daemons executing user-writable
    paths, /tmp execution and RunAtLoad+KeepAlive respawn loops. Evidence is
    behavioral; a label matching com.apple.* is proof of masquerade only when
    the target path is outside Apple's system locations.
    """
    suffix = path.suffix.lower()
    looks_plist = suffix in {".plist"} or data.lstrip()[:200].lstrip().startswith((b"<?xml", b"bplist00"))
    if not looks_plist:
        return []
    try:
        import plistlib
        plist = plistlib.loads(data)
    except Exception:
        # Many public samples ship plists renamed to .txt; retry after stripping
        try:
            import plistlib
            plist = plistlib.loads(data.strip())
        except Exception:
            return []
    if not isinstance(plist, dict) or not (plist.get("Label") or plist.get("ProgramArguments") or plist.get("Program")):
        return []
    label = str(plist.get("Label") or "")
    program = str(plist.get("Program") or "")
    args = [str(a) for a in (plist.get("ProgramArguments") or [])]
    run_at_load = bool(plist.get("RunAtLoad"))
    keepalive = bool(plist.get("KeepAlive"))
    targets: list[str] = []
    if program:
        targets.append(program)
    arg_targets = [a for a in args if a.startswith("/")]
    if args and re.search(r"/(ba|z)?sh$|/(python|python3|ruby|perl|osascript|php|node)$", args[0]):
        # interpreter in argv[0]: the script payload is a later argument
        targets.extend(arg_targets[1:])
    else:
        # direct execution: argv[0] itself is the executable
        targets.extend(arg_targets)
    seen_targets: set[str] = set()
    targets = [t for t in targets if not (t in seen_targets or seen_targets.add(t))]
    interpreter = ""
    if args and re.search(r"/(ba|z)?sh$|/(python|python3|ruby|perl|osascript|php|node)$", args[0]):
        interpreter = args[0]
    system_prefixes = ("/System/", "/usr/libexec/", "/usr/sbin/", "/usr/bin/", "/bin/", "/sbin/")
    label_lowered = label.lower()
    apple_masquerade = bool(label_lowered.startswith("com.apple.") and targets and not any(t.startswith(system_prefixes) for t in targets))
    case_evasion_label = bool(label.startswith("com.") and not label.startswith("com.apple.") and label_lowered.startswith("com.apple."))
    label_tail = label.rsplit(".", 1)[-1] if "." in label else ""
    vowels = sum(1 for c in label_tail.lower() if c in "aeiou")
    random_looking_label = bool(len(label_tail) >= 10 and label_tail.isalpha() and vowels / max(len(label_tail), 1) < 0.3)
    hidden_targets = [t for t in targets if any(part.startswith(".") for part in t.split("/") if part)]
    tmp_targets = [t for t in targets if t.startswith(("/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp"))]
    user_targets = [t for t in targets if t.startswith(("/Users/", "/home/"))]
    plist_path_hint = relative.lower()
    is_daemon_context = "launchdaemons" in plist_path_hint or "launchd" in plist_path_hint
    cache_targets = [t for t in targets if "/library/caches/" in t.lower()]
    null_redirect = str(plist.get("StandardOutPath") or "") == "/dev/null" and str(plist.get("StandardErrorPath") or "") == "/dev/null"
    suspicious_args = [a for a in args if re.search(r"remote-desktop|remotedesktop|screenshar|keylogg|webcam|microphone", a, re.I)]
    findings: list[str] = []
    score = 0
    if apple_masquerade:
        findings.append(f"apple_masquerade_label:{label}")
        score += 4
    if case_evasion_label:
        findings.append(f"case_evasion_apple_label:{label}")
        score += 4
    if random_looking_label:
        findings.append(f"random_looking_label:{label_tail}")
        score += 1
    if hidden_targets:
        findings.append("hidden_dotfile_execution:" + ",".join(hidden_targets[:3]))
        score += 3
    if cache_targets:
        findings.append("cache_directory_execution:" + ",".join(cache_targets[:3]))
        score += 2
    if interpreter and len(args) > 1:
        findings.append(f"interpreter_execution:{interpreter}")
        score += 2
    if user_targets:
        findings.append("user_writable_path_execution:" + ",".join(user_targets[:3]))
        score += 3 if is_daemon_context else 1
    if tmp_targets:
        findings.append("tmp_path_execution:" + ",".join(tmp_targets[:3]))
        score += 2
    if run_at_load and keepalive:
        findings.append("runatload_keepalive_respawn_persistence")
        score += 1
    if null_redirect:
        findings.append("stdout_stderr_devnull_suppression")
        score += 1
    if suspicious_args:
        findings.append("intrusive_capability_arguments:" + ",".join(suspicious_args[:4]))
        score += 2
    if not findings:
        score = 1
        findings.append("launchd_item_no_suspicious_traits")
    severity = "critical" if apple_masquerade and (hidden_targets or interpreter or score >= 8) else ("high" if score >= 5 else ("medium" if score >= 3 else "low"))
    row = {
        "path": relative,
        "kind": "launchd_plist_persistence",
        "label": label,
        "program": program,
        "program_arguments": args[:12],
        "run_at_load": run_at_load,
        "keepalive": keepalive,
        "interpreter": interpreter,
        "execution_targets": targets[:8],
        "apple_masquerade_label": apple_masquerade,
        "hidden_path_execution": bool(hidden_targets),
        "cache_path_execution": bool(cache_targets),
        "tmp_path_execution": bool(tmp_targets),
        "user_path_execution": bool(user_targets),
        "devnull_output_suppression": null_redirect,
        "intrusive_capability_arguments": suspicious_args[:6],
        "daemon_context_hint": is_daemon_context,
        "findings": findings,
        "behavioral_score": score,
        "severity": severity,
        "sha256": hashlib.sha256(data).hexdigest(),
        "manual_next_step": "Verify whether the execution targets exist in the evidence set and analyze them (scripts: static decode; Mach-O: slice/import/entropy analysis). An Apple-prefixed label with non-system target paths is strong masquerade evidence; preserve the plist bytes and plist hash for timeline correlation.",
    }
    return [row]


def analyze_shell_script_behavior(path: Path, data: bytes, relative: str) -> list[dict[str, Any]]:
    suffix = path.suffix.lower()
    if suffix not in {".sh", ".zsh", ".txt", ".command", ".plist"} and not data[:2] == b"#!":
        return []
    try:
        text = data.decode("utf-8", "replace")
    except Exception:
        return []
    if len(text.strip()) < 20:
        return []
    shell_markers = ("curl", "wget", "xattr", "chmod", "osascript", "zsh", "bash", "sh ", "launchctl", "base64", "/tmp/", "LaunchDaemon", "LaunchAgent")
    if not any(marker in text for marker in shell_markers):
        return []
    shell_scalars, shell_arrays = parse_shell_static_variables(text)
    resolved_text = substitute_shell_vars(text, shell_scalars, shell_arrays)
    analysis_text = text + "\n" + resolved_text
    decoded_base64_values: list[dict[str, str]] = []
    inline_patterns = [
        re.compile(r"(?im)^\s*set\s+([A-Za-z_][A-Za-z0-9_]*)\s+to\s+do\s+shell\s+script\s+[\"\']echo\s+['\"]?([A-Za-z0-9+/=]{16,20000})['\"]?\s*\|\s*base64\s+(?:-d|-D|--decode)[\"\']"),
        re.compile(r"(?im)([A-Za-z_][A-Za-z0-9_]*)=\$\(\s*echo\s+['\"]?([A-Za-z0-9+/=]{16,20000})['\"]?\s*\|\s*base64\s+(?:-d|-D|--decode)\s*\)"),
    ]
    for pattern in inline_patterns:
        for match in pattern.finditer(text):
            variable, encoded = match.groups()
            try:
                decoded = base64.b64decode(encoded, validate=True).decode("utf-8", "replace").strip()
            except Exception:
                continue
            if not decoded or len(decoded) > 20000:
                continue
            decoded_base64_values.append({"variable": variable, "value": decoded, "sha256": hashlib.sha256(decoded.encode()).hexdigest()})
            analysis_text += "\n" + decoded
            if decoded.startswith(("http://", "https://")):
                for suffix_match in re.finditer(r"\b" + re.escape(variable) + r"\s*&\s*[\"']([^\"']+)[\"']", text):
                    analysis_text += "\n" + decoded.rstrip("/") + str(suffix_match.group(1))
                for suffix_match in re.finditer(r"\$\{?" + re.escape(variable) + r"\}?/?([A-Za-z0-9_./?=&%-]*)", text):
                    suffix = str(suffix_match.group(1) or "")
                    if suffix:
                        analysis_text += "\n" + decoded.rstrip("/") + "/" + suffix.lstrip("/")
    urls = sorted(set(URL_RE.findall(analysis_text)))
    ips = sorted(set(IP_RE.findall(analysis_text)))
    tmp_paths = sorted(set(re.findall(r"/tmp/[A-Za-z0-9_.$/{}/-]{1,160}", analysis_text)))[:100]
    persistence_paths = sorted(set(re.findall(r"/Library/Launch(?:Daemons|Agents)/[A-Za-z0-9_.-]+", analysis_text)))[:100]
    behaviors: list[str] = []
    if re.search(r"curl[^\n]*(?:-o|--output)[^\n]*(?:/tmp/|\.)", analysis_text, re.I):
        behaviors.append("curl_download_to_hidden_or_tmp_file")
    if re.search(r"xattr\s+(?:-[a-z]+\s+)*-?c", analysis_text, re.I):
        behaviors.append("xattr_clear_quarantine_or_metadata")
    if re.search(r"chmod\s+\+x", analysis_text, re.I):
        behaviors.append("chmod_executable_drop")
    if re.search(r"base64\s+(?:-[dD]|--decode)|openssl\s+base64\s+-d", analysis_text, re.I):
        behaviors.append("base64_payload_decode")
    if re.search(r"openssl\s+enc\s+-d\s+-aes", analysis_text, re.I) and "xxd" in analysis_text:
        behaviors.append("openssl_aes_hex_payload_pipeline")
    if re.search(r"\beval\b", analysis_text):
        behaviors.append("eval_execute_decoded_or_expanded_payload")
    if re.search(r"printf\s+['\"](?:\\[0-7]{3})+", analysis_text):
        behaviors.append("printf_octal_string_obfuscation")
    if re.search(r"(?:\|\s*(?:zsh|bash|sh)\b|`|\$\()", analysis_text):
        behaviors.append("shell_execution_or_command_substitution")
    if persistence_paths or "launchctl" in text.lower():
        behaviors.append("launchd_persistence_reference")
    if re.search(r"user-agent|user:|buildid:", analysis_text, re.I):
        behaviors.append("custom_http_headers_or_c2_tokens")
    lowered_analysis = analysis_text.lower()
    if "dscl . authonly" in lowered_analysis or "password_entered" in lowered_analysis:
        behaviors.append("macos_password_prompt_or_validation")
    if "find-generic-password" in lowered_analysis or "library/keychains" in lowered_analysis:
        behaviors.append("keychain_or_browser_master_password_access")
    if any(token in lowered_analysis for token in ("cookies.binarycookies", "login data", "logins.json", "key4.db", "cookies.sqlite")):
        behaviors.append("browser_cookie_credential_collection")
    if "notestore.sqlite" in lowered_analysis:
        behaviors.append("apple_notes_collection")
    if "telegram desktop/tdata" in lowered_analysis or "telegram/tdata" in lowered_analysis:
        behaviors.append("telegram_desktop_collection")
    if "walletconfig" in lowered_analysis or "exodus" in lowered_analysis or "wallet" in lowered_analysis and "inject" in lowered_analysis:
        behaviors.append("cryptocurrency_wallet_collection_or_injection")
    if "shub_log.zip" in lowered_analysis or re.search(r"\bzip\b[^\n]*(?:writemind|archivepath)", lowered_analysis):
        behaviors.append("collected_data_archive_staging")
    if re.search(r"curl[^\n]*-x\s+post[^\n]*(?:archive|zip|file|gate)", lowered_analysis):
        behaviors.append("archive_or_file_exfiltration_upload")
    if not behaviors and not urls and not tmp_paths:
        return []
    collection_targets = sorted(set(re.findall(r"[\"'](/(?:Users|Library|Applications|tmp|private|System)/[^\"'\n]{2,180})[\"']", text)))[:100]
    wallet_extension_ids = sorted(set(re.findall(r"\b[a-z]{32}\b", text)))[:80]
    return [{
        "path": relative,
        "kind": "shell_or_launchd_script_behavior",
        "script_sha256": hashlib.sha256(data).hexdigest(),
        "script_size_bytes": len(data),
        "urls": urls[:100],
        "ips": ips[:100],
        "tmp_paths": tmp_paths,
        "persistence_paths": persistence_paths,
        "behaviors": behaviors,
        "decoded_base64_values": decoded_base64_values[:50],
        "collection_targets": collection_targets,
        "wallet_extension_id_count": len(wallet_extension_ids),
        "wallet_extension_id_preview": wallet_extension_ids[:20],
        "resolved_shell_variables": len(shell_scalars),
        "script_preview": text[:2000],
        "manual_next_step": "Do not execute the script. Review the exact preview and any exported original evidence. Resolve variables/base64 manually or in a disposable macOS VM; network endpoints and custom headers are collection/exfiltration leads, not proof of successful compromise.",
    }]


def write_reverse_handoff(output_dir: Path, file_rows: list[dict[str, Any]], macho_rows: list[dict[str, Any]], script_rows: list[dict[str, Any]], shell_decoded_rows: list[dict[str, Any]] | None = None) -> None:
    interesting_files = [row for row in file_rows if row.get("kind") in {"macho", "pe", "elf", "apk"} or row.get("macho_behavior_tags")][:200]
    shell_decoded_rows = shell_decoded_rows or []
    if not interesting_files and not script_rows and not shell_decoded_rows:
        return
    lines = ["# Reverse/static-analysis analyst handoff", "", "Static rows preserve hashes, offsets, architectures, linked libraries, section entropy and script behaviors. They are leads for manual continuation, not proof of execution. Do not execute recovered binaries or scripts outside an isolated analysis VM.", ""]
    for row in interesting_files[:80]:
        lines.append(f"## {row.get('path')}")
        for key in ("kind", "sha256", "size_bytes", "macho_format", "architecture_names", "filetype", "dylib_names", "undefined_import_count", "max_section_entropy", "signed", "encrypted_cryptid", "macho_behavior_tags"):
            if row.get(key) not in (None, "", []):
                lines.append(f"- {key}: `{row[key]}`")
        if row.get("manual_next_step"):
            lines.append(f"- next: {row['manual_next_step']}")
        lines.append("")
    for row in script_rows[:80]:
        lines.append(f"## script {row.get('path')}")
        for key in ("script_sha256", "behaviors", "urls", "ips", "tmp_paths", "persistence_paths"):
            if row.get(key) not in (None, "", []):
                lines.append(f"- {key}: `{row[key]}`")
        lines.append(f"- next: {row.get('manual_next_step', '')}")
        lines.append("")
    for row in shell_decoded_rows[:40]:
        if row.get("kind") != "shell_static_decoded_payload":
            continue
        lines.append(f"## statically decoded shell payload {row.get('path')}")
        for key in ("transform", "ciphertext_bytes", "decoded_bytes", "decoded_sha256", "iv_hex", "export_file", "key_export_file"):
            if row.get(key) not in (None, "", []):
                lines.append(f"- {key}: `{row[key]}`")
        lines.append("- next: The payload was decoded statically without eval or shell execution. Open `export_file` in a text editor/disassembler and reproduce with the controlled key file only inside the case workspace; do not execute the payload.")
        lines.append("")
    (output_dir / "reverse_analyst_handoff.md").write_text("\n".join(lines), encoding="utf-8")
    (output_dir / "reverse_analyst_handoff.json").write_text(json.dumps({"files": interesting_files, "scripts": script_rows, "shell_decoded": shell_decoded_rows}, ensure_ascii=False, indent=2), encoding="utf-8")

 
DOTNET_SUSPICIOUS_TOKENS = {
    "processstartinfo": "process_execution", "system.diagnostics.process": "process_execution", "powershell": "powershell_execution", "cmd.exe": "shell_execution", "frombase64string": "base64_decode", "convert.frombase64string": "base64_decode", "assembly.load": "reflection_assembly_load", "system.reflection": "reflection", "invoke-member": "reflection_invocation", "webclient": "network_download", "httpclient": "network_http", "tcpclient": "network_tcp", "downloadstring": "download_cradle", "aes": "cryptography", "rijndael": "cryptography", "des": "cryptography", "rsa": "cryptography", "registrykey": "registry_access", "servicebase": "windows_service", "setrequestnotifications": "iis_module_response_hook", "ihttpmoduleregistrationinfo": "iis_native_module_api", "onsendresponse": "iis_response_interception", "registermodule": "iis_module_registration", "virtualalloc": "memory_allocation_injection", "writeprocessmemory": "process_injection", "createremotethread": "process_injection", "marshal.copy": "memory_copy", "dllimport": "native_interop", "calli": "indirect_native_call", "xor": "possible_encoding", "decrypt": "decryption_logic", "encrypt": "encryption_logic",
}


def analyze_dotnet(path: Path, data: bytes, relative: str, max_rows: int = 1000) -> list[dict[str, Any]]:
    if dnfile is None:
        return []
    rows: list[dict[str, Any]] = []
    try:
        pe = dnfile.dnPE(data=data)
    except Exception:
        return []
    try:
        net = pe.net
        mdtables = net.mdtables
    except Exception:
        return []
    flags = int(getattr(net.struct, "Flags", 0) or 0)
    il_only = bool(flags & 0x1)
    strong_name_signed = bool(flags & 0x8)
    module_name = ""
    assembly_name = ""
    assembly_version = ""
    try:
        if getattr(mdtables, "Module", None) and mdtables.Module.rows:
            module_name = str(mdtables.Module.rows[0].Name)
    except Exception:
        pass
    try:
        if getattr(mdtables, "Assembly", None) and mdtables.Assembly.rows:
            assembly = mdtables.Assembly.rows[0]
            assembly_name = str(assembly.Name)
            assembly_version = ".".join(str(int(getattr(assembly, key, 0) or 0)) for key in ("MajorVersion", "MinorVersion", "BuildNumber", "RevisionNumber"))
    except Exception:
        pass
    assembly_refs = []
    try:
        if getattr(mdtables, "AssemblyRef", None):
            for row in mdtables.AssemblyRef.rows[:200]:
                assembly_refs.append(str(row.Name))
    except Exception:
        pass
    type_rows = []
    method_rows = []
    member_refs = []
    try:
        for row in mdtables.TypeDef.rows[:500]:
            namespace = str(row.TypeNamespace)
            name = str(row.TypeName)
            if not name or name == "<Module>":
                continue
            type_rows.append({"namespace": namespace, "name": name, "method_count": len(getattr(row, "MethodList", []) or [])})
    except Exception:
        pass
    try:
        for row in mdtables.MethodDef.rows[:1000]:
            name = str(row.Name)
            if name:
                method_rows.append({"name": name, "rva": hex(int(getattr(row, "Rva", 0) or 0)), "pinvoke": bool(getattr(row, "mdPinvokeImpl", False))})
    except Exception:
        pass
    try:
        for row in mdtables.MemberRef.rows[:1000]:
            name = str(row.Name)
            if name:
                member_refs.append(name)
    except Exception:
        pass
    user_strings: list[dict[str, Any]] = []
    try:
        heap = net.user_strings
        position = 1
        while position < heap.sizeof() and len(user_strings) < 500:
            item = heap.get(position, errors="replace")
            if item is None:
                break
            value = str(item)
            if value:
                user_strings.append({"heap_offset": position, "value": value[:2000]})
            position += max(1, int(getattr(item, "raw_size", 1) or 1))
    except Exception:
        pass
    names = [item["name"] for item in type_rows] + [item["name"] for item in method_rows] + member_refs + [item["value"] for item in user_strings] + assembly_refs
    suspicious: dict[str, list[str]] = {}
    for value in names[:3000]:
        lowered = value.lower()
        for token, category in DOTNET_SUSPICIOUS_TOKENS.items():
            if token in lowered:
                suspicious.setdefault(category, [])
                if len(suspicious[category]) < 20 and value[:500] not in suspicious[category]:
                    suspicious[category].append(value[:500])
    rows.append({
        "record_type": "dotnet_assembly_metadata",
        "path": relative,
        "module_name": module_name,
        "assembly_name": assembly_name,
        "assembly_version": assembly_version,
        "runtime_version": f"{getattr(net.struct, 'MajorRuntimeVersion', 0)}.{getattr(net.struct, 'MinorRuntimeVersion', 0)}",
        "clr_flags_hex": hex(flags),
        "il_only": il_only,
        "mixed_mode_or_cpp_cli_suspected": not il_only,
        "strong_name_signed": strong_name_signed,
        "type_count": len(getattr(mdtables.TypeDef, "rows", []) or []),
        "method_count": len(getattr(mdtables.MethodDef, "rows", []) or []),
        "assembly_refs": assembly_refs,
        "suspicious_semantic_hits": suspicious,
        "manual_next_step": ".NET metadata extracted offline. Mixed-mode/native interop assemblies require combined native disassembly plus IL review; use method RVAs, type names and #US offsets below as handoff anchors rather than assuming behavior from names alone.",
    })
    for item in type_rows[:200]:
        rows.append({"record_type": "dotnet_type", "path": relative, "namespace": item["namespace"], "name": item["name"], "method_count": item["method_count"], "manual_next_step": "Resolve this type in dnSpy/ILSpy/Ghidra using namespace+name; inherited interface behavior is not reconstructed here."})
        if len(rows) >= max_rows:
            return rows
    for item in method_rows[:300]:
        rows.append({"record_type": "dotnet_method", "path": relative, "name": item["name"], "rva": item["rva"], "pinvoke": item["pinvoke"], "manual_next_step": "MethodDef row exported with RVA anchor. Review IL/body locally; this row does not prove the method is executed."})
        if len(rows) >= max_rows:
            return rows
    for item in user_strings[:300]:
        value = item["value"]
        rows.append({"record_type": "dotnet_user_string", "path": relative, "heap_offset": item["heap_offset"], "value": value[:1000], "interesting": interesting_string(value), "categories": classify_interesting_string(value), "manual_next_step": "#US heap literal decoded with heap offset. Correlate the token/reference in method IL before treating it as a credential, URL or operational string."})
        if len(rows) >= max_rows:
            return rows
    return rows


def analyze_apk(path: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    info: dict[str, Any] = {}
    rows: list[dict[str, Any]] = []
    if APK is not None:
        try:
            apk = APK(str(path))
            info.update({
                "package": apk.get_package(),
                "app_name": str(apk.get_app_name()),
                "version_name": apk.get_androidversion_name(),
                "version_code": apk.get_androidversion_code(),
                "min_sdk": apk.get_min_sdk_version(),
                "target_sdk": apk.get_target_sdk_version(),
                "main_activity": apk.get_main_activity(),
            })
            for permission in sorted(apk.get_permissions()):
                rows.append({"component_type": "permission", "name": permission, "value": ""})
            for component_type, getter in [("activity", apk.get_activities), ("service", apk.get_services), ("receiver", apk.get_receivers), ("provider", apk.get_providers)]:
                try:
                    for name in getter():
                        rows.append({"component_type": component_type, "name": name, "value": ""})
                except Exception:
                    pass
        except Exception as exc:
            info["error"] = str(exc)[:500]
    try:
        with zipfile.ZipFile(path) as archive:
            info["entry_count"] = len(archive.namelist())
            info["dex_files"] = [name for name in archive.namelist() if name.endswith(".dex")]
            info["native_libraries"] = [name for name in archive.namelist() if name.startswith("lib/") and name.endswith(".so")][:100]
            info["certificates"] = [name for name in archive.namelist() if name.startswith("META-INF/")][:20]
    except Exception as exc:
        info["zip_error"] = str(exc)[:300]
    return info, rows


def xor_candidates(data: bytes, max_rows: int = 5) -> list[dict[str, Any]]:
    sample_size = min(len(data), MAX_XOR_BYTES)
    if sample_size < 64:
        return []
    sample = data[:sample_size]
    scored = []
    for key in range(1, 256):
        table = bytes(byte ^ key for byte in range(256))
        decoded = sample.translate(table)
        printable = sum(1 for byte in decoded[:8192] if byte in b"\r\n\t" or 32 <= byte < 127)
        score = printable / min(len(decoded), 8192)
        magic_bonus = 0
        for magic, bonus in [(b"MZ", 0.35), (b"\x7fELF", 0.35), (b"PK\x03\x04", 0.3), (b"http", 0.2), (b"flag{", 0.4), (b"password", 0.15), (b"powershell", 0.2)]:
            if magic in decoded[:65536].lower() if magic.islower() else magic in decoded[:4096]:
                magic_bonus += bonus
        score += magic_bonus
        scored.append((score, key, decoded))
    output = []
    high_confidence_tokens = (b"flag{", b"http://", b"https://", b"powershell", b"password", b"-----begin")
    for score, key, decoded in sorted(scored, reverse=True, key=lambda item: item[0])[:max_rows]:
        lowered = decoded[:MAX_XOR_BYTES].lower()
        meaningful = decoded.startswith((b"MZ", b"\x7fELF", b"PK\x03\x04")) or any(token in lowered for token in high_confidence_tokens)
        if not meaningful:
            continue
        strings = [value for value in extract_strings(decoded, limit=80) if interesting_string(value)]
        if not decoded.startswith((b"MZ", b"\x7fELF", b"PK\x03\x04")) and not any(len(value) >= 12 for value in strings):
            continue
        output.append({"xor_key": key, "xor_key_hex": hex(key), "score": round(score, 4), "decoded_preview": clean_preview(decoded[:500]), "interesting_strings": strings[:30]})
    return output


def clean_preview(data: bytes) -> str:
    return "".join(chr(byte) if byte in b"\r\n\t" or 32 <= byte < 127 else "." for byte in data)


def constant_strings(value: Any, output: list[str], depth: int = 0) -> None:
    if depth > 8 or len(output) >= 500:
        return
    if isinstance(value, str):
        if value and value not in output:
            output.append(value[:1000])
    elif isinstance(value, (tuple, list, set, frozenset)):
        for item in list(value)[:100]:
            constant_strings(item, output, depth + 1)


def analyze_pyc(path: Path, data: bytes, relative: str, output_dir: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    info: dict[str, Any] = {"pyc_magic_hex": data[:4].hex()}
    rows: list[dict[str, Any]] = []
    code = None
    header_size = 0
    errors=[]
    for candidate in (16, 12, 8):
        try:
            code = marshal.loads(data[candidate:])
            header_size = candidate
            break
        except Exception as exc:
            errors.append(str(exc)[:120])
    xdis_disassembly_text = ""
    if not isinstance(code, types.CodeType) and xdis_load_module is not None:
        try:
            loaded = xdis_load_module(str(path))
            code = loaded[3]
            info["pyc_cross_version"] = True
            info["pyc_python_version"] = ".".join(str(part) for part in loaded[0])
            info["pyc_magic_int"] = loaded[2]
            if loaded[1]:
                info["pyc_timestamp_raw"] = loaded[1]
            if len(loaded) > 5 and loaded[5] is not None:
                info["pyc_source_size"] = loaded[5]
            capture = io.StringIO()
            with contextlib.redirect_stdout(capture):
                try:
                    xdis_disassemble_file(str(path), outstream=capture)
                except Exception:
                    pass
            xdis_disassembly_text = capture.getvalue()
        except Exception as exc:
            errors.append("xdis: " + str(exc)[:160])
    if not (isinstance(code, types.CodeType) or all(hasattr(code, attr) for attr in ("co_consts", "co_name", "co_names"))):
        info["pyc_error"] = "; ".join(errors[-3:]) or "marshal did not produce a code object"
        return info, rows
    info["pyc_header_size"] = header_size
    if header_size == 16 and len(data) >= 16:
        bitfield = int.from_bytes(data[4:8], "little")
        info["pyc_bitfield"] = bitfield
        info["pyc_hash_based"] = bool(bitfield & 1)
        if bitfield & 1:
            info["pyc_source_hash_hex"] = data[8:16].hex()
        else:
            info["pyc_timestamp_raw"] = int.from_bytes(data[8:12], "little")
            info["pyc_source_size"] = int.from_bytes(data[12:16], "little")
    disassembly_path = output_dir / ("pyc_disassembly_" + hashlib.sha256(data).hexdigest()[:16] + ".txt")
    disassembly_lines=[]
    def walk(code_obj: Any, depth: int = 0) -> None:
        if len(rows) >= 1000 or depth > 20:
            return
        constants=[]
        strings=[]
        for constant in code_obj.co_consts[:200]:
            if isinstance(constant, types.CodeType):
                continue
            if isinstance(constant, (str,int,float,bool,type(None),bytes)):
                constants.append((constant.hex()[:300] if isinstance(constant,bytes) else repr(constant)[:500]))
            constant_strings(constant,strings)
        try:
            instructions=list(dis.get_instructions(code_obj))
        except Exception:
            instructions=[]
        disassembly_lines.append(f"\n=== {code_obj.co_qualname if hasattr(code_obj,'co_qualname') else code_obj.co_name} line {code_obj.co_firstlineno} ===")
        for instruction in instructions[:5000]:
            disassembly_lines.append(f"{instruction.offset:6} {instruction.opname:30} {instruction.argrepr}")
        rows.append({
            "record_type":"python_code_object",
            "path":relative,
            "code_name":code_obj.co_name,
            "code_qualname":getattr(code_obj,"co_qualname",code_obj.co_name),
            "first_line":code_obj.co_firstlineno,
            "argument_count":code_obj.co_argcount,
            "local_names":list(code_obj.co_varnames)[:100],
            "global_names":list(code_obj.co_names)[:200],
            "constants":constants[:100],
            "string_constants":strings[:100],
            "instruction_count":len(instructions),
            "nesting_depth":depth,
            "disassembly_path":str(disassembly_path),
            "flag_candidates":re.findall(r"[A-Za-z0-9_]{2,32}\{[A-Za-z0-9_!@#$%^&*+=:;,.?/\\|-]{4,160}\}"," ".join(strings)),
            "manual_next_step":"Python bytecode was unmarshalled with native marshal or cross-version xdis and exported as pydisasm disassembly. Review constants/names plus the exported disassembly; exact source reconstruction may still require a version-matched decompiler.",
        })
        for constant in code_obj.co_consts:
            if isinstance(constant, types.CodeType) or all(hasattr(constant, attr) for attr in ("co_consts", "co_name", "co_names")):
                walk(constant, depth+1)
    walk(code)
    combined_disassembly = (xdis_disassembly_text + "\n" if xdis_disassembly_text else "") + "\n".join(disassembly_lines)
    disassembly_path.write_text(combined_disassembly,encoding="utf-8",errors="replace")
    info["pyc_code_objects"]=len(rows)
    info["pyc_disassembly_path"]=str(disassembly_path)
    return info,rows



def powershell_scalar_assignments(text: str) -> dict[str, str]:
    assignments: dict[str, str] = {}
    pattern = re.compile(r"(?im)^\s*\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([\"'])(.{2,2000000}?)\2\s*(?:\r?$)")
    for match in pattern.finditer(text):
        assignments[match.group(1)] = match.group(3)
    return assignments


def powershell_hex_heredocs(text: str) -> dict[str, bytes]:
    blocks: dict[str, bytes] = {}
    pattern = re.compile(r"(?is)\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*@'\r?\n(.*?)\r?\n'@")
    for match in pattern.finditer(text):
        compact = re.sub(r"\s+", "", match.group(2))
        if len(compact) >= 8 and len(compact) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", compact):
            try:
                blocks[match.group(1)] = bytes.fromhex(compact)
            except ValueError:
                pass
    return blocks


def xor_repeating(data: bytes, key: bytes) -> bytes:
    if not key:
        return b""
    return bytes(value ^ key[index % len(key)] for index, value in enumerate(data))


def compact_base64_decode(data: bytes) -> bytes | None:
    compact = re.sub(rb"\s+", b"", data)
    if len(compact) < 16 or len(compact) % 4 or not re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", compact):
        return None
    try:
        return base64.b64decode(compact, validate=True)
    except Exception:
        return None



def pe_rva_to_offset(rva: int, sections: list[dict[str, Any]]) -> int | None:
    for section in sections:
        start = int(section.get("virtual_address") or 0)
        size = max(int(section.get("virtual_size") or 0), int(section.get("raw_size") or 0))
        if start <= rva < start + size:
            return int(section.get("raw_pointer") or 0) + (rva - start)
    return None


def simple_pe_parse(data: bytes, max_imports: int = 500) -> dict[str, Any]:
    if len(data) < 0x40 or not data.startswith(b"MZ"):
        return {}
    try:
        pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
        if pe_offset + 24 > len(data) or data[pe_offset:pe_offset + 4] != b"PE\0\0":
            return {"error": "missing PE signature"}
        machine, section_count, timestamp, _symtab, _symbols, optional_size, characteristics = struct.unpack_from("<HHIIIHH", data, pe_offset + 4)
        optional_offset = pe_offset + 24
        if optional_offset + optional_size > len(data) or optional_size < 64:
            return {"error": "truncated optional header"}
        magic = struct.unpack_from("<H", data, optional_offset)[0]
        is64 = magic == 0x20B
        if magic not in {0x10B, 0x20B}:
            return {"error": f"unknown optional magic {magic:#x}"}
        entrypoint = struct.unpack_from("<I", data, optional_offset + 16)[0]
        image_base = struct.unpack_from("<Q" if is64 else "<I", data, optional_offset + (24 if is64 else 28))[0]
        subsystem = struct.unpack_from("<H", data, optional_offset + (92 if is64 else 68))[0]
        directory_base = optional_offset + (112 if is64 else 96)
        directories = []
        for index in range(16):
            pos = directory_base + index * 8
            if pos + 8 <= optional_offset + optional_size and pos + 8 <= len(data):
                directories.append(struct.unpack_from("<II", data, pos))
            else:
                directories.append((0, 0))
        sections = []
        section_offset = optional_offset + optional_size
        for index in range(section_count):
            pos = section_offset + index * 40
            if pos + 40 > len(data):
                break
            name = data[pos:pos + 8].rstrip(b"\x00").decode("utf-8", "replace")
            virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from("<IIII", data, pos + 8)
            raw = data[raw_pointer:raw_pointer + min(raw_size, 1024 * 1024)] if raw_pointer < len(data) else b""
            sections.append({
                "name": name,
                "virtual_size": virtual_size,
                "virtual_address": virtual_address,
                "raw_size": raw_size,
                "raw_pointer": raw_pointer,
                "entropy": entropy(raw) if raw else 0.0,
                "characteristics": hex(struct.unpack_from("<I", data, pos + 36)[0]),
            })
        imports = []
        import_rva, _import_size = directories[1]
        descriptor_offset = pe_rva_to_offset(import_rva, sections) if import_rva else None
        if descriptor_offset is not None:
            for descriptor_index in range(256):
                pos = descriptor_offset + descriptor_index * 20
                if pos + 20 > len(data):
                    break
                original_first_thunk, _time, _forwarder, name_rva, first_thunk = struct.unpack_from("<IIIII", data, pos)
                if not any((original_first_thunk, name_rva, first_thunk)):
                    break
                name_offset = pe_rva_to_offset(name_rva, sections)
                dll = cstring(data, name_offset, 260) if name_offset is not None else ""
                thunk_rva = original_first_thunk or first_thunk
                thunk_offset = pe_rva_to_offset(thunk_rva, sections) if thunk_rva else None
                if thunk_offset is None:
                    continue
                thunk_size = 8 if is64 else 4
                ordinal_mask = 0x8000000000000000 if is64 else 0x80000000
                for thunk_index in range(1000):
                    item_pos = thunk_offset + thunk_index * thunk_size
                    if item_pos + thunk_size > len(data) or len(imports) >= max_imports:
                        break
                    value = struct.unpack_from("<Q" if is64 else "<I", data, item_pos)[0]
                    if value == 0:
                        break
                    if value & ordinal_mask:
                        function = f"ordinal_{value & 0xffff}"
                        ordinal = value & 0xffff
                    else:
                        hint_name_offset = pe_rva_to_offset(value, sections)
                        function = cstring(data, hint_name_offset + 2, 300) if hint_name_offset is not None else ""
                        ordinal = ""
                    if function:
                        imports.append({"dll": dll, "function": function, "ordinal": ordinal, "iat": hex(first_thunk + thunk_index * thunk_size)})
        return {
            "machine": hex(machine),
            "bits": 64 if is64 else 32,
            "compile_timestamp": timestamp,
            "entrypoint": hex(entrypoint),
            "image_base": hex(image_base),
            "subsystem": subsystem,
            "pe_characteristics": hex(characteristics),
            "sections": sections,
            "imports": imports,
            "import_count": len(imports),
            "dotnet_directory_present": bool(directories[14][0]),
            "export_directory_present": bool(directories[0][0]),
            "parser": "stdlib-pe-fallback",
        }
    except Exception as exc:
        return {"error": str(exc)[:300]}


def fallback_dotnet_summary(data: bytes) -> dict[str, Any]:
    pe = simple_pe_parse(data)
    strings = extract_strings(data, limit=600)
    dotnet_hint = bool(pe.get("dotnet_directory_present")) or any(value.lower() in {"mscoree.dll", "_cordllmain"} or "mscorlib" in value.lower() for value in strings)
    if not dotnet_hint:
        return {}
    interesting = [value for value in strings if interesting_string(value) or re.search(r"(?i)(aspnet_compiler|virtualalloc|writeprocessmemory|createremotethread|reflection|assembly|invoke|xor|decrypt|powershell|cmd\.exe)", value)]
    return {
        "metadata": {"assembly_name": "", "module_name": "", "parser": "string-heuristic-fallback", "dotnet_directory_present": bool(pe.get("dotnet_directory_present"))},
        "types": [],
        "methods": [],
        "user_strings": [{"heap_offset": "", "value": value, "categories": classify_interesting_string(value)} for value in strings[:250]],
        "interesting_string_preview": interesting[:100],
    }

def pe_static_summary(data: bytes) -> dict[str, Any]:
    if not data.startswith(b"MZ"):
        return {}
    try:
        info, imports = analyze_pe(Path("embedded-pe.bin"), data)
    except Exception:
        info, imports = {}, []
    if info and not info.get("error"):
        return {
            "pe_info": {key: value for key, value in info.items() if key != "sections"},
            "section_preview": info.get("sections", [])[:12],
            "import_count": len(imports),
            "import_preview": imports[:80],
        }
    fallback = simple_pe_parse(data)
    if not fallback:
        return {}
    return {
        "pe_info": {key: value for key, value in fallback.items() if key not in {"sections", "imports"}},
        "section_preview": fallback.get("sections", [])[:12],
        "import_count": len(fallback.get("imports", [])),
        "import_preview": fallback.get("imports", [])[:80],
    }


def dotnet_static_summary(data: bytes, relative: str) -> dict[str, Any]:
    try:
        rows = analyze_dotnet(Path("embedded-dotnet.dll"), data, relative, max_rows=500)
    except Exception:
        return {}
    if not rows:
        return fallback_dotnet_summary(data)
    metadata = next((row for row in rows if row.get("record_type") == "dotnet_assembly_metadata"), {})
    return {
        "metadata": metadata,
        "types": [{"namespace": row.get("namespace", ""), "name": row.get("name", "")} for row in rows if row.get("record_type") == "dotnet_type"][:100],
        "methods": rows and [{"name": row.get("name", ""), "rva": row.get("rva", ""), "pinvoke": row.get("pinvoke", False)} for row in rows if row.get("record_type") == "dotnet_method"][:150] or [],
        "user_strings": [{"heap_offset": row.get("heap_offset", ""), "value": row.get("value", ""), "categories": row.get("categories", [])} for row in rows if row.get("record_type") == "dotnet_user_string"][:150],
    }


def js_literal_parts(expression: str) -> list[str]:
    return [match.group(1) if match.group(1) is not None else match.group(2) for match in re.finditer(r'"((?:\\.|[^"\\])*)"|\'((?:\\.|[^\'\\])*)\'', expression)]


def js_unescape(value: str) -> str:
    try:
        return bytes(value, "utf-8").decode("unicode_escape")
    except Exception:
        return value


def js_assignment_map(text: str) -> dict[str, str]:
    assignments: dict[str, str] = {}
    for match in re.finditer(r"\bvar\s+([A-Za-z_$][\w$]*)\s*=\s*", text):
        name = match.group(1)
        start = match.end()
        depth = 0
        quote = ""
        escaped = False
        end = start
        while end < len(text):
            char = text[end]
            if quote:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == quote:
                    quote = ""
            elif char in {'"', "'"}:
                quote = char
            elif char in "[({":
                depth += 1
            elif char in "])}":
                depth = max(0, depth - 1)
            elif char == ";" and depth == 0:
                break
            end += 1
        assignments[name] = text[start:end].strip()
    return assignments


def js_joined_variable_value(name: str, assignments: dict[str, str], scalar_values: dict[str, str], depth: int = 0) -> str:
    if name in scalar_values:
        return scalar_values[name]
    if depth > 6 or name not in assignments:
        return ""
    expression = assignments[name]
    join_match = re.fullmatch(r"(?:\[(.*)\]|([A-Za-z_$][\w$]*))\.join\((?:\"\"|'')\)", expression, re.S)
    if join_match:
        inner = join_match.group(1) if join_match.group(1) is not None else assignments.get(join_match.group(2), "")
        pieces: list[str] = []
        position = 0
        for part in re.split(r",", inner):
            part = part.strip()
            if not part:
                continue
            literals = js_literal_parts(part)
            if literals:
                pieces.extend(js_unescape(item) for item in literals)
            elif re.fullmatch(r"[A-Za-z_$][\w$]*", part):
                pieces.append(js_joined_variable_value(part, assignments, scalar_values, depth + 1))
            position += 1
        return "".join(pieces)
    pieces = js_literal_parts(expression)
    if pieces:
        return "".join(js_unescape(item) for item in pieces)
    if re.fullmatch(r"[A-Za-z_$][\w$]*", expression):
        return js_joined_variable_value(expression, assignments, scalar_values, depth + 1)
    add_parts = [part.strip() for part in re.split(r"\+", expression)]
    if len(add_parts) > 1:
        resolved = ""
        for part in add_parts:
            literals = js_literal_parts(part)
            if literals:
                resolved += "".join(js_unescape(item) for item in literals)
            elif re.fullmatch(r"[A-Za-z_$][\w$]*", part):
                resolved += js_joined_variable_value(part, assignments, scalar_values, depth + 1)
        return resolved
    return ""


def js_scalar_values(text: str) -> tuple[dict[str, str], dict[str, str]]:
    assignments = js_assignment_map(text)
    values: dict[str, str] = {}
    for _round in range(4):
        changed = False
        for name, expression in assignments.items():
            value = js_joined_variable_value(name, assignments, values)
            if value and values.get(name) != value:
                values[name] = value
                changed = True
        if not changed:
            break
    return assignments, values


def js_int_array(expression: str) -> list[int]:
    if not expression.strip().startswith("["):
        return []
    values = []
    for token in re.findall(r"0x[0-9a-fA-F]+|\d+", expression):
        try:
            values.append(int(token, 0))
        except ValueError:
            return []
    return values


def extract_function_body(text: str, name: str) -> str:
    match = re.search(r"\bfunction\s+" + re.escape(name) + r"\s*\([^)]*\)\s*\{", text)
    if not match:
        return ""
    start = match.end()
    depth = 1
    quote = ""
    escaped = False
    position = start
    while position < len(text) and depth:
        char = text[position]
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = ""
        elif char in {'"', "'", "`"}:
            quote = char
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
        position += 1
    return text[start:position - 1] if depth == 0 else ""


def custom_alphabet_decode(text: str, alphabet: str) -> bytes:
    indexes = {char: index for index, char in enumerate(alphabet)}
    output = bytearray()
    high = -1
    for char in text:
        value = indexes.get(char)
        if value is None:
            continue
        if high < 0:
            high = value
        else:
            output.append((high << 4) | value)
            high = -1
    return bytes(output)


def gf_multiply(a: int, b: int) -> int:
    output = 0
    for _round in range(8):
        if b & 1:
            output ^= a
        carry = a & 0x80
        a = (a << 1) & 0xFF
        b >>= 1
        if carry:
            a ^= 0x1B
    return output


def xworm_key_schedule(key: bytes, iv: bytes, constant: int) -> bytes:
    material = [(key[index] ^ iv[index & 15] ^ constant) & 0xFF for index in range(32)]
    for _round in range(12):
        for index in range(32):
            left = material[(index + 13) & 31]
            right = material[(index + 23) & 31]
            material[index] = (material[index] ^ (((left << 3) | (left >> 5)) & 0xFF) ^ right) & 0xFF
            material[index] = (material[index] + material[(index + 7) & 31]) & 0xFF
            carry = material[(index + 7) & 31]
            material[index] = (material[index] ^ (((carry << 5) | (carry >> 3)) & 0xFF)) & 0xFF
    return bytes(material)


def xworm_prefilter(data: bytes, key: bytes, iv: bytes) -> bytes:
    output = bytearray(data)
    state = (iv[0] ^ iv[7] ^ iv[15]) & 0xFF
    for index in range(len(output)):
        output[index] ^= state
        state = (state * 179 + output[index] + key[index & 31] + iv[(index + 5) & 15]) & 0xFF
    return bytes(output)


def xworm_rol32(value: int, count: int) -> int:
    return ((value << count) | (value >> (32 - count))) & 0xFFFFFFFF


def xworm_inverse_sbox_from_key(key: bytes) -> list[int]:
    table = list(range(256))
    a = int.from_bytes(key[0:4], "little")
    b = int.from_bytes(key[8:12], "little")
    c = int.from_bytes(key[16:20], "little")
    d = int.from_bytes(key[24:28], "little")
    index = 256
    while index - 1 > 0:
        index -= 1
        a = (a + b) & 0xFFFFFFFF
        d = xworm_rol32((d ^ a) & 0xFFFFFFFF, 16)
        c = (c + d) & 0xFFFFFFFF
        b = xworm_rol32((b ^ c) & 0xFFFFFFFF, 12)
        a = (a + b) & 0xFFFFFFFF
        d = xworm_rol32((d ^ a) & 0xFFFFFFFF, 8)
        c = (c + d) & 0xFFFFFFFF
        b = xworm_rol32((b ^ c) & 0xFFFFFFFF, 7)
        other = a % (index + 1)
        if index != other:
            table[index], table[other] = table[other], table[index]
    inverse = [0] * 256
    for index, value in enumerate(table):
        inverse[value] = index
    return inverse


def xworm_stream_unxor(data: bytes, key: bytes) -> bytes:
    output = bytearray(data)
    words = [int.from_bytes(key[index * 4:index * 4 + 4], "little") for index in range(8)]
    position = 0
    counter = 0
    def quarter(a: int, b: int, c: int, d: int) -> None:
        words[a] = (words[a] + words[b]) & 0xFFFFFFFF
        words[d] = xworm_rol32((words[d] ^ words[a]) & 0xFFFFFFFF, 16)
        words[c] = (words[c] + words[d]) & 0xFFFFFFFF
        words[b] = xworm_rol32((words[b] ^ words[c]) & 0xFFFFFFFF, 12)
        words[a] = (words[a] + words[b]) & 0xFFFFFFFF
        words[d] = xworm_rol32((words[d] ^ words[a]) & 0xFFFFFFFF, 8)
        words[c] = (words[c] + words[d]) & 0xFFFFFFFF
        words[b] = xworm_rol32((words[b] ^ words[c]) & 0xFFFFFFFF, 7)
    while position < len(output):
        words[0] = (words[0] + counter) & 0xFFFFFFFF
        counter += 1
        quarter(0, 2, 4, 6)
        quarter(1, 3, 5, 7)
        quarter(0, 3, 5, 7)
        quarter(1, 2, 4, 6)
        for word in words:
            for shift in (0, 8, 16, 24):
                if position >= len(output):
                    break
                output[position] ^= (word >> shift) & 0xFF
                position += 1
            if position >= len(output):
                break
    return bytes(output)


def xworm_custom_aes_setup(sbox: list[int]) -> tuple[list[int], list[int], dict[int, list[int]]]:
    inverse = [0] * 256
    for index, value in enumerate(sbox):
        inverse[value] = index
    rcon = [sbox[(11 + 37 * index) & 0xFF] for index in range(10)]
    multiply = {factor: [gf_multiply(value, factor) for value in range(256)] for factor in (9, 11, 13, 14)}
    return inverse, rcon, multiply


def xworm_custom_key_expand(key: bytes, sbox: list[int], rcon: list[int]) -> list[int]:
    words = list(key) + [0] * (60 * 4 - 32)
    for index in range(8, 60):
        previous = words[(index - 1) * 4:index * 4]
        if index % 8 == 0:
            previous = [sbox[previous[1]] ^ rcon[index // 8 - 1], sbox[previous[2]], sbox[previous[3]], sbox[previous[0]]]
        elif index % 8 == 4:
            previous = [sbox[value] for value in previous]
        base = (index - 8) * 4
        for offset in range(4):
            words[index * 4 + offset] = words[base + offset] ^ previous[offset]
    return words


def xworm_add_round_key(block: bytearray, words: list[int], round_index: int) -> None:
    offset = round_index * 16
    for index in range(16):
        block[index] ^= words[offset + index]


def xworm_inv_shift_rows(block: bytearray) -> None:
    value = block[13]
    block[13] = block[9]
    block[9] = block[5]
    block[5] = block[1]
    block[1] = value
    block[2], block[10] = block[10], block[2]
    block[6], block[14] = block[14], block[6]
    value = block[3]
    block[3] = block[7]
    block[7] = block[11]
    block[11] = block[15]
    block[15] = value


def xworm_inv_mix_columns(block: bytearray, multiply: dict[int, list[int]]) -> None:
    for column in range(4):
        offset = column * 4
        a, b, c, d = block[offset:offset + 4]
        block[offset] = multiply[14][a] ^ multiply[11][b] ^ multiply[13][c] ^ multiply[9][d]
        block[offset + 1] = multiply[9][a] ^ multiply[14][b] ^ multiply[11][c] ^ multiply[13][d]
        block[offset + 2] = multiply[13][a] ^ multiply[9][b] ^ multiply[14][c] ^ multiply[11][d]
        block[offset + 3] = multiply[11][a] ^ multiply[13][b] ^ multiply[9][c] ^ multiply[14][d]


def xworm_custom_aes_cbc_decrypt(data: bytes, key: bytes, iv: bytes, sbox: list[int], multiply: dict[int, list[int]]) -> bytes:
    words = xworm_custom_key_expand(key, sbox, xworm_custom_aes_setup(sbox)[1])
    inverse = [0] * 256
    for index, value in enumerate(sbox):
        inverse[value] = index
    output = bytearray()
    previous = bytes(iv)
    for offset in range(0, len(data) - 15, 16):
        cipher = bytes(data[offset:offset + 16])
        block = bytearray(cipher)
        xworm_add_round_key(block, words, 14)
        for round_index in range(13, 0, -1):
            xworm_inv_shift_rows(block)
            for index in range(16):
                block[index] = inverse[block[index]]
            xworm_add_round_key(block, words, round_index)
            xworm_inv_mix_columns(block, multiply)
        xworm_inv_shift_rows(block)
        for index in range(16):
            block[index] = inverse[block[index]]
        xworm_add_round_key(block, words, 0)
        output.extend(left ^ right for left, right in zip(block, previous))
        previous = cipher
    return bytes(output)


def xworm_custom_decrypt(blob: bytes, key: bytes, sbox: list[int]) -> bytes:
    if len(blob) < 32 or len(key) < 32 or len(sbox) != 256:
        return b""
    _inverse, _rcon, multiply = xworm_custom_aes_setup(sbox)
    iv = bytes(blob[:16])
    ciphertext = bytes(blob[16:])
    aes_key = xworm_key_schedule(key[:32], iv, 0x41)
    post_key = xworm_key_schedule(key[:32], iv, 0x53)
    transformed = xworm_prefilter(ciphertext, post_key, iv)
    transformed = xworm_custom_aes_cbc_decrypt(transformed, aes_key, iv, sbox, multiply)
    substitution = xworm_inverse_sbox_from_key(post_key)
    transformed = bytes(substitution[value] for value in transformed)
    transformed = xworm_stream_unxor(transformed, post_key)
    if transformed:
        pad = transformed[-1]
        if 0 < pad <= len(transformed):
            transformed = transformed[:-pad]
    return transformed


def xworm_custom_decrypt_hex(text: str, key: bytes, sbox: list[int]) -> bytes:
    compact = re.sub(r"\s+", "", text)
    if not compact or len(compact) % 2:
        return b""
    try:
        return xworm_custom_decrypt(bytes.fromhex(compact), key, sbox)
    except Exception:
        return b""


def powershell_base52_decode(value: str) -> bytes:
    """Decode the nonstandard base52 Read-StreamConfig packing.

    Every complete block of ten A-Z/a-z symbols is treated as a base-52
    integer and emitted as seven big-endian bytes; short tails map to the
    byte counts used by the PowerShell decoder.
    """
    table = [0] * 0x80
    alphabet = [code for code in range(0x41, 0x5B)] + [code for code in range(0x61, 0x7B)]
    for index, code in enumerate(alphabet):
        table[code] = index
    output = bytearray()
    position = 0
    while position < len(value):
        remaining = len(value) - position
        if remaining >= 10:
            numeric = 0
            for offset in range(10):
                numeric = numeric * 52 + table[ord(value[position + offset])]
            output.extend(numeric.to_bytes(7, "big"))
            position += 10
            continue
        byte_count = {9: 6, 8: 5, 6: 4, 5: 3, 3: 2, 2: 1}.get(remaining, 0)
        if not byte_count:
            break
        numeric = 0
        for offset in range(remaining):
            numeric = numeric * 52 + table[ord(value[position + offset])]
        output.extend(numeric.to_bytes(byte_count, "big"))
        position += remaining
    return bytes(output)


def pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    if not data:
        return b""
    pad = data[-1]
    if 1 <= pad <= block_size and pad <= len(data) and data.endswith(bytes([pad]) * pad):
        return data[:-pad]
    return data


def aes_ecb_decrypt(data: bytes, key: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    decryptor = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return decryptor.update(data) + decryptor.finalize()


def aes_cbc_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return decryptor.update(data) + decryptor.finalize()


def xworm_expand_payload_actual(data: bytes, key: bytes, iv: bytes) -> bytes:
    """Invert the generated PowerShell `_Expand` byte transform and AES-CBC."""
    if len(key) not in {16, 24, 32} or len(iv) != 16 or not data:
        return b""
    transformed = bytearray(data)
    for index, value in enumerate(transformed):
        value ^= iv[index & 15]
        rotate = (key[(index + 7) & 31] % 7) + 1
        value = ((value >> rotate) | ((value << (8 - rotate)) & 0xFF)) & 0xFF
        transformed[index] = value ^ key[index % len(key)] ^ key[(index + 17) & 31]
    try:
        return pkcs7_unpad(aes_cbc_decrypt(bytes(transformed), key, iv))
    except Exception:
        return b""


def dotnet_utf16_strings(data: bytes, min_length: int = 4) -> list[tuple[int, str]]:
    rows: list[tuple[int, str]] = []
    for match in re.finditer(rb"(?:[ -~]\x00){%d,}" % min_length, data):
        try:
            rows.append((match.start(), match.group().decode("utf-16le", "replace")))
        except UnicodeDecodeError:
            pass
    return rows


def dotnet_settings_assignments(data: bytes) -> dict[str, str]:
    """Extract Settings static initializer ldstr -> stsfld pairs when dnfile is available."""
    if dnfile is None:
        return {}
    try:
        pe = dnfile.dnPE(data=data)
    except Exception:
        return {}
    assignments: dict[str, str] = {}
    try:
        type_rows = pe.net.mdtables.TypeDef.rows
        field_rows = pe.net.mdtables.Field.rows
    except Exception:
        return {}
    for type_row in type_rows:
        if str(getattr(type_row, "TypeName", "")) != "Settings":
            continue
        for method_ref in getattr(type_row, "MethodList", []) or []:
            method = getattr(method_ref, "row", method_ref)
            rva = int(getattr(method, "Rva", 0) or 0)
            if not rva:
                continue
            try:
                body = pe.get_data(rva, 8192)
            except Exception:
                continue
            if len(body) < 8:
                continue
            first_word = int.from_bytes(body[:2], "little")
            if first_word & 0x3 == 0x3:
                code_start = (first_word >> 12) * 4
                code_size = int.from_bytes(body[4:8], "little")
            else:
                code_start = 1
                code_size = body[1] >> 2
            code = body[code_start:code_start + code_size]
            position = 0
            pending_string = ""
            while position + 5 <= len(code):
                opcode = code[position]
                if opcode == 0x72:
                    token = int.from_bytes(code[position + 1:position + 5], "little")
                    try:
                        pending_string = pe.net.user_strings.get(token & 0xFFFFFF).value
                    except Exception:
                        pending_string = ""
                    position += 5
                    continue
                if opcode == 0x80 and pending_string:
                    token = int.from_bytes(code[position + 1:position + 5], "little")
                    row_index = token & 0xFFFFFF
                    if 1 <= row_index <= len(field_rows):
                        assignments[str(field_rows[row_index - 1].Name)] = pending_string
                    pending_string = ""
                    position += 5
                    continue
                position += 1
    return assignments


def analyze_xworm_dotnet_config(data: bytes, relative: str, output_dir: Path, handoff_dir: Path | None = None) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    if not data.startswith(b"MZ"):
        return None, None
    assignments = dotnet_settings_assignments(data)
    candidates = [value for _offset, value in dotnet_utf16_strings(data)]
    if dnfile is not None:
        try:
            pe = dnfile.dnPE(data=data)
            heap = pe.net.user_strings.__data__
            position = 1
            heap_candidates: dict[int, str] = {}
            def compressed_int(pos: int) -> tuple[int, int]:
                first = heap[pos]
                if first & 0x80 == 0:
                    return first, pos + 1
                if first & 0xC0 == 0x80 and pos + 1 < len(heap):
                    return ((first & 0x3F) << 8) | heap[pos + 1], pos + 2
                if first & 0xE0 == 0xC0 and pos + 4 < len(heap):
                    return ((first & 0x1F) << 24) | (heap[pos + 1] << 16) | (heap[pos + 2] << 8) | heap[pos + 3], pos + 4
                return -1, pos + 1
            while 0 < position < len(heap):
                length, value_start = compressed_int(position)
                if length <= 0 or value_start + length > len(heap):
                    break
                raw = heap[value_start:value_start + length]
                if raw:
                    try:
                        heap_candidates[position] = raw[:-1].decode("utf-16le", "replace")
                    except Exception:
                        pass
                position = value_start + length
            candidates.extend(heap_candidates.values())
        except Exception:
            pass
    candidates = list(dict.fromkeys(value for value in candidates if 2 <= len(value) <= 512))
    b64_candidates = [value for value in candidates if len(value) >= 16 and len(value) % 4 == 0 and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", value)]
    password_candidates = [value for value in candidates if 4 <= len(value) <= 80 and not re.fullmatch(r"[A-Za-z0-9+/]{16,}={0,2}", value)]
    password_candidates.extend(["U8Rg31V4oj0Zv968", "<Xwormmm>", "Xwormmm", "XWorm"])
    best = {"score": 0, "password": "", "decrypted": {}}
    for password in dict.fromkeys(password_candidates):
        digest = hashlib.md5(password.encode("utf-8")).digest()
        # .NET code allocates 32 bytes, copies the 16-byte MD5 to offset 0,
        # then copies it again to offset 15. The last byte remains zero.
        aes_key = digest[:15] + digest + b"\x00"
        decrypted: dict[str, bytes] = {}
        for encoded in b64_candidates[:80]:
            try:
                encrypted = base64.b64decode(encoded, validate=True)
            except Exception:
                continue
            if len(encrypted) < 16 or len(encrypted) % 16:
                continue
            try:
                plaintext = pkcs7_unpad(aes_ecb_decrypt(encrypted, aes_key))
            except Exception:
                continue
            if not plaintext or sum(byte in b"\t\n\r" or 32 <= byte < 127 for byte in plaintext) / len(plaintext) < 0.85:
                continue
            decrypted[encoded] = plaintext
        score = len(decrypted)
        if score > best["score"]:
            best = {"score": score, "password": password, "decrypted": decrypted}
    if best["score"] < 3:
        return None, None
    field_map: dict[str, str] = {}
    for field_name, encoded in assignments.items():
        plaintext = best["decrypted"].get(encoded)
        if plaintext is not None:
            field_map[field_name] = plaintext.decode("utf-8", "replace")
    decoded_values = [value.decode("utf-8", "replace") for value in best["decrypted"].values()]
    key_phrase = field_map.get("KEY", "")
    delimiter = field_map.get("SPL", "")
    host = field_map.get("Hosts", "") or next((value for value in decoded_values if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", value)), "")
    port_text = field_map.get("Port", "") or next((value for value in decoded_values if re.fullmatch(r"\d{1,5}", value)), "")
    if not key_phrase:
        angled = [value for value in decoded_values if re.fullmatch(r"<[^<>\r\n]{3,64}>", value)]
        delimiter = delimiter or next((value for value in angled if "worm" in value.lower()), "")
        remaining = [value for value in angled if value != delimiter]
        key_phrase = max(remaining, key=len, default="")
    if not delimiter:
        delimiter = next((value for value in decoded_values if value.startswith("<") and value.endswith(">") and value != key_phrase), "<Xwormmm>")
    network_key = hashlib.md5(key_phrase.encode("utf-8")).digest() if key_phrase else b""
    target_dir = handoff_dir or (output_dir / f"xworm_config_{hashlib.sha256(data).hexdigest()[:12]}")
    target_dir.mkdir(parents=True, exist_ok=True)
    controlled = target_dir / "controlled_key_material.txt"
    key_lines = [
        "Controlled XWorm configuration/network key material. Do not redistribute outside the case.",
        f"config_password={best['password']}",
        f"network_key_phrase={key_phrase}",
        f"network_aes_key_md5_phrase_hex={network_key.hex() if network_key else ''}",
        f"message_delimiter={delimiter}",
    ]
    controlled.write_text("\n".join(key_lines) + "\n", encoding="utf-8")
    controlled.chmod(0o600)
    key_candidate = None
    if network_key:
        key_candidate = {"kind": "xworm_network_key", "key_phrase": key_phrase, "key_phrase_sha256": hashlib.sha256(key_phrase.encode("utf-8")).hexdigest(), "network_key_hex": network_key.hex(), "network_key_sha256": hashlib.sha256(network_key).hexdigest(), "delimiter": delimiter, "source": relative}
        try:
            vault_dir = (output_dir.parent / "controlled_key_vault") if output_dir.parent.name == "artifacts" else (output_dir / "controlled_key_vault")
            vault_dir.mkdir(parents=True, exist_ok=True)
            vault = vault_dir / f"xworm_network_key_{hashlib.sha256(network_key).hexdigest()[:12]}.json"
            vault.write_text(json.dumps(key_candidate, ensure_ascii=False, indent=2), encoding="utf-8")
            vault.chmod(0o600)
        except OSError:
            pass
    row = {
        "path": relative,
        "kind": "dotnet_xworm_static_config",
        "config_field_map": {name: ("<key material withheld>" if name in {"KEY", "Mutex"} else value) for name, value in field_map.items()},
        "c2_host": host,
        "c2_port": int(port_text) if port_text.isdigit() else "",
        "version_or_group": field_map.get("Groub", ""),
        "sleep_seconds": field_map.get("Sleep", ""),
        "persistence_artifact_name": field_map.get("USBNM", ""),
        "delimiter_sha256": hashlib.sha256(delimiter.encode("utf-8")).hexdigest() if delimiter else "",
        "network_key_sha256": hashlib.sha256(network_key).hexdigest() if network_key else "",
        "network_key_derivation": "md5(utf8 Settings.KEY) / aes-128-ecb / ascii-decimal-length-nul framing" if network_key else "",
        "config_password_sha256": hashlib.sha256(best["password"].encode("utf-8")).hexdigest(),
        "decrypted_field_count": len(best["decrypted"]),
        "controlled_key_export": str(controlled),
        "severity": "critical",
        "manual_next_step": "XWorm .NET configuration was decrypted statically; no assembly was executed. The controlled key file can be supplied to network_worker via controlled_key_vault or MACDFIR_XWORM_KEYS to decrypt ascii-length-prefixed AES-ECB frames.",
    }
    return row, key_candidate


def analyze_xworm_javascript_loader(path: Path, data: bytes, relative: str, output_dir: Path) -> list[dict[str, Any]]:
    """Statically decode the generated XWorm JavaScript dropper family.

    The implementation recognizes the algorithm structure (custom alphabet,
    256-entry substitution table, custom AES-like inverse rounds, ChaCha-like
    keyed permutation/stream), rather than relying on generated variable names.
    No JavaScript, PowerShell, or .NET payload is executed.
    """
    if path.suffix.lower() not in {".js", ".jse", ".vbs", ".wsf"} and not (b"function" in data and b"split(" in data):
        return []
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = data.decode("utf-8", "replace")
    if len(text) < 10000 or not re.search(r"function\s+\w+\s*\(", text):
        return []
    assignments, scalar_values = js_scalar_values(text)
    int_arrays = {name: js_int_array(expression) for name, expression in assignments.items() if "[" in expression}
    sbox_name = ""
    sbox: list[int] = []
    for name, values in int_arrays.items():
        if len(values) >= 256 and sorted(values[:256]) == list(range(256)):
            sbox_name, sbox = name, values[:256]
            break
    if not sbox:
        return []
    tag_key_name = ""
    tag_key = b""
    key_candidates = [(name, bytes(values[:32])) for name, values in int_arrays.items() if len(values) >= 32 and all(0 <= value <= 255 for value in values[:32])]
    function_names = {match.group(1) for match in re.finditer(r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\(", text)}
    decoder_names = set()
    for name in function_names:
        body = extract_function_body(text, name)
        if ".charAt(" in body and "<<" in body and ">>" not in body[:80] and ("new Array" in body or "push(" in body):
            decoder_names.add(name)
    decoded_calls: list[tuple[str, str, str]] = []
    for call in re.finditer(r"\b([A-Za-z_$][\w$]*)\s*\(\s*([A-Za-z_$][\w$]*)\s*,\s*([A-Za-z_$][\w$]*)\s*\)", text):
        function_name, data_name, alphabet_name = call.groups()
        if function_name not in decoder_names:
            continue
        alphabet = scalar_values.get(alphabet_name, "")
        if len(alphabet) == 16 and len(set(alphabet)) == 16:
            decoded_calls.append((data_name, alphabet_name, alphabet))
    if not decoded_calls:
        return []
    payload_name, alphabet_name, alphabet = max(decoded_calls, key=lambda item: len(scalar_values.get(item[0], "")))
    encoded_payload = scalar_values.get(payload_name, "")
    encoded_key = ""
    key_name = ""
    for data_name, other_alphabet_name, other_alphabet in decoded_calls:
        if data_name == payload_name:
            continue
        decoded = custom_alphabet_decode(scalar_values.get(data_name, ""), other_alphabet)
        if len(decoded) >= 16:
            encoded_key = scalar_values.get(data_name, "")
            key_name = data_name
            alphabet = other_alphabet
            alphabet_name = other_alphabet_name
            break
    blob = custom_alphabet_decode(encoded_payload, alphabet)
    key = custom_alphabet_decode(encoded_key, alphabet)
    key = (key + bytes(32))[:32]
    stage_one = xworm_custom_decrypt(blob, key, sbox) if len(blob) >= 32 else b""
    if not stage_one or not (stage_one.lstrip().startswith(b"\xef\xbb\xbf") or b"function" in stage_one[:4096] or b"param" in stage_one[:4096]):
        # Try any 32-byte integer-array key as a resilience path for generated variants.
        for name, candidate in key_candidates:
            stage_one = xworm_custom_decrypt(blob, candidate, sbox)
            if stage_one and (stage_one.lstrip().startswith(b"\xef\xbb\xbf") or b"function" in stage_one[:4096]):
                key_name = f"{name}(integer-array)"
                break
    if not stage_one:
        return []
    stage_one = stage_one.lstrip(b"\xef\xbb\xbf")
    stage_text = stage_one.decode("utf-8", "replace")
    safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", path.name)[:90]
    digest = hashlib.sha256(data).hexdigest()
    handoff_dir = output_dir / f"javascript_xworm_{safe_name}_{digest[:12]}"
    handoff_dir.mkdir(parents=True, exist_ok=True)
    decrypted_strings: dict[str, str] = {}
    for name, candidate in key_candidates:
        decoded_count = 0
        for variable, expression in assignments.items():
            scalar = scalar_values.get(variable, "")
            compact = re.sub(r"\s+", "", scalar)
            if len(compact) < 32 or len(compact) % 2 or not re.fullmatch(r"[0-9a-fA-F]+", compact):
                continue
            decoded = xworm_custom_decrypt_hex(compact, candidate, sbox)
            try:
                decoded_text = decoded.decode("utf-8")
            except UnicodeDecodeError:
                continue
            if decoded_text and all(char.isprintable() or char in "\r\n\t" for char in decoded_text):
                decrypted_strings[variable] = decoded_text
                decoded_count += 1
        if decoded_count >= 3:
            tag_key_name, tag_key = name, candidate
            break
    reconstructed = stage_text
    replacement_notes: list[dict[str, str]] = []
    for match in re.finditer(r"\.split\((\w+)\)\.join\((\w+)\)", stage_text + text):
        marker_name, filler_name = match.groups()
        marker = scalar_values.get(marker_name, "")
        filler = scalar_values.get(filler_name, "")
        if marker and filler and marker in reconstructed:
            reconstructed = reconstructed.replace(marker, filler)
            replacement_notes.append({"marker_variable": marker_name, "marker": marker, "filler_variable": filler_name, "filler_sha256": hashlib.sha256(filler.encode("utf-8", "replace")).hexdigest(), "filler_chars": str(len(filler))})
    stage_path = handoff_dir / "stage01_decoded_template.ps1"
    stage_path.write_bytes(stage_one)
    reconstructed_path = handoff_dir / "stage02_reconstructed.ps1"
    reconstructed_path.write_text(reconstructed, encoding="utf-8")
    streams: list[dict[str, Any]] = []
    controlled_lines = [
        "Controlled XWorm loader key material. Do not redistribute outside the case.",
        f"javascript_payload_key_name={key_name}",
        f"javascript_payload_key_hex={key.hex()}",
        f"javascript_string_key={tag_key_name}",
        f"javascript_string_key_hex={tag_key.hex() if tag_key else ''}",
    ]
    for stream_name, encoded in re.findall(r"\$([A-Za-z_][\w]*)\s*=\s*Read-StreamConfig\s+'([A-Za-z]+)'", reconstructed):
        stream_index_match = re.search(r"(\d+)$", stream_name)
        stream_index = stream_index_match.group(1) if stream_index_match else str(len(streams) + 1)
        key_match = re.search(r"\$k" + re.escape(stream_index) + r"\s*=\s*([^\r\n;]+)", reconstructed)
        iv_match = re.search(r"\$v" + re.escape(stream_index) + r"\s*=\s*([^\r\n;]+)", reconstructed)
        if not (key_match and iv_match):
            continue
        key_values = [int(item, 0) for item in re.findall(r"0x[0-9a-fA-F]+|\d+", key_match.group(1))]
        iv_values = [int(item, 0) for item in re.findall(r"0x[0-9a-fA-F]+|\d+", iv_match.group(1))]
        stream_key = bytes(key_values)
        stream_iv = bytes(iv_values)
        decoded_stream = powershell_base52_decode(encoded)
        payload = xworm_expand_payload_actual(decoded_stream, stream_key, stream_iv)
        if not payload:
            continue
        extension = ".exe" if payload.startswith(b"MZ") else ".bin"
        payload_path = handoff_dir / f"{stream_name}_decoded{extension}"
        payload_path.write_bytes(payload)
        streams.append({"name": stream_name, "encoded_chars": len(encoded), "decoded_stream_bytes": len(decoded_stream), "payload_bytes": len(payload), "payload_sha256": hashlib.sha256(payload).hexdigest(), "payload_path": str(payload_path), "key": stream_key, "iv": stream_iv, "payload": payload})
        controlled_lines.append(f"{stream_name}_key_hex={stream_key.hex()}")
        controlled_lines.append(f"{stream_name}_iv_hex={stream_iv.hex()}")
    rows: list[dict[str, Any]] = []
    evidence: dict[str, Any] = {"source_path": relative, "source_sha256": digest, "sbox_variable": sbox_name, "payload_variable": payload_name, "key_variable": key_name, "alphabet_variable": alphabet_name, "alphabet_sha256": hashlib.sha256(alphabet.encode()).hexdigest(), "execution_performed": False, "replacement_notes": replacement_notes, "decrypted_string_preview": decrypted_strings}
    rows.append({
        "path": relative,
        "kind": "javascript_custom_alphabet_xworm_dropper",
        "transform": "custom-alphabet-decode/custom-aes-like-cbc/keyed-substitution/stream-unxor/utf8-powershell",
        "payload_variable": payload_name,
        "key_variable": key_name,
        "sbox_variable": sbox_name,
        "encoded_payload_chars": len(encoded_payload),
        "decoded_template_bytes": len(stage_one),
        "decoded_template_sha256": hashlib.sha256(stage_one).hexdigest(),
        "reconstructed_ps1_bytes": len(reconstructed.encode("utf-8")),
        "reconstructed_ps1_sha256": hashlib.sha256(reconstructed.encode("utf-8")).hexdigest(),
        "export_path": str(reconstructed_path),
        "template_export_path": str(stage_path),
        "decrypted_string_preview": decrypted_strings,
        "replacement_notes": replacement_notes,
        "key_sha256": hashlib.sha256(key).hexdigest(),
        "severity": "critical",
        "manual_next_step": "The JavaScript dropper was decoded byte-for-byte without execution. Inspect the reconstructed PowerShell and controlled key material; marker replacements were expanded so embedded encoded streams can be reviewed or replayed safely.",
    })
    dotnet_rows: list[dict[str, Any]] = []
    key_candidates_for_vault: list[dict[str, Any]] = []
    for stream in streams:
        payload = stream["payload"]
        dotnet_summary = dotnet_static_summary(payload, relative + "::" + stream["name"])
        config_row, key_candidate = analyze_xworm_dotnet_config(payload, relative + "::" + stream["name"], output_dir, handoff_dir)
        if key_candidate:
            key_candidates_for_vault.append(key_candidate)
        pe_summary = pe_static_summary(payload)
        row = {
            "path": relative,
            "kind": "powershell_streamconfig_xor_aes_payload",
            "transform": "custom-base52-decode/xor-rotate-pretransform/aes-128-cbc-pkcs7",
            "stream_variable": stream["name"],
            "encoded_chars": stream["encoded_chars"],
            "decoded_stream_bytes": stream["decoded_stream_bytes"],
            "payload_bytes": stream["payload_bytes"],
            "payload_sha256": stream["payload_sha256"],
            "export_path": stream["payload_path"],
            "is_pe": payload.startswith(b"MZ"),
            "dotnet_metadata": dotnet_summary.get("metadata", {}),
            "dotnet_type_preview": dotnet_summary.get("types", [])[:40],
            "dotnet_method_preview": dotnet_summary.get("methods", [])[:60],
            "dotnet_user_string_preview": dotnet_summary.get("user_strings", [])[:80],
            "pe_summary": pe_summary,
            "key_sha256": hashlib.sha256(stream["key"]).hexdigest(),
            "iv_sha256": hashlib.sha256(stream["iv"]).hexdigest(),
            "severity": "critical",
            "manual_next_step": "PowerShell Read-StreamConfig payload was statically decoded without reflection or process hollowing. Review .NET metadata and the controlled per-stream key/IV before using it for config or C2 decryption.",
        }
        if config_row:
            row["xworm_config"] = {key: value for key, value in config_row.items() if key != "controlled_key_export"}
            dotnet_rows.append(config_row)
        rows.append(row)
    rows.extend(dotnet_rows)
    if key_candidates_for_vault:
        controlled_lines.extend("network_key_phrase=" + item["key_phrase"] for item in key_candidates_for_vault if item.get("key_phrase"))
        controlled_lines.extend("network_aes_key_hex=" + item["network_key_hex"] for item in key_candidates_for_vault if item.get("network_key_hex"))
    controlled = handoff_dir / "controlled_key_material.txt"
    if controlled.exists():
        existing = controlled.read_text(encoding="utf-8", errors="replace")
        merged = existing.rstrip("\n") + "\n" + "\n".join(line for line in controlled_lines if line not in existing) + "\n"
        controlled.write_text(merged, encoding="utf-8")
    else:
        controlled.write_text("\n".join(controlled_lines) + "\n", encoding="utf-8")
    controlled.chmod(0o600)
    evidence["streams"] = [{key: (value.hex() if isinstance(value, bytes) and key not in {"payload"} else ("<payload bytes>" if key == "payload" else value)) for key, value in stream.items()} for stream in streams]
    evidence["dotnet_config_rows"] = dotnet_rows
    evidence["network_key_sha256s"] = [item["network_key_sha256"] for item in key_candidates_for_vault]
    evidence_path = handoff_dir / "javascript_xworm_evidence.json"
    evidence_path.write_text(json.dumps(evidence, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    handoff_path = handoff_dir / "ANALYST_HANDOFF.md"
    handoff_path.write_text("\n".join([
        "# XWorm JavaScript analyst handoff",
        "",
        "No JavaScript, PowerShell, .NET assembly, or PE payload was executed.",
        "",
        f"Source SHA256: `{digest}`",
        f"Reconstructed PowerShell: `{reconstructed_path}`",
        f"Payloads decoded: `{len(streams)}`",
        "",
        "Inspect `javascript_xworm_evidence.json` for generated-variable provenance, decrypted API strings, marker replacement hashes, payload hashes, .NET metadata and controlled-key locations. `controlled_key_material.txt` and the case-level `controlled_key_vault` are chmod-600 because they contain reusable network/config keys.",
        "",
        "For post-infection PCAPs, the recovered `network_key_phrase` maps to `md5(utf8 phrase)` and decrypts frames formatted as ASCII decimal length + NUL + AES-128-ECB ciphertext. If the network job ran before this artifact, place/copy the vault JSON into its output or set `MACDFIR_XWORM_KEYS` to the phrase.",
    ]), encoding="utf-8")
    for row in rows:
        row["controlled_key_export"] = str(controlled)
        row["evidence_export"] = str(evidence_path)
        row["analyst_handoff"] = str(handoff_path)
    return rows


def analyze_powershell_layered_loaders(path: Path, data: bytes, relative: str, output_dir: Path) -> list[dict[str, Any]]:
    """Statically decode common layered PowerShell hex/XOR/Base64 loaders.

    No PowerShell or .NET code is executed. Plaintext key bytes are duplicated
    only into a chmod-600 controlled handoff file; ordinary rows carry hashes.
    """
    if path.suffix.lower() != ".ps1" and b"Invoke-" not in data[:2 * 1024 * 1024]:
        return []
    text = data.decode("utf-8", "replace")
    hex_blocks = powershell_hex_heredocs(text)
    if not hex_blocks:
        return []
    cipher_name = ""
    cipher = b""
    key_name = ""
    key = b""
    key_candidates = [(name, value) for name, value in hex_blocks.items() if "key" in name.lower() and len(value) <= 512]
    cipher_candidates = [(name, value) for name, value in hex_blocks.items() if len(value) >= 256 and value not in {candidate[1] for candidate in key_candidates}]
    if key_candidates and cipher_candidates and re.search(r"(?i)(Invoke-HexDecrypt|-bxor|xor)", text):
        key_name, key = key_candidates[0]
        cipher_name, cipher = max(cipher_candidates, key=lambda item: len(item[1]))
    if not cipher or not key:
        return []
    stage_one = xor_repeating(cipher, key)
    if not stage_one.strip():
        return []
    source_sha256 = hashlib.sha256(data).hexdigest()
    safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", path.name)[:90]
    handoff_dir = output_dir / f"powershell_layered_{safe_name}_{source_sha256[:12]}"
    handoff_dir.mkdir(parents=True, exist_ok=True)
    stage_one_path = handoff_dir / "stage01_decoded.ps1"
    stage_one_path.write_bytes(stage_one)
    controlled_key_path = handoff_dir / "controlled_key_material.txt"
    controlled_key_path.write_text("Controlled malware-analysis key material. Do not redistribute outside the case.\nhex-key=" + key.hex() + "\n", encoding="utf-8")
    controlled_key_path.chmod(0o600)
    stage_one_text = stage_one.decode("utf-8", "replace")
    rows: list[dict[str, Any]] = [{
        "path": relative,
        "kind": "powershell_hex_xor_stage",
        "transform": "hex-heredoc/repeating-xor-key/utf8-powershell",
        "cipher_variable": cipher_name,
        "key_variable": key_name,
        "cipher_bytes": len(cipher),
        "key_sha256": hashlib.sha256(key).hexdigest(),
        "decoded_bytes": len(stage_one),
        "decoded_sha256": hashlib.sha256(stage_one).hexdigest(),
        "export_path": str(stage_one_path),
        "controlled_key_export": str(controlled_key_path),
        "severity": "high",
        "manual_next_step": "The decoded PowerShell is exported byte-for-byte and was not executed. Inspect it as text; the key is duplicated only in the chmod-600 controlled handoff file because it is reusable malware-analysis material.",
    }]

    evidence: dict[str, Any] = {
        "source_path": relative,
        "source_sha256": source_sha256,
        "stages": [dict(rows[0])],
        "execution_performed": False,
    }

    assignments = powershell_scalar_assignments(stage_one_text)
    key_text_name = ""
    key_text = ""
    for name, value in assignments.items():
        if "key" in name.lower() and 2 <= len(value) <= 200:
            key_text_name, key_text = name, value
            break
    payload_name = ""
    encoded_payload = ""
    for name, value in sorted(assignments.items(), key=lambda item: -len(item[1])):
        compact = re.sub(r"\s+", "", value)
        if len(compact) >= 100 and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", compact):
            payload_name, encoded_payload = name, compact
            break
    assembly_bytes = b""
    loader_transform = ""
    if key_text and encoded_payload and re.search(r"(?i)(FromBase64String|-bxor|xor)", stage_one_text):
        try:
            encrypted = base64.b64decode(encoded_payload, validate=True)
            xored = xor_repeating(encrypted, key_text.encode("utf-8"))
        except Exception:
            encrypted = b""
            xored = b""
        if xored:
            loader_transform = "base64-decode/repeating-xor-key"
            assembly_bytes = xored if xored.startswith(b"MZ") else b""
            nested = compact_base64_decode(xored)
            if nested and nested.startswith(b"MZ"):
                assembly_bytes = nested
                loader_transform += "/base64-decode"
            elif not assembly_bytes and len(xored) >= 512:
                assembly_bytes = xored
        if assembly_bytes:
            assembly_path = handoff_dir / "stage02_reflection_loader.bin"
            assembly_path.write_bytes(assembly_bytes)
            with controlled_key_path.open("a", encoding="utf-8") as handle:
                handle.write("stage02-key-" + key_text_name + "=" + key_text + "\n")
            controlled_key_path.chmod(0o600)
            dotnet_summary = dotnet_static_summary(assembly_bytes, relative + "::stage02_reflection_loader")
            pe_summary = pe_static_summary(assembly_bytes)
            row = {
                "path": relative,
                "kind": "powershell_base64_xor_reflection_loader",
                "transform": loader_transform,
                "encoded_variable": payload_name,
                "key_variable": key_text_name,
                "encoded_bytes": len(encoded_payload),
                "key_sha256": hashlib.sha256(key_text.encode("utf-8")).hexdigest(),
                "decoded_bytes": len(assembly_bytes),
                "decoded_sha256": hashlib.sha256(assembly_bytes).hexdigest(),
                "export_path": str(assembly_path),
                "controlled_key_export": str(controlled_key_path),
                "is_pe": assembly_bytes.startswith(b"MZ"),
                "is_dotnet": bool(dotnet_summary),
                "dotnet_metadata": dotnet_summary.get("metadata", {}),
                "dotnet_type_preview": dotnet_summary.get("types", [])[:40],
                "dotnet_method_preview": dotnet_summary.get("methods", [])[:60],
                "dotnet_user_string_preview": dotnet_summary.get("user_strings", [])[:80],
                "pe_summary": pe_summary,
                "severity": "critical",
                "manual_next_step": "Reflection loader bytes were statically recovered without execution. Review .NET metadata/user strings and method RVAs in the handoff before assuming invocation semantics; the controlled key file is chmod-600.",
            }
            rows.append(row)
            evidence["stages"].append({key: value for key, value in row.items() if key not in {"dotnet_user_string_preview", "pe_summary"}})
            evidence["dotnet_summary"] = dotnet_summary

    embedded_rows = []
    byte_array_pattern = re.compile(r"(?is)\[\s*Byte\s*\[\s*\]\s*\]\s*\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\(([\d,\s]{100,12000000})\)")
    for array_index, match in enumerate(byte_array_pattern.finditer(stage_one_text), 1):
        numbers = re.findall(r"\d+", match.group(2))
        if len(numbers) < 32 or len(numbers) > 2_000_000:
            continue
        try:
            values = [int(number) for number in numbers]
        except ValueError:
            continue
        if any(value < 0 or value > 255 for value in values[:1000]):
            continue
        payload = bytes(values)
        if len(payload) < 256:
            continue
        extension = ".exe" if payload.startswith(b"MZ") else ".bin"
        payload_path = handoff_dir / f"embedded_payload_{array_index}{extension}"
        payload_path.write_bytes(payload)
        pe_summary = pe_static_summary(payload)
        row = {
            "path": relative,
            "kind": "powershell_embedded_byte_array_payload",
            "transform": "powershell-decimal-byte-array",
            "byte_array_variable": match.group(1),
            "array_index": array_index,
            "decoded_bytes": len(payload),
            "decoded_sha256": hashlib.sha256(payload).hexdigest(),
            "export_path": str(payload_path),
            "is_pe": payload.startswith(b"MZ"),
            "pe_summary": pe_summary,
            "severity": "critical" if payload.startswith(b"MZ") else "high",
            "manual_next_step": "Embedded byte array recovered byte-for-byte without invocation. Validate PE headers/imports and the loader invocation target before attributing process hollowing or injection behavior.",
        }
        rows.append(row)
        embedded_rows.append({key: value for key, value in row.items() if key != "pe_summary"})
        evidence.setdefault("embedded_payloads", []).append({"row": embedded_rows[-1], "pe_summary": pe_summary})
    target_names = sorted(set(re.findall(r"(?i)\b(aspnet_compiler|regasm|regsvcs|msbuild|installutil|svchost|notepad|explorer)(?:\.exe)?\b", stage_one_text)))
    target_processes = [name if name.lower().endswith(".exe") else name + ".exe" for name in target_names[:20]]
    target_processes.extend(sorted(set(re.findall(r"[A-Za-z]:\\Windows\\Microsoft\.NET\\[^'\"\r\n]{5,180}", stage_one_text)))[:10])
    target_processes = list(dict.fromkeys(target_processes))[:20]
    behaviors = []
    if re.search(r"(?i)Reflection\.Assembly.*Load|Invoke-AssemblyMethod", stage_one_text):
        behaviors.append("dotnet_reflection_assembly_load")
    if re.search(r"(?i)Test-ProcessRunning|Get-Process", stage_one_text):
        behaviors.append("process_execution_monitoring")
    if re.search(r"(?i)Start-Sleep", stage_one_text):
        behaviors.append("polling_loop")
    if target_processes:
        behaviors.append("process_hollowing_or_injection_target_candidate")
    for row in rows:
        row["behaviors"] = behaviors
        row["target_process_candidates"] = target_processes
    evidence["behaviors"] = behaviors
    evidence["target_process_candidates"] = target_processes
    evidence["stages_total"] = len(rows)
    evidence_path = handoff_dir / "powershell_layered_evidence.json"
    evidence_path.write_text(json.dumps(evidence, ensure_ascii=False, indent=2), encoding="utf-8")
    handoff_path = handoff_dir / "ANALYST_HANDOFF.md"
    handoff_path.write_text("\n".join([
        "# Layered PowerShell analyst handoff",
        "",
        "No PowerShell, .NET assembly, or embedded PE was executed.",
        "",
        "Stages: `" + " -> ".join(row["kind"] for row in rows) + "`",
        "Behaviors: `" + ", ".join(behaviors) + "`",
        "Target process candidates: `" + ", ".join(target_processes) + "`" if target_processes else "No target process candidate decoded.",
        "",
        "Inspect `powershell_layered_evidence.json` for exact hashes, transforms, export paths, .NET metadata, PE import summaries and invocation context. `controlled_key_material.txt` is chmod-600 because it contains reusable malware-analysis keys.",
        "",
    ]), encoding="utf-8")
    for row in rows:
        row["evidence_export"] = str(evidence_path)
        row["analyst_handoff"] = str(handoff_path)
    return rows

def target_files(input_path: Path) -> list[Path]:
    if input_path.is_file():
        return [input_path]
    files = []
    for path in sorted(input_path.rglob("*")):
        if not path.is_file() or ".git" in path.parts:
            continue
        suffix = path.suffix.lower()
        include = suffix in ANALYSIS_EXTENSIONS or path.name.lower().endswith((".exe", ".dll", ".apk"))
        if not include:
            try:
                with path.open("rb") as handle:
                    sample = handle.read(1024)
                    first = sample[:4]
                    lowered_sample = sample.lower()
                    macho_magics = {b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf", b"\xbe\xba\xfe\xca", b"\xbf\xba\xfe\xca"}
                    scriptish_text = any(token in lowered_sample for token in (b"do shell script", b"osascript", b"property ", b"on run", b"curl ", b"powershell", b"invoke-expression"))
                    plistish_text = b"<plist" in lowered_sample or sample.lstrip().startswith(b"bplist00")
                    htmlish_text = b"<html" in lowered_sample or b"<iframe" in lowered_sample or b"<!doctype html" in lowered_sample
                    encodedish = sample.lstrip().lstrip(b"\xef\xbb\xbf")[:3].startswith(b"=")
                    if suffix in {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp"} and not encodedish:
                        try:
                            with path.open("rb") as tail_handle:
                                tail_handle.seek(max(0, path.stat().st_size - 3000))
                                tail_bytes = tail_handle.read()
                            encodedish = b"baseend" in tail_bytes.lower()
                        except OSError:
                            pass
                    include = first.startswith((b"MZ", b"#!")) or first in {b"\x7fELF", b"PK\x03\x04"} or first in macho_magics or plistish_text or htmlish_text or encodedish or (suffix in {".txt", ".applescript", ".scpt", ".msh", ".hta"} and (scriptish_text or suffix in {".msh", ".hta"}))
            except OSError:
                include = False
        if include:
            files.append(path)
        if len(files) >= 300:
            break
    return files


def analyze_python_source_transforms(path: Path, data: bytes, relative: str, output_dir: Path) -> list[dict[str, Any]]:
    if path.suffix.lower() not in {".py", ".ps1", ".js", ".vbs", ".sh", ".bat", ".cmd"} and b"fromhex" not in data[:2 * 1024 * 1024]:
        return []
    rows: list[dict[str, Any]] = []
    text = data.decode("utf-8", "replace")
    hex_candidates = []
    for match in re.finditer(r"(?is)(?:fromhex\(['\"]|[^0-9a-fA-F])([0-9a-fA-F]{160,2000000})", text):
        candidate = match.group(1)
        if len(candidate) % 2:
            candidate = candidate[:-1]
        if candidate.lower().startswith(("789c", "78da", "7801")):
            hex_candidates.append((match.start(1), candidate))
        elif len(candidate) >= 400 and candidate.lower().startswith("789c"):
            hex_candidates.append((match.start(1), candidate))
    seen_payloads = set()
    safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", path.name)[:100]
    for index, (offset, hex_text) in enumerate(hex_candidates[:8]):
        try:
            compressed = bytes.fromhex(hex_text)
            decompressed = zlib.decompress(compressed)
        except Exception:
            continue
        digest = hashlib.sha256(decompressed).hexdigest()
        if digest in seen_payloads:
            continue
        seen_payloads.add(digest)
        export_path = output_dir / f"python_zlib_hex_{safe_name}_{index}.bin"
        export_path.write_bytes(decompressed)
        strings = extract_strings(decompressed, limit=200)
        interesting = [value for value in strings if interesting_string(value)][:40]
        row = {
            "path": relative,
            "kind": "python_zlib_hex_payload",
            "transform": "hex-decode/zlib-decompress",
            "hex_offset": offset,
            "compressed_size": len(compressed),
            "decompressed_size": len(decompressed),
            "sha256": digest,
            "export_path": str(export_path),
            "string_count": len(strings),
            "interesting_strings": interesting,
            "python_markers": sorted(set(token for token in ("exec", "eval", "compile", "marshal", "pickle", "zlib", "base64", "AES", "Crypto", "__builtins__") if token.encode() in decompressed)),
            "manual_next_step": "Inspect the exported decompressed Python payload as text before executing it. Obfuscated malware often requires a sandboxed AST/pickle/marshal hook; the export preserves exact bytes and strings for that manual continuation.",
        }
        rows.append(row)
    return rows


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: reverse_worker.py input output_dir", file=sys.stderr)
        return 2
    input_path = Path(sys.argv[1]).expanduser().resolve()
    output_dir = Path(sys.argv[2])
    output_dir.mkdir(parents=True, exist_ok=True)
    file_rows = []
    import_rows = []
    string_rows = []
    xor_rows = []
    document_rows = []
    metadata_rows = []
    rsa_rows = scan_rsa_material(input_path, output_dir) if scan_rsa_material is not None else []
    pyc_rows=[]
    python_transform_rows=[]
    powershell_transform_rows=[]
    javascript_transform_rows=[]
    dotnet_config_rows=[]
    launchd_rows=[]
    cmd_splice_rows=[]
    html_injection_rows=[]
    meshagent_rows=[]
    applescript_rows=[]
    abused_tooling_rows=[]
    encoded_container_rows=[]
    sideloading_rows=[]
    dotnet_rows=[]
    macho_rows=[]
    script_rows=[]
    shell_decoded_rows=[]
    errors = []
    xor_file_budget = 20
    for path in target_files(input_path):
        relative = path.name if input_path.is_file() else path.relative_to(input_path).as_posix()
        try:
            size = path.stat().st_size
            if size > MAX_FILE_BYTES:
                continue
            data = path.read_bytes()
        except OSError as exc:
            errors.append({"path": relative, "error": str(exc)[:300]})
            continue
        kind = kind_for(path, data)
        row = {"path": relative, "kind": kind, "size_bytes": size, "sha256": hashlib.sha256(data).hexdigest(), "entropy": entropy(data[:1024 * 1024])}
        strings = extract_strings(data)
        interesting = [value for value in strings if interesting_string(value)]
        if kind == "pe":
            info, imports = analyze_pe(path, data)
            row.update(info)
            for item in imports:
                item["path"] = relative
                import_rows.append(item)
            dotnet_rows.extend(analyze_dotnet(path, data, relative))
            config_row, _key_candidate = analyze_xworm_dotnet_config(data, relative, output_dir)
            if config_row:
                dotnet_config_rows.append(config_row)
        elif kind == "apk":
            info, imports = analyze_apk(path)
            row.update(info)
            for item in imports:
                item["path"] = relative
                import_rows.append(item)
        elif kind == "macho":
            info = analyze_macho(data)
            row.update({key: value for key, value in info.items() if key != "architectures"})
            row["macho_behavior_tags"] = macho_behavior_tags(strings, info)
            row["manual_next_step"] = "Mach-O metadata is static evidence only. Use slice offsets, section entropy, UUID, linked dylibs and undefined symbols to continue in a disassembler on macOS/Linux; high entropy plus low imports suggests packing/obfuscation but does not prove maliciousness."
            for slice_index, arch in enumerate(info.get("architectures") or [], 1):
                macho_row = {"path": relative, "sha256": row["sha256"], "slice_index": slice_index, **{key: value for key, value in arch.items() if key not in {"sections", "dylibs", "undefined_imports"}}}
                macho_row["sections"] = arch.get("sections", [])[:30]
                macho_row["dylib_names"] = arch.get("dylib_names", [])
                macho_row["undefined_import_preview"] = arch.get("undefined_imports", [])[:80]
                macho_rows.append(macho_row)
            for arch in info.get("architectures") or []:
                for function in (arch.get("undefined_imports") or [])[:1000]:
                    import_rows.append({"path": relative, "dll": "macho-dynamic-symbol", "function": function, "ordinal": "", "iat": ""})
        elif kind == "python_bytecode":
            info, parsed_pyc_rows = analyze_pyc(path, data, relative, output_dir)
            row.update(info)
            pyc_rows.extend(parsed_pyc_rows)
        elif kind in {"pdf", "docx", "xlsx", "pptx", "email", "calendar"}:
            if kind == "pdf":
                metadata, texts = pdf_document(path)
            elif kind in {"docx", "xlsx", "pptx"}:
                metadata, texts = office_document(path)
            elif kind == "email":
                metadata, texts = email_document(path)
            else:
                metadata, texts = calendar_document(path)
            metadata_rows.append({"path": relative, "kind": kind, "metadata": metadata})
            if texts:
                document_rows.append({"path": relative, "kind": kind, "part_index": 0, "text": "".join(texts)[:50000]})
            for index, text in enumerate(texts[:200], 1):
                document_rows.append({"path": relative, "kind": kind, "part_index": index, "text": text[:50000]})
        for index, value in enumerate(strings[:1000], 1):
            if interesting_string(value):
                string_rows.append({"path": relative, "kind": kind, "string_index": index, "value": value[:1000], "offset": locate_string_offset(data, value[:1000]), "categories": classify_interesting_string(value), "urls": URL_RE.findall(value)[:5], "ips": IP_RE.findall(value)[:5], "manual_next_step": "Use offset plus PE entrypoint/section table in reverse_files.jsonl to locate this string in a disassembler; categories prioritize PowerShell/self-delete/key/flag evidence without claiming semantic reverse engineering."})
        if kind == "binary" and xor_file_budget > 0 and size <= MAX_XOR_BYTES * 4:
            xor_file_budget -= 1
            for item in xor_candidates(data):
                item["path"] = relative
                xor_rows.append(item)
        python_transform_rows.extend(analyze_python_source_transforms(path, data, relative, output_dir))
        powershell_transform_rows.extend(analyze_powershell_layered_loaders(path, data, relative, output_dir))
        javascript_transform_rows.extend(analyze_xworm_javascript_loader(path, data, relative, output_dir))
        launchd_rows.extend(analyze_launchd_plist_persistence(path, data, relative))
        cmd_splice_rows.extend(analyze_cmd_variable_splicing(path, data, relative))
        html_injection_rows.extend(analyze_html_injection(path, data, relative))
        meshagent_rows.extend(analyze_meshagent_config(path, data, relative))
        applescript_rows.extend(analyze_applescript_charid_layers(path, data, relative, output_dir))
        abused_tooling_rows.extend(analyze_abused_legitimate_tooling(path, data, relative))
        encoded_container_rows.extend(analyze_encoded_payload_containers(path, data, relative, output_dir))
        script_rows.extend(analyze_shell_script_behavior(path, data, relative))
        decoded_shell_rows, _resolved_shell_text = static_decode_openssl_shell_payloads(data.decode("utf-8", "replace"), output_dir, relative)
        shell_decoded_rows.extend(decoded_shell_rows)
        for decoded_row in decoded_shell_rows:
            export_path = Path(str(decoded_row.get("export_path") or ""))
            if export_path.is_file():
                try:
                    decoded_data = export_path.read_bytes()
                except OSError:
                    continue
                for behavior_row in analyze_shell_script_behavior(export_path, decoded_data, relative + "::" + export_path.name):
                    behavior_row["decoded_from"] = relative
                    behavior_row["decoded_transform"] = decoded_row.get("transform", "")
                    script_rows.append(behavior_row)
        row["string_count"] = len(strings)
        row["interesting_string_count"] = len(interesting)
        file_rows.append(row)
    sideloading_rows.extend(analyze_dll_sideloading_directories([{"relative": (p2.name if input_path.is_file() else p2.relative_to(input_path).as_posix())} for p2 in target_files(input_path)]))
    tables = {
        "reverse_files.jsonl": file_rows,
        "reverse_imports.jsonl": import_rows,
        "reverse_strings.jsonl": string_rows,
        "reverse_xor_candidates.jsonl": xor_rows,
        "document_text.jsonl": document_rows,
        "document_metadata.jsonl": metadata_rows,
        "reverse_rsa.jsonl": rsa_rows,
        "python_bytecode.jsonl": pyc_rows,
        "reverse_dotnet.jsonl": dotnet_rows,
        "reverse_python_transforms.jsonl": python_transform_rows,
        "reverse_powershell_transforms.jsonl": powershell_transform_rows,
        "reverse_javascript_transforms.jsonl": javascript_transform_rows,
        "reverse_dotnet_config.jsonl": dotnet_config_rows,
        "reverse_launchd_persistence.jsonl": launchd_rows,
        "reverse_cmd_splicing.jsonl": cmd_splice_rows,
        "reverse_html_injection.jsonl": html_injection_rows,
        "reverse_meshagent_config.jsonl": meshagent_rows,
        "reverse_applescript_decode.jsonl": applescript_rows,
        "reverse_abused_tooling.jsonl": abused_tooling_rows,
        "reverse_encoded_payloads.jsonl": encoded_container_rows,
        "reverse_dll_sideloading.jsonl": sideloading_rows,
        "reverse_macho.jsonl": macho_rows,
        "reverse_script_behavior.jsonl": script_rows,
        "reverse_shell_decoded.jsonl": shell_decoded_rows,
    }
    for filename, rows in tables.items():
        write_jsonl(output_dir / filename, rows)
    write_reverse_handoff(output_dir, file_rows, macho_rows, script_rows, shell_decoded_rows)
    summary = {"status": "completed", "files": len(file_rows), "imports": len(import_rows), "interesting_strings": len(string_rows), "xor_candidates": len(xor_rows), "document_text_rows": len(document_rows), "rsa_rows": len(rsa_rows), "python_bytecode_rows": len(pyc_rows), "python_transform_rows": len(python_transform_rows), "powershell_transform_rows": len(powershell_transform_rows), "javascript_transform_rows": len(javascript_transform_rows), "dotnet_config_rows": len(dotnet_config_rows), "launchd_rows": len(launchd_rows), "dotnet_rows": len(dotnet_rows), "macho_rows": len(macho_rows), "script_behavior_rows": len(script_rows), "shell_decoded_rows": len(shell_decoded_rows), "errors": len(errors)}
    (output_dir / "summary.json").write_text(json.dumps({**summary, "error_rows": errors[:100]}, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

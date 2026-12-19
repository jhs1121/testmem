from __future__ import annotations

import io
import json
import dis
import hashlib
import marshal
import types
import contextlib
import math
import re
import sys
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
ANALYSIS_EXTENSIONS = {".exe", ".dll", ".sys", ".apk", ".elf", ".so", ".bin", ".pdf", ".docx", ".xlsx", ".pptx", ".eml", ".ics", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".py", ".pyc", ".sh"}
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
                    first = handle.read(4)
                    include = first.startswith(b"MZ") or first in {b"\x7fELF", b"PK\x03\x04"}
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
    dotnet_rows=[]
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
        row = {"path": relative, "kind": kind, "size_bytes": size, "entropy": entropy(data[:1024 * 1024])}
        strings = extract_strings(data)
        interesting = [value for value in strings if interesting_string(value)]
        if kind == "pe":
            info, imports = analyze_pe(path, data)
            row.update(info)
            for item in imports:
                item["path"] = relative
                import_rows.append(item)
            dotnet_rows.extend(analyze_dotnet(path, data, relative))
        elif kind == "apk":
            info, imports = analyze_apk(path)
            row.update(info)
            for item in imports:
                item["path"] = relative
                import_rows.append(item)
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
        row["string_count"] = len(strings)
        row["interesting_string_count"] = len(interesting)
        file_rows.append(row)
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
    }
    for filename, rows in tables.items():
        write_jsonl(output_dir / filename, rows)
    summary = {"status": "completed", "files": len(file_rows), "imports": len(import_rows), "interesting_strings": len(string_rows), "xor_candidates": len(xor_rows), "document_text_rows": len(document_rows), "rsa_rows": len(rsa_rows), "python_bytecode_rows": len(pyc_rows), "python_transform_rows": len(python_transform_rows), "dotnet_rows": len(dotnet_rows), "errors": len(errors)}
    (output_dir / "summary.json").write_text(json.dumps({**summary, "error_rows": errors[:100]}, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

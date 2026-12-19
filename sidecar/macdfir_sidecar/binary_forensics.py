from __future__ import annotations

import json
import re
import shutil
import struct
import subprocess
from pathlib import Path
from typing import Any

from .db import connect, get_case_id, utc_now
from .evidence import get_evidence
from .firmware import ascii_strings, entropy, scan_firmware_bytes
from .jobs import create_job, update_job

ELF_MACHINES = {0: "No machine", 3: "x86", 8: "MIPS", 20: "PPC", 21: "PPC64", 40: "ARM", 42: "SuperH", 50: "IA-64", 62: "x86-64", 183: "AArch64", 243: "RISC-V"}
ELF_TYPES = {1: "relocatable", 2: "executable", 3: "shared object/PIE", 4: "core dump"}
PE_MACHINES = {0x014C: "x86", 0x0200: "IA64", 0x8664: "x86-64", 0x01C0: "ARM", 0x01C4: "ARMv7", 0xAA64: "ARM64"}
PACKER_MARKERS = [
    ("UPX", ["UPX!", "UPX0", "UPX1", "$Info: This file is packed with the UPX"]),
    ("PyInstaller", ["pyinstaller", "_MEIPASS", "PYZ-00.pyz"]),
    ("PyArmor", ["pyarmor", "__pyarmor__", "pytransform"]),
    ("VMProtect", ["vmp0", "vmp1", "VMProtect"]),
    ("Themida/WinLicense", ["themida", "winlicense", ".themida"]),
    ("Enigma Protector", ["enigma", ".enigma"]),
    ("Nullsoft/NSIS", ["NullsoftInst", "NSIS"]),
    ("Inno Setup", ["Inno Setup", "JR.Inno.Setup"]),
]


def unpack(fmt: str, data: bytes, offset: int, endian: str) -> tuple[Any, ...]:
    return struct.unpack_from(endian + fmt, data, offset)


def parse_elf(data: bytes) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    if not data.startswith(b"\x7fELF") or len(data) < 64:
        return {}, []
    elf_class = data[4]
    endian = "<" if data[5] == 1 else ">"
    if elf_class == 1:
        header = unpack("HHIIIIIHHHHHH", data, 16, endian)
        (elf_type, machine, version, entry, phoff, shoff, flags, ehsize, phentsize, phnum, shentsize, shnum, shstrndx) = header
        section_fmt = "IIIIIIIIII"
    else:
        header = unpack("HHIQQQIHHHHHH", data, 16, endian)
        (elf_type, machine, version, entry, phoff, shoff, flags, ehsize, phentsize, phnum, shentsize, shnum, shstrndx) = header
        section_fmt = "IIQQQQIIQQ"
    raw_sections = []
    if shoff and shentsize and shnum < 20000 and shoff + shentsize * shnum <= len(data):
        for index in range(shnum):
            try:
                values = unpack(section_fmt, data, shoff + index * shentsize, endian)
            except struct.error:
                break
            raw_sections.append(values)
    sections = []
    if raw_sections and shstrndx < len(raw_sections):
        str_header = raw_sections[shstrndx]
        str_offset = int(str_header[4])
        str_size = int(str_header[5])
        string_table = data[str_offset:str_offset + str_size]
        for index, values in enumerate(raw_sections):
            name_offset = int(values[0])
            end = string_table.find(b"\x00", name_offset)
            name = string_table[name_offset:end].decode("utf-8", "replace") if 0 <= name_offset < len(string_table) and end >= 0 else ""
            sections.append({
                "kind": "elf_section",
                "index": index,
                "name": name,
                "type": int(values[1]),
                "flags": hex(int(values[2])),
                "address": hex(int(values[3])),
                "offset": int(values[4]),
                "size": int(values[5]),
                "entropy": entropy(data[int(values[4]):int(values[4]) + min(int(values[5]), 1024 * 1024)]) if int(values[4]) < len(data) else 0,
            })
    header_row = {
        "kind": "elf_header",
        "class": "ELF64" if elf_class == 2 else "ELF32" if elf_class == 1 else str(elf_class),
        "endianness": "little" if endian == "<" else "big",
        "elf_type": ELF_TYPES.get(elf_type, str(elf_type)),
        "machine": ELF_MACHINES.get(machine, str(machine)),
        "entrypoint": hex(entry),
        "program_headers": phnum,
        "sections": shnum,
        "stripped_likely": not any(section.get("name") == ".symtab" for section in sections),
    }
    return header_row, sections


def parse_pe(data: bytes) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    if len(data) < 0x40 or not data.startswith(b"MZ"):
        return {}, []
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset + 24 > len(data) or data[pe_offset:pe_offset + 4] != b"PE\x00\x00":
        return {"kind": "pe_header", "error": "missing PE signature", "pe_offset": hex(pe_offset)}, []
    machine, section_count, timestamp, symbols_ptr, symbols_count, optional_size, characteristics = struct.unpack_from("<HHIIIHH", data, pe_offset + 4)
    optional_offset = pe_offset + 24
    magic = struct.unpack_from("<H", data, optional_offset)[0] if optional_offset + 2 <= len(data) else 0
    entrypoint = struct.unpack_from("<I", data, optional_offset + 16)[0] if optional_offset + 20 <= len(data) else 0
    image_base = 0
    subsystem = 0
    try:
        if magic == 0x20B:
            image_base = struct.unpack_from("<Q", data, optional_offset + 24)[0]
            subsystem = struct.unpack_from("<H", data, optional_offset + 68)[0]
        elif magic == 0x10B:
            image_base = struct.unpack_from("<I", data, optional_offset + 28)[0]
            subsystem = struct.unpack_from("<H", data, optional_offset + 68)[0]
    except struct.error:
        pass
    sections = []
    section_offset = optional_offset + optional_size
    for index in range(min(section_count, 200)):
        offset = section_offset + index * 40
        if offset + 40 > len(data):
            break
        name = data[offset:offset + 8].split(b"\x00", 1)[0].decode("ascii", "replace")
        virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from("<IIII", data, offset + 8)
        sections.append({"kind": "pe_section", "index": index, "name": name, "virtual_address": hex(virtual_address), "virtual_size": virtual_size, "raw_offset": raw_offset, "raw_size": raw_size, "entropy": entropy(data[raw_offset:raw_offset + min(raw_size, 1024 * 1024)]) if raw_offset < len(data) else 0})
    header = {
        "kind": "pe_header",
        "machine": PE_MACHINES.get(machine, hex(machine)),
        "sections": section_count,
        "compile_timestamp": timestamp,
        "entrypoint_rva": hex(entrypoint),
        "image_base": hex(image_base),
        "optional_magic": hex(magic),
        "subsystem": subsystem,
        "characteristics": hex(characteristics),
        "dotnet_likely": b"_CorExeMain" in data or b"BSJB" in data,
        "stripped_likely": symbols_count == 0,
    }
    import_rows = parse_pe_imports(data, sections, optional_offset, magic, image_base)
    tls_rows = parse_pe_tls_callbacks(data, sections, optional_offset, magic, image_base)
    return header, sections + import_rows + tls_rows


def pe_section_maps(sections: list[dict[str, Any]]) -> list[tuple[int, int, int, int]]:
    mapping = []
    for section in sections:
        try:
            mapping.append((int(str(section.get("virtual_address")), 16), int(section.get("virtual_size") or 0), int(section.get("raw_offset") or 0), int(section.get("raw_size") or 0)))
        except (TypeError, ValueError):
            continue
    return mapping


def pe_rva_to_offset(mapping: list[tuple[int, int, int, int]], rva: int) -> int | None:
    for virtual_address, virtual_size, raw_offset, raw_size in mapping:
        span = max(virtual_size, raw_size)
        if virtual_address <= rva < virtual_address + span:
            return raw_offset + (rva - virtual_address)
    return None


def read_c_string(data: bytes, offset: int, limit: int = 260) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + limit))
    if end < 0:
        end = min(len(data), offset + limit)
    return data[offset:end].decode("ascii", "replace")


def parse_pe_imports(data: bytes, sections: list[dict[str, Any]], optional_offset: int, magic: int, image_base: int) -> list[dict[str, Any]]:
    mapping = pe_section_maps(sections)
    directory_offset = optional_offset + (112 if magic == 0x20B else 96)
    rows: list[dict[str, Any]] = []
    if directory_offset + 8 * 10 > len(data):
        return rows
    import_rva, import_size = struct.unpack_from("<II", data, directory_offset + 8)
    if not import_rva:
        return rows
    descriptor_offset = pe_rva_to_offset(mapping, import_rva)
    if descriptor_offset is None:
        return rows
    thunk_size = 8 if magic == 0x20B else 4
    ordinal_flag = 0x8000000000000000 if magic == 0x20B else 0x80000000
    thunk_fmt = "<Q" if magic == 0x20B else "<I"
    for descriptor_index in range(512):
        offset = descriptor_offset + descriptor_index * 20
        if offset + 20 > len(data):
            break
        original_first_thunk, _time_stamp, _forwarder, name_rva, first_thunk = struct.unpack_from("<IIIII", data, offset)
        if not any((original_first_thunk, name_rva, first_thunk)):
            break
        name_offset = pe_rva_to_offset(mapping, name_rva)
        dll = read_c_string(data, name_offset) if name_offset is not None else ""
        thunk_rva = original_first_thunk or first_thunk
        thunk_offset = pe_rva_to_offset(mapping, thunk_rva)
        functions: list[dict[str, Any]] = []
        if thunk_offset is not None:
            for thunk_index in range(2048):
                entry_offset = thunk_offset + thunk_index * thunk_size
                if entry_offset + thunk_size > len(data):
                    break
                try:
                    thunk_value = struct.unpack_from(thunk_fmt, data, entry_offset)[0]
                except struct.error:
                    break
                if thunk_value == 0:
                    break
                if thunk_value & ordinal_flag:
                    functions.append({"ordinal": thunk_value & 0xFFFF, "name": ""})
                    continue
                hint_name_offset = pe_rva_to_offset(mapping, int(thunk_value))
                if hint_name_offset is None or hint_name_offset + 2 >= len(data):
                    continue
                hint = struct.unpack_from("<H", data, hint_name_offset)[0]
                function_name = read_c_string(data, hint_name_offset + 2)
                functions.append({"hint": hint, "name": function_name})
        rows.append({"kind": "pe_import", "dll": dll, "dll_lower": dll.lower(), "functions": functions[:2048], "function_count": len(functions), "descriptor_index": descriptor_index})
    return rows


def parse_pe_tls_callbacks(data: bytes, sections: list[dict[str, Any]], optional_offset: int, magic: int, image_base: int) -> list[dict[str, Any]]:
    mapping = pe_section_maps(sections)
    directory_offset = optional_offset + (112 if magic == 0x20B else 96)
    if directory_offset + 8 * 10 > len(data):
        return []
    tls_rva, _tls_size = struct.unpack_from("<II", data, directory_offset + 8 * 9)
    if not tls_rva:
        return []
    tls_offset = pe_rva_to_offset(mapping, tls_rva)
    if tls_offset is None:
        return []
    try:
        if magic == 0x20B:
            callbacks_va = struct.unpack_from("<Q", data, tls_offset + 24)[0]
            pointer_size = 8
            pointer_fmt = "<Q"
        else:
            callbacks_va = struct.unpack_from("<I", data, tls_offset + 12)[0]
            pointer_size = 4
            pointer_fmt = "<I"
    except struct.error:
        return []
    if not callbacks_va:
        return []
    callbacks_rva = callbacks_va - image_base if callbacks_va >= image_base else callbacks_va
    callbacks_offset = pe_rva_to_offset(mapping, callbacks_rva)
    if callbacks_offset is None:
        return []
    callbacks = []
    for index in range(256):
        entry = callbacks_offset + index * pointer_size
        if entry + pointer_size > len(data):
            break
        value = struct.unpack_from(pointer_fmt, data, entry)[0]
        if value == 0:
            break
        callbacks.append(hex(value))
    if not callbacks:
        return []
    return [{"kind": "pe_tls_callbacks", "callback_count": len(callbacks), "callbacks": callbacks, "manual_next_step": "TLS callbacks execute before the normal entrypoint. Disassemble these callback virtual addresses before attributing process-injection behavior; static presence is a strong lead, not proof of execution."}]


def infer_binary_behavior(rows: list[dict[str, Any]], strings: list[str]) -> list[dict[str, Any]]:
    apis = {function.get("name", "") for row in rows if row.get("kind") == "pe_import" for function in row.get("functions", [])}
    lowered_strings = {text.lower() for text in strings[:50000]}
    output = []
    has_tls = any(row.get("kind") == "pe_tls_callbacks" for row in rows)
    injection_core = {"OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"}
    if "CreateToolhelp32Snapshot" in apis or injection_core & apis:
        evidence = sorted(({"CreateToolhelp32Snapshot"} | injection_core) & apis)
        targets = sorted(text for text in lowered_strings if text.endswith(".exe") and text in {"notepad.exe", "explorer.exe", "svchost.exe", "chrome.exe", "firefox.exe"})[:20]
        severity = "critical" if {"WriteProcessMemory", "CreateRemoteThread"} <= apis else "high"
        output.append({
            "kind": "binary_behavior_inference",
            "behavior": "process_injection_tls_or_remote_thread",
            "severity": severity,
            "apis": evidence,
            "tls_callbacks_present": has_tls,
            "probable_targets": targets,
            "manual_next_step": "Correlate PE imports, TLS callback presence and target-process strings. TLS callbacks run before main(); verify by disassembling the callback and identifying OpenProcess/VirtualAllocEx/WriteProcessMemory/CreateRemoteThread call order and shellcode buffer size.",
        })
    return output


def go_build_info(strings: list[str]) -> dict[str, Any]:
    info: dict[str, Any] = {}
    for text in strings:
        match = re.search(r"\bgo1\.\d+(?:\.\d+)?\b", text)
        if match and "go_version" not in info:
            info["go_version"] = match.group(0)
        if text.startswith("path\t") and "path" not in info:
            info["path"] = text.split("\t", 1)[1]
        elif text.startswith("mod\t") and "module" not in info:
            parts = text.split("\t")
            if len(parts) >= 3:
                info["module"] = parts[1]
                info["module_version"] = parts[2]
        elif text.startswith("dep\t") and len(info.get("dependencies", [])) < 200:
            parts = text.split("\t")
            if len(parts) >= 3:
                info.setdefault("dependencies", []).append({"module": parts[1], "version": parts[2]})
        elif text.startswith("build\t") and len(info.get("build_settings", [])) < 200:
            info.setdefault("build_settings", []).append(text.split("\t", 1)[1])
    return info


def scan_binary(path: Path, max_strings: int = 100000) -> dict[str, Any]:
    data = path.read_bytes()
    rows: list[dict[str, Any]] = []
    if data.startswith(b"\x7fELF"):
        header, sections = parse_elf(data)
        binary_format = "elf"
    elif data.startswith(b"MZ"):
        header, sections = parse_pe(data)
        binary_format = "pe"
    else:
        header, sections = {"kind": "binary_header", "format": "raw/unknown"}, []
        binary_format = "unknown"
    if header:
        header["file"] = str(path)
        rows.append(header)
    rows.extend({**section, "file": str(path)} for section in sections)
    strings = ascii_strings(data, limit=max_strings)
    lowered_blob = "\n".join(strings[:50000]).lower()
    for name, markers in PACKER_MARKERS:
        hits = [marker for marker in markers if marker.lower() in lowered_blob]
        if hits:
            rows.append({"kind": "packer_or_builder", "file": str(path), "name": name, "markers": hits})
    go_info = go_build_info(strings)
    if go_info:
        rows.append({"kind": "go_build_info", "file": str(path), **go_info})
    interesting = []
    for text in strings:
        lowered = text.lower()
        if re.search(r"https?://|\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b", text) or re.search(r"[A-Za-z0-9_]+\{[^}\r\n]{4,200}\}", text) or any(token in lowered for token in ["password", "passwd", "token", "apikey", "api_key", "secret", "private key", "flag{", "ransom", "bitcoin", "cmd.exe", "powershell", "/bin/sh", "chmod", "curl ", "wget "]):
            interesting.append(text[:1500])
            if len(interesting) >= 1000:
                break
    rows.extend({"kind": "interesting_string", "file": str(path), "text": text} for text in interesting)
    rows.extend({**row, "file": str(path)} for row in infer_binary_behavior(rows, strings))
    structure_rows, _, firmware_summary = scan_firmware_bytes(data[:32 * 1024 * 1024], str(path), max_strings=1000)
    rows.extend({**row, "file": str(path)} for row in structure_rows if row.get("kind") in {"embedded_magic", "crypto_constant"})
    summary = {
        "format": binary_format,
        "size_bytes": len(data),
        "entropy": entropy(data[:1024 * 1024]),
        "strings": len(strings),
        "interesting_strings": len(interesting),
        "sections": len(sections),
        "go_detected": bool(go_info),
        "packers_detected": [row.get("name") for row in rows if row.get("kind") == "packer_or_builder"],
        "embedded_structure_hits": firmware_summary.get("embedded_magic_hits", 0),
    }
    return {"rows": rows, "summary": summary}


def hex_dump_lines(data: bytes, base: int = 0, width: int = 16, max_bytes: int = 65536) -> list[str]:
    lines = []
    for offset in range(0, min(len(data), max_bytes), width):
        chunk = data[offset:offset + width]
        hex_part = " ".join(f"{byte:02x}" for byte in chunk)
        ascii_part = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in chunk)
        lines.append(f"{base + offset:08x}  {hex_part:<{width * 3}}  {ascii_part}")
    if len(data) > max_bytes:
        lines.append(f"... truncated at {max_bytes} of {len(data)} bytes")
    return lines


def export_binary_intermediates(path: Path, rows: list[dict[str, Any]], output_dir: Path) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    data = path.read_bytes()
    exports: dict[str, str] = {}
    section_exports = []
    for row in rows:
        if row.get("kind") != "elf_section" or row.get("name") not in {".text", ".rodata", ".data", ".data.rel.ro"}:
            continue
        try:
            offset = int(row.get("offset") or 0)
            size = int(row.get("size") or 0)
            address = int(str(row.get("address") or "0"), 16)
        except (TypeError, ValueError):
            continue
        if offset < 0 or size <= 0 or size > 1024 * 1024 or offset >= len(data):
            continue
        blob = data[offset:offset + size]
        safe_name = str(row.get("name") or "section").strip(".").replace("/", "_") or "section"
        target = output_dir / f"elf_section_{safe_name}.hex.txt"
        target.write_text("\n".join(hex_dump_lines(blob, base=address)) + "\n", encoding="utf-8")
        section_exports.append({"section": row.get("name"), "path": str(target), "size": size, "address": hex(address), "file_offset": offset})
    objdump = shutil.which("objdump")
    if objdump and len(data) <= 20 * 1024 * 1024:
        try:
            completed = subprocess.run([objdump, "-d", "-M", "intel", str(path)], text=True, capture_output=True, timeout=12)
            if completed.returncode == 0 and completed.stdout:
                target = output_dir / "objdump_disassembly.txt"
                target.write_text(completed.stdout[:4 * 1024 * 1024], encoding="utf-8", errors="replace")
                exports["disassembly"] = str(target)
        except (OSError, subprocess.TimeoutExpired):
            pass
        try:
            completed = subprocess.run([objdump, "-s", "-j", ".rodata", str(path)], text=True, capture_output=True, timeout=8)
            if completed.returncode == 0 and "Contents of section" in completed.stdout:
                target = output_dir / "objdump_rodata.hex.txt"
                target.write_text(completed.stdout[:1024 * 1024], encoding="utf-8", errors="replace")
                exports["rodata_dump"] = str(target)
        except (OSError, subprocess.TimeoutExpired):
            pass
    flag_strings = []
    imports = []
    tls_callbacks = []
    for row in rows:
        if row.get("kind") == "interesting_string" and re.search(r"[A-Za-z0-9_]+\{[^}\r\n]{4,200}\}", str(row.get("text") or "")):
            flag_strings.append(str(row.get("text"))[:1000])
        elif row.get("kind") == "pe_import":
            imports.extend(function.get("name") or f"ordinal:{function.get('ordinal')}" for function in row.get("functions", []))
        elif row.get("kind") == "pe_tls_callbacks":
            tls_callbacks.extend(row.get("callbacks") or [])
    return {
        "section_exports": section_exports,
        "tool_exports": exports,
        "flag_shaped_strings": flag_strings[:50],
        "import_count": len(imports),
        "tls_callbacks": tls_callbacks[:50],
    }


def write_binary_handoff(output_dir: Path, path: Path, result: dict[str, Any], intermediates: dict[str, Any]) -> None:
    payload = {"file": str(path), "summary": result["summary"], **intermediates}
    (output_dir / "binary_analyst_handoff.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = [
        "# Binary Analyst Handoff",
        "",
        f"- file: `{path}`",
        f"- format: `{result['summary'].get('format')}` size `{result['summary'].get('size_bytes')}` entropy `{result['summary'].get('entropy')}`",
        f"- PE/ELF imports or exported symbols are static leads only; they do not prove runtime execution.",
        "",
    ]
    if intermediates.get("flag_shaped_strings"):
        lines.extend(["## Flag-shaped strings (possible decoys)", ""])
        for text in intermediates["flag_shaped_strings"][:20]:
            lines.append(f"- `{text[:500]}`")
        lines.append("")
        lines.append("Do not submit a bare strings/grep hit without proving control flow uses it as the real output; stripped CTF binaries often plant decoys and derive the real flag in stack arithmetic.")
        lines.append("")
    if intermediates.get("section_exports"):
        lines.extend(["## Section hex exports", ""])
        for item in intermediates["section_exports"]:
            lines.append(f"- `{item['section']}` address `{item['address']}` file offset `{item['file_offset']}`: `{item['path']}`")
        lines.append("")
    if intermediates.get("tool_exports"):
        lines.extend(["## Disassembly/manual reversing exports", ""])
        for name, value in intermediates["tool_exports"].items():
            lines.append(f"- {name}: `{value}`")
        lines.append("")
    if intermediates.get("tls_callbacks"):
        lines.extend(["## TLS callbacks", "", *[f"- `{value}`" for value in intermediates["tls_callbacks"]], "", "TLS callbacks execute before the normal entrypoint; disassemble them before attributing injection behavior.", ""])
    lines.extend(["## Suggested manual continuation", "", "- Start with `objdump_disassembly.txt` around string xrefs and `.rodata` tables.", "- Treat recovered constants as hypotheses: reconstruct arithmetic/XOR loops offline, then verify against program behavior only in a disposable analysis environment.", "- For PE files, correlate import chains and TLS callbacks with process-name strings before concluding process injection."])
    (output_dir / "binary_analyst_handoff.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def run_binary_scan(case_path: str, evidence_id: int, max_strings: int = 100000) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "binary:scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=25, message="静态解析可执行程序结构和敏感字符串")
    try:
        result = scan_binary(path, max_strings)
        rows_path = output_dir / "binary_rows.jsonl"
        write_jsonl(rows_path, result["rows"])
        intermediates = export_binary_intermediates(path, result["rows"], output_dir)
        write_binary_handoff(output_dir, path, result, intermediates)
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (case_id, evidence_id, job_id, "program_binary", "binary-static", "Program Binary Static Analysis", len(result["rows"]), str(rows_path), utc_now(), json.dumps(result["summary"], ensure_ascii=False)),
        )
        conn.execute(
            "INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (case_id, evidence_id, job_id, "analyst_handoff", "binary-static", "Binary Analyst Handoff", 1, str(output_dir / "binary_analyst_handoff.md"), utc_now(), json.dumps({"sections": len(intermediates.get("section_exports", []))}, ensure_ascii=False)),
        )
        conn.commit()
        final = {"artifact_id": int(cur.lastrowid), "row_count": len(result["rows"]), "output_dir": str(output_dir), "manual_exports": {name: value for name, value in intermediates.get("tool_exports", {}).items()}, **result["summary"]}
        update_job(conn, job_id, status="completed", progress=100, message=f"完成，{len(result['rows'])} 行二进制分析结果", result=final)
        return {"job_id": job_id, "status": "completed", **final}
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="二进制分析失败", error=str(exc)[-4000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-4000:]}

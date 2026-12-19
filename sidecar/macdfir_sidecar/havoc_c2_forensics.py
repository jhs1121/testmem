"""Havoc Demon C2 traffic forensics.

Implements the public Havoc HTTP package layout and AES-CTR payload handling.
CTR is malleable and unauthenticated, so registration is trusted only when the
inner agent ID and bounded field parser validate; decrypted records always keep
raw bytes and provenance for analyst review.
"""
from __future__ import annotations

import hashlib
import json
import re
import struct
from pathlib import Path
from typing import Any

try:
    from Crypto.Cipher import AES
    from Crypto.Util import Counter
except Exception:  # pragma: no cover - network-tools normally provides it
    AES = None
    Counter = None

DEFAULT_MAGIC = 0xDEADBEEF

COMMAND_NAMES = {
    1: "GET_JOB",
    10: "COMMAND_NOJOB",
    11: "COMMAND_SLEEP",
    12: "COMMAND_PROC_LIST",
    15: "COMMAND_FS",
    20: "COMMAND_INLINEEXECUTE",
    21: "COMMAND_JOB",
    22: "COMMAND_INJECT_DLL",
    24: "COMMAND_INJECT_SHELLCODE",
    26: "COMMAND_SPAWNDLL",
    27: "COMMAND_PROC_PPIDSPOOF",
    40: "COMMAND_TOKEN",
    99: "DEMON_INIT",
    100: "COMMAND_CHECKIN",
    2100: "COMMAND_NET",
    2500: "COMMAND_CONFIG",
    2510: "COMMAND_SCREENSHOT",
    2520: "COMMAND_PIVOT",
    2530: "COMMAND_TRANSFER",
    2540: "COMMAND_SOCKET",
    2550: "COMMAND_KERBEROS",
    2560: "COMMAND_MEM_FILE",
    4112: "COMMAND_PROC",
    4113: "COMMAND_PS_IMPORT",
    8193: "COMMAND_ASSEMBLY_INLINE_EXECUTE",
    8195: "COMMAND_ASSEMBLY_LIST_VERSIONS",
}


def be32(data: bytes, offset: int = 0) -> int:
    return struct.unpack_from(">I", data, offset)[0]


def be64(data: bytes, offset: int = 0) -> int:
    return struct.unpack_from(">Q", data, offset)[0]


def le32(data: bytes, offset: int = 0) -> int:
    return struct.unpack_from("<I", data, offset)[0]


class BEParser:
    def __init__(self, data: bytes):
        self.data = data
        self.offset = 0

    def remaining(self) -> int:
        return len(self.data) - self.offset

    def int32(self) -> int:
        if self.remaining() < 4:
            raise ValueError("truncated int32")
        value = be32(self.data, self.offset)
        self.offset += 4
        return value

    def int64(self) -> int:
        if self.remaining() < 8:
            raise ValueError("truncated int64")
        value = be64(self.data, self.offset)
        self.offset += 8
        return value

    def bytes_field(self, max_len: int = 16 * 1024 * 1024) -> bytes:
        size = self.int32()
        if size < 0 or size > self.remaining() or size > max_len:
            raise ValueError("invalid bytes field")
        value = self.data[self.offset:self.offset + size]
        self.offset += size
        return value

    def string(self, utf16: bool = False) -> str:
        raw = self.bytes_field()
        if utf16:
            return raw.decode("utf-16-le", "replace").rstrip("\x00")
        return raw.decode("utf-8", "replace").rstrip("\x00")


def aes256_ctr_crypt(key32: bytes, iv16: bytes, data: bytes) -> bytes:
    if AES is None or Counter is None or len(key32) != 32 or len(iv16) != 16:
        raise ValueError("AES-256-CTR unavailable or invalid key material")
    ctr = Counter.new(128, initial_value=int.from_bytes(iv16, "big"))
    return AES.new(key32, AES.MODE_CTR, counter=ctr).decrypt(data)


def parse_havoc_request_header(body: bytes) -> dict[str, Any] | None:
    if len(body) < 20:
        return None
    size = be32(body, 0)
    if size != len(body) - 4:
        return None
    magic = be32(body, 4)
    agent_id = be32(body, 8)
    command = be32(body, 12)
    request_id = be32(body, 16)
    if command not in COMMAND_NAMES and command != 99:
        return None
    return {"size": size, "magic": magic, "magic_hex": f"{magic:08x}", "agent_id": agent_id, "agent_id_hex": f"{agent_id:08x}", "command": command, "command_name": COMMAND_NAMES.get(command, f"unknown-{command}"), "request_id": request_id, "payload": body[20:]}


def parse_havoc_registration(plaintext: bytes, outer_agent_id: int) -> dict[str, Any] | None:
    parser = BEParser(plaintext)
    try:
        inner_agent = parser.int32()
        if outer_agent_id and inner_agent != outer_agent_id:
            return None
        hostname = parser.string()
        username = parser.string()
        domain = parser.string()
        internal_ip = parser.string()
        process_name = parser.string(utf16=True)
        process_pid = parser.int32()
        process_tid = parser.int32()
        process_ppid = parser.int32()
        process_arch = parser.int32()
        elevated = parser.int32()
        base_address = parser.int64()
        os_parts = [parser.int32() for _ in range(5)]
        os_arch = parser.int32()
        sleep_delay = parser.int32()
        sleep_jitter = parser.int32()
        kill_date = parser.int64()
        working_hours = parser.int32()
    except (ValueError, UnicodeError, struct.error):
        return None
    if not hostname and not username:
        return None
    return {
        "inner_agent_id": inner_agent,
        "inner_agent_id_hex": f"{inner_agent:08x}",
        "hostname": hostname,
        "username": username,
        "domain": domain,
        "internal_ip": internal_ip,
        "process_name": process_name,
        "process_pid": process_pid,
        "process_tid": process_tid,
        "process_ppid": process_ppid,
        "process_arch": process_arch,
        "elevated": elevated,
        "base_address_hex": hex(base_address),
        "os_version_parts": os_parts,
        "os_arch": os_arch,
        "sleep_delay": sleep_delay,
        "sleep_jitter": sleep_jitter,
        "kill_date": kill_date,
        "working_hours": working_hours,
        "trailing_bytes": parser.remaining(),
    }


def parse_encrypted_request_entries(plaintext: bytes) -> list[dict[str, Any]] | None:
    parser = BEParser(plaintext)
    entries = []
    while parser.remaining() >= 12:
        offset = parser.offset
        try:
            command = parser.int32()
            request_id = parser.int32()
            payload = parser.bytes_field(max_len=parser.remaining() if parser.remaining() >= 4 else 0)
        except ValueError:
            return None
        entries.append({"offset": offset, "command": command, "command_name": COMMAND_NAMES.get(command, f"unknown-{command}"), "request_id": request_id, "payload": payload, "payload_sha256": hashlib.sha256(payload).hexdigest()})
    if parser.remaining() != 0 or not entries:
        return None
    return entries


def parse_havoc_response_records(body: bytes) -> list[dict[str, Any]] | None:
    records = []
    offset = 0
    while offset + 12 <= len(body):
        command = le32(body, offset)
        request_id = le32(body, offset + 4)
        size = le32(body, offset + 8)
        offset += 12
        if size < 0 or size > len(body) - offset:
            return None
        encrypted = body[offset:offset + size]
        offset += size
        records.append({"offset": offset - size - 12, "command": command, "command_name": COMMAND_NAMES.get(command, f"unknown-{command}"), "request_id": request_id, "size": size, "encrypted_payload": encrypted})
    if offset != len(body) or not records:
        return None
    return records


def write_controlled_havoc_keys(output_dir: Path, sessions: dict[str, dict[str, Any]]) -> str:
    if not sessions:
        return ""
    target = output_dir / "havoc_controlled_session_keys.json"
    entries = []
    for agent_id_hex, session in sorted(sessions.items()):
        entries.append({
            "agent_id_hex": agent_id_hex,
            "aes_key_hex": bytes(session["aes_key"]).hex(),
            "aes_key_sha256": session["aes_key_sha256"],
            "aes_iv_hex": bytes(session["aes_iv"]).hex(),
            "aes_iv_sha256": session["aes_iv_sha256"],
            "source": session.get("source", ""),
            "warning": "controlled forensic secret; do not copy into reports or command lines",
        })
    target.write_text(json.dumps(entries, ensure_ascii=False, indent=2), encoding="utf-8")
    target.chmod(0o600)
    return str(target)


def strings_from_blob(data: bytes, limit: int = 40) -> list[str]:
    found: list[str] = []
    current = bytearray()
    for byte in data:
        if 32 <= byte <= 126:
            current.append(byte)
        else:
            if len(current) >= 5:
                found.append(current.decode("ascii", "replace"))
                if len(found) >= limit:
                    return found
            current.clear()
    if len(current) >= 5 and len(found) < limit:
        found.append(current.decode("ascii", "replace"))
    return found


def write_havoc_handoff(rows: list[dict[str, Any]], output_dir: Path) -> dict[str, str]:
    if not rows:
        return {}
    md = ["# Havoc C2 analyst handoff", "", "Havoc request framing is big-endian `[size][magic][agent][command][request]`; responses are little-endian `[command][request][size][AES-CTR payload]` records.", "AES-CTR is unauthenticated, so plaintext remains reviewable evidence; registration is only trusted when the inner agent ID and bounded field parse validate.", ""]
    manifest = []
    for index, row in enumerate(rows, 1):
        manifest.append(row)
        md.append(f"## {index}. {row.get('kind')} — {row.get('command_name', row.get('message_type', ''))}")
        for key in ("timestamp", "src", "sport", "dst", "dport", "host", "url", "agent_id_hex", "magic_hex", "request_id", "hostname", "username", "domain", "internal_ip", "process_name", "aes_key_sha256", "aes_iv_sha256", "encrypted_sha256", "plaintext_sha256", "exported_path"):
            if row.get(key) not in (None, "", []):
                md.append(f"- {key}: `{row[key]}`")
        if row.get("manual_next_step"):
            md.append(f"- next: {row['manual_next_step']}")
        md.append("")
    md_path = output_dir / "havoc_c2_analyst_handoff.md"
    json_path = output_dir / "havoc_c2_analyst_handoff.json"
    md_path.write_text("\n".join(md), encoding="utf-8")
    json_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"markdown": str(md_path), "json": str(json_path)}


class LEParser:
    def __init__(self, data: bytes):
        self.data = data
        self.offset = 0

    def remaining(self) -> int:
        return len(self.data) - self.offset

    def int32(self) -> int:
        if self.remaining() < 4:
            raise ValueError("truncated int32")
        value = le32(self.data, self.offset)
        self.offset += 4
        return value

    def bytes_field(self, max_len: int = 16 * 1024 * 1024) -> bytes:
        size = self.int32()
        if size < 0 or size > self.remaining() or size > max_len:
            raise ValueError("invalid bytes field")
        value = self.data[self.offset:self.offset + size]
        self.offset += size
        return value

    def utf16_string(self) -> str:
        return self.bytes_field().decode("utf-16-le", "replace").rstrip("\x00")


def parse_havoc_job_payload(command: int, plaintext: bytes) -> dict[str, Any]:
    """Parse high-value command-specific Havoc job payloads.

    Server job fields are little-endian; command IDs not modeled here are left as
    raw exported bytes rather than guessed.
    """
    parser = LEParser(plaintext)
    try:
        if command == 4112:  # COMMAND_PROC
            subcommand = parser.int32()
            result: dict[str, Any] = {"proc_subcommand": subcommand}
            if subcommand == 4 and parser.remaining() >= 4:
                result["process_state"] = parser.int32()
                result["process_path"] = parser.utf16_string()
                result["process_args"] = parser.utf16_string()
                if parser.remaining() >= 8:
                    result["piped"] = parser.int32()
                    result["verbose"] = parser.int32()
            elif subcommand in {1, 3, 5} and parser.remaining() >= 4:
                result["argument"] = parser.int32()
            elif parser.remaining() >= 4:
                try:
                    result["argument_text"] = parser.utf16_string()
                except ValueError:
                    result["argument"] = parser.int32()
            if parser.remaining() != 0:
                result["trailing_bytes"] = parser.remaining()
            return result
    except (ValueError, UnicodeError, struct.error):
        return {}
    return {}


def utf16_strings_from_blob(data: bytes, limit: int = 40) -> list[str]:
    found: list[str] = []
    for match in re.finditer(rb"(?:[\x20-\x7e]\x00){5,}", data):
        value = match.group(0).decode("utf-16-le", "replace").rstrip("\x00")
        if value:
            found.append(value)
            if len(found) >= limit:
                return found
    return found

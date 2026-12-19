"""Offline Meterpreter XOR wire parser used for manual C2 handoff."""
import hashlib
import struct
from pathlib import Path
from typing import Any

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

PACKET_TYPES = {0: "request", 1: "response", 2: "config", 10: "plain_request", 11: "plain_response"}
COMMAND_NAMES = {
    1000: "core_channel_open", 1001: "core_channel_write", 1002: "core_channel_close",
    1003: "core_channel_interact", 1004: "core_channel_read", 1008: "core_migrate",
    1010: "core_loadlib", 1011: "core_enumextcmd", 1012: "core_get_session_guid",
    1015: "core_get_machine_id", 1017: "core_transport_add", 1018: "core_transport_remove",
    1019: "core_transport_list", 1021: "core_transport_sleep", 1022: "core_transport_change",
}
META_STRING = 1 << 16
META_UINT = 1 << 17
META_RAW = 1 << 18
META_BOOL = 1 << 19
META_QWORD = 1 << 20
META_COMPRESSED = 1 << 29
META_GROUP = 1 << 30
META_COMPLEX = 1 << 31
KNOWN_META = META_STRING | META_UINT | META_RAW | META_BOOL | META_QWORD | META_COMPRESSED | META_GROUP | META_COMPLEX
TLV_NAMES = {
    (META_UINT, 1): "COMMAND_ID", (META_STRING, 2): "REQUEST_ID", (META_UINT, 4): "RESULT",
    (META_STRING, 10): "STRING", (META_UINT, 25): "LENGTH", (META_RAW, 26): "DATA",
    (META_UINT, 50): "CHANNEL_ID", (META_STRING, 51): "CHANNEL_TYPE", (META_RAW, 52): "CHANNEL_DATA",
    (META_STRING, 460): "MACHINE_ID", (META_RAW, 461): "UUID", (META_RAW, 462): "SESSION_GUID",
}


def xor_repeating(data: bytes, key: bytes) -> bytes:
    return bytes(value ^ key[index % len(key)] for index, value in enumerate(data))


def tlv_name(tlv_type: int) -> str:
    return TLV_NAMES.get((tlv_type & KNOWN_META, tlv_type & 0xFFFF), f"0x{tlv_type:08x}")


def decode_tlv_value(tlv_type: int, value: bytes) -> str:
    meta = tlv_type & KNOWN_META
    if not value:
        return ""
    if meta & (META_STRING | META_COMPLEX):
        return value.rstrip(b"\x00").decode("utf-8", "replace")
    if meta & META_UINT:
        return str(int.from_bytes(value[:4], "big"))
    if meta & META_QWORD:
        return str(int.from_bytes(value[:8], "big"))
    if meta & META_BOOL:
        return "true" if value[:1] not in (b"", b"\x00") else "false"
    return value[:64].hex()


def walk_tlvs(data: bytes) -> tuple[list[dict[str, Any]], bool]:
    tlvs = []
    offset = 0
    while offset + 8 <= len(data) and len(tlvs) < 256:
        length, tlv_type = struct.unpack_from(">II", data, offset)
        if length < 8 or length > 16 * 1024 * 1024 or offset + length > len(data):
            break
        value = data[offset + 8:offset + length]
        tlvs.append({"name": tlv_name(tlv_type), "type": tlv_type, "length": length, "value": decode_tlv_value(tlv_type, value), "raw_bytes": len(value), "raw_sha256": sha256_hex(value)})
        offset += length
    return tlvs, offset == len(data)


def plausible_tlvs(data: bytes) -> tuple[bool, list[dict[str, Any]]]:
    tlvs, clean = walk_tlvs(data)
    if not tlvs or not clean:
        return False, tlvs
    first_meta = tlvs[0]["type"] & 0xFFFF0000
    if first_meta & ~KNOWN_META:
        return False, tlvs
    return True, tlvs


def command_from_tlvs(tlvs: list[dict[str, Any]]) -> int | None:
    for tlv in tlvs:
        if tlv["name"] == "COMMAND_ID" and str(tlv["value"]).isdigit():
            return int(tlv["value"])
    return None


def packet_at(data: bytes, offset: int) -> dict[str, Any] | None:
    available = len(data) - offset
    if available < 12:
        return None
    xor_key = data[offset:offset + 4]
    if available >= 32:
        head = xor_repeating(data[offset:offset + 32], xor_key)
        guid = head[4:20]
        flags = int.from_bytes(head[20:24], "big")
        length = int.from_bytes(head[24:28], "big")
        packet_type = int.from_bytes(head[28:32], "big")
        total = 24 + length
        if flags in {0, 1, 2} and 8 <= length <= 16 * 1024 * 1024 and total <= available and packet_type in PACKET_TYPES:
            body = xor_repeating(data[offset + 32:offset + total], xor_key)
            if flags == 0:
                plausible, tlvs = plausible_tlvs(body)
                if not plausible:
                    return None
                plaintext = body
            else:
                if len(body) < 32 or (len(body) - 16) % 16:
                    return None
                plausible, tlvs, plaintext = False, [], b""
            command_id = command_from_tlvs(tlvs)
            return {"version": "modern", "offset": offset, "total": total, "xor_key_hex": xor_key.hex(), "session_guid": guid.hex(), "encrypt_flags": flags, "encryption_name": {0: "none", 1: "AES-256-CBC", 2: "AES-128-CBC"}[flags], "packet_type": packet_type, "packet_kind": PACKET_TYPES[packet_type], "length": length, "encrypted": flags != 0, "decrypt_status": "plaintext" if flags == 0 else "ciphertext-exported-session-key-required", "tlvs": tlvs, "command_id": command_id, "command_name": COMMAND_NAMES.get(command_id, ""), "plaintext": plaintext, "ciphertext": body if flags else b""}
    head = xor_repeating(data[offset:offset + 12], xor_key)
    length = int.from_bytes(head[4:8], "big")
    packet_type = int.from_bytes(head[8:12], "big")
    total = 4 + length
    if not (8 <= length <= 16 * 1024 * 1024 and total <= available and packet_type in PACKET_TYPES):
        return None
    body = xor_repeating(data[offset + 12:offset + total], xor_key)
    plausible, tlvs = plausible_tlvs(body)
    if not plausible:
        return None
    command_id = command_from_tlvs(tlvs)
    return {"version": "legacy", "offset": offset, "total": total, "xor_key_hex": xor_key.hex(), "session_guid": "", "encrypt_flags": 0, "encryption_name": "none", "packet_type": packet_type, "packet_kind": PACKET_TYPES[packet_type], "length": length, "encrypted": False, "decrypt_status": "plaintext", "tlvs": tlvs, "command_id": command_id, "command_name": COMMAND_NAMES.get(command_id, ""), "plaintext": body, "ciphertext": b""}


def scan_stream(data: bytes, max_scan: int = 4096) -> list[dict[str, Any]]:
    packets = []
    offset = 0
    limit = min(len(data), max_scan)
    while offset < limit and len(packets) < 64:
        packet = packet_at(data, offset)
        if packet is None:
            offset += 1
            continue
        packets.append(packet)
        offset += max(packet["total"], 1)
    return packets


def analyze_meterpreter_streams(tcp_streams: dict[Any, Any], output_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rows = []
    decoded_sources = []
    export_dir = output_dir / "meterpreter_payloads"
    export_dir.mkdir(exist_ok=True)
    for key, directions in tcp_streams.items():
        try:
            _src, _sport, _dst, _dport, _proto = key[:5]
        except Exception:
            continue
        for (dir_src, dir_sport, dir_dst, dir_dport), chunks in directions.items():
            data = b"".join(chunk.get("payload", b"") for chunk in sorted(chunks, key=lambda item: item.get("seq", 0)))
            if len(data) < 12 or len(data) > 32 * 1024 * 1024:
                continue
            packets = scan_stream(data)
            if not packets:
                continue
            for packet_index, packet in enumerate(packets, 1):
                stream_name = f"{dir_src}_{dir_sport}_to_{dir_dst}_{dir_dport}"
                plaintext_path = ""
                ciphertext_path = ""
                if packet.get("plaintext"):
                    plaintext_path = str(export_dir / f"{stream_name}_packet{packet_index}.tlv.bin")
                    Path(plaintext_path).write_bytes(packet["plaintext"])
                if packet.get("ciphertext"):
                    ciphertext_path = str(export_dir / f"{stream_name}_packet{packet_index}.ciphertext.bin")
                    Path(ciphertext_path).write_bytes(packet["ciphertext"])
                string_values = [tlv["value"] for tlv in packet["tlvs"] if tlv["name"] in {"STRING", "REQUEST_ID", "CHANNEL_TYPE", "MACHINE_ID"} and tlv["value"]]
                rows.append({"kind": "meterpreter_packet", "timestamp": chunks[0].get("timestamp", ""), "src": dir_src, "sport": dir_sport, "dst": dir_dst, "dport": dir_dport, "version": packet["version"], "packet_kind": packet["packet_kind"], "packet_index": packet_index, "stream_offset": packet["offset"], "total_bytes": packet["total"], "xor_key_hex": packet["xor_key_hex"], "session_guid": packet["session_guid"], "encryption_name": packet["encryption_name"], "decrypt_status": packet["decrypt_status"], "command_id": packet["command_id"], "command_hex": "-" if packet["command_id"] is None else f"0x{packet['command_id']:08x}", "command_name": packet["command_name"], "tlv_names": [tlv["name"] for tlv in packet["tlvs"]], "tlv_values": [{"name": tlv["name"], "value": tlv["value"], "raw_bytes": tlv["raw_bytes"]} for tlv in packet["tlvs"][:64]], "string_values": string_values[:40], "plaintext_sha256": sha256_hex(packet.get("plaintext", b"")) if packet.get("plaintext") else "", "ciphertext_sha256": sha256_hex(packet.get("ciphertext", b"")) if packet.get("ciphertext") else "", "exported_plaintext_path": plaintext_path, "exported_ciphertext_path": ciphertext_path, "answer_candidate": " ".join(string_values[:4]), "manual_next_step": "Meterpreter XOR framing was deobfuscated using the embedded 4-byte key. Plain TLV streams are parsed offline, but command IDs are numeric extension opcodes and AES-CBC bodies require a session key recovered from memory, keys, or the C2 operator. Validate channel correlation and do not execute exported channel data."})
                if packet.get("plaintext"):
                    decoded_sources.append({"kind": "meterpreter_tlv_plaintext", "protocol": "TCP", "file_name": f"{stream_name}_packet{packet_index}.tlv.bin", "payload": packet["plaintext"], "packet_index": packet_index, "timestamp": chunks[0].get("timestamp", "")})
    rows.sort(key=lambda row: (row.get("timestamp", ""), row.get("packet_index", 0)))
    return rows, decoded_sources

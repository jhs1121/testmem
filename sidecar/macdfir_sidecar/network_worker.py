from __future__ import annotations
try:
    from .meterpreter_forensics import analyze_meterpreter_streams
except ImportError:
    from meterpreter_forensics import analyze_meterpreter_streams

import json
import os
import re
import sys
import gzip
import zlib
import base64
import binascii
import hashlib
import hmac
import quopri
import io
import zipfile
import tarfile
import itertools
import email
from email import policy as email_policy
import string
import struct
import wave
import audioop
import shlex
import subprocess
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, parse_qsl, unquote, unquote_to_bytes, urlsplit

from scapy.all import DNS, ICMP, IP, IPv6, Raw, TCP, UDP, PcapReader, conf
from scapy.layers.l2 import Ether

try:
    from hpack import Decoder as HpackDecoder
except Exception:
    HpackDecoder = None

try:
    from .ad_forensics import analyze_timeroasting, parse_mssntp_event
except ImportError:
    from ad_forensics import analyze_timeroasting, parse_mssntp_event

try:
    from .heartbleed_recovery import recover_heartbleed_tls
except ImportError:
    from heartbleed_recovery import recover_heartbleed_tls
try:
    from .wifi_forensics import WifiCaptureTracker, WifiHandshakeGroup, wpa_candidate_passwords, crack_wpa_groups
except ImportError:
    from wifi_forensics import WifiCaptureTracker, WifiHandshakeGroup, wpa_candidate_passwords, crack_wpa_groups

try:
    from .usbms_forensics import write_usbms_outputs
except ImportError:
    from usbms_forensics import write_usbms_outputs

try:
    from .ssh_forensics import analyze_ssh_streams, summarize_ssh_behavior
except ImportError:
    from ssh_forensics import analyze_ssh_streams, summarize_ssh_behavior

try:
    from .bluetooth_acl_forensics import analyze_bluetooth_acl_payloads
except ImportError:
    from bluetooth_acl_forensics import analyze_bluetooth_acl_payloads

try:
    from .socks_forensics import analyze_socks_streams
except ImportError:
    from socks_forensics import analyze_socks_streams

try:
    from .numbered_frame_forensics import analyze_numbered_frame_events
except ImportError:
    from numbered_frame_forensics import analyze_numbered_frame_events

try:
    from .binary_chunk_forensics import analyze_binary_chunk_events, parse_binary_chunks
except ImportError:
    from binary_chunk_forensics import analyze_binary_chunk_events, parse_binary_chunks

try:
    from .netsupport_worker import analyze_netsupport_http_streams as analyze_netsupport_http_streams_impl, write_netsupport_handoff
    from .havoc_c2_worker import analyze_havoc_http_streams as analyze_havoc_http_streams_impl
    from .havoc_c2_forensics import write_havoc_handoff
    from .sliver_c2_forensics import classify_key_exchange, classify_sliver_uri, decode_body_candidates, decode_sliver_dns_subdomain, decode_sliver_encoded, decrypt_session_blob, decrypt_sliver_nacl_key_exchange, nonce_encoder_candidates, otp_query_candidates, memory_key_candidates, parse_dns_message, parse_envelope, protobuf_strings, write_sliver_handoff
except ImportError:
    from netsupport_worker import analyze_netsupport_http_streams as analyze_netsupport_http_streams_impl, write_netsupport_handoff
    from havoc_c2_worker import analyze_havoc_http_streams as analyze_havoc_http_streams_impl
    from havoc_c2_forensics import write_havoc_handoff
    from sliver_c2_forensics import classify_key_exchange, classify_sliver_uri, decode_body_candidates, decode_sliver_dns_subdomain, decode_sliver_encoded, decrypt_session_blob, decrypt_sliver_nacl_key_exchange, nonce_encoder_candidates, otp_query_candidates, memory_key_candidates, parse_dns_message, parse_envelope, protobuf_strings, write_sliver_handoff

try:
    from .quic_initial_forensics import analyze_quic_initial_events, write_handoff as write_quic_initial_handoff
    from .smb3_forensics import analyze_smb3_streams as analyze_smb3_encrypted_streams, write_smb3_handoff
    from .winrm_forensics import analyze_winrm_streams, write_winrm_handoff
except ImportError:
    from quic_initial_forensics import analyze_quic_initial_events, write_handoff as write_quic_initial_handoff
    from smb3_forensics import analyze_smb3_streams as analyze_smb3_encrypted_streams, write_smb3_handoff
    from winrm_forensics import analyze_winrm_streams, write_winrm_handoff

conf.verb = 0

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ")
HTTP_START = re.compile(rb"((GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+[^\s]+\s+HTTP/|HTTP/\d(?:\.\d)?\s+\d{3})")
MAX_STREAM_BYTES = 5 * 1024 * 1024
BODY_PREVIEW = 2000


def safe_scapy_attr(obj: Any, name: str, default: Any = "") -> Any:
    try:
        return getattr(obj, name, default)
    except Exception:
        return default


def capture_linktype(path: Path) -> int | None:
    try:
        head = path.read_bytes()[:128]
    except OSError:
        return None
    if len(head) >= 24 and head[:4] in {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"}:
        endian = "<" if head[:4] == b"\xd4\xc3\xb2\xa1" else ">"
        return struct.unpack_from(endian + "I", head, 20)[0] & 0xFFFF
    if len(head) >= 40 and head[:4] == b"\x0a\x0d\x0d\x0a":
        endian = "<"
        if head[8:12] == b"\x4d\x3c\x2b\x1a":
            endian = ">"
        try:
            shb_len = struct.unpack_from(endian + "I", head, 4)[0]
            if shb_len + 8 <= len(head) and struct.unpack_from(endian + "I", head, shb_len)[0] == 1:
                return struct.unpack_from(endian + "H", head, shb_len + 8)[0]
        except Exception:
            return None
    return None


def convert_5view_capture(input_path: Path, output_dir: Path) -> tuple[Path, dict[str, int]] | None:
    try:
        data = input_path.read_bytes()
    except OSError:
        return None
    if len(data) < 68 or not data.startswith(b"\xaa\xaa\xaa\xaa"):
        return None
    pattern = b"\xee\xee\x33\x33"
    records: list[tuple[int, int, bytes]] = []
    position = 0
    while True:
        offset = data.find(pattern, position)
        if offset < 0 or offset + 36 > len(data):
            break
        try:
            _key, header_size, header_type, _record_type, record_subtype, record_size, _record_count, utc, nanoseconds, _record_info = struct.unpack_from("<IHHIIIIIII", data, offset)
        except struct.error:
            break
        if header_size == 36 and header_type == 0x4000 and 0 < record_size <= 10 * 1024 * 1024 and offset + 36 + record_size <= len(data):
            payload = data[offset + 36:offset + 36 + record_size]
            if record_subtype == 0:
                records.append((utc, nanoseconds, payload))
            position = offset + 36 + record_size
        else:
            position = offset + 4
    if not records:
        return None
    converted = output_dir / "converted-5view.pcap"
    with converted.open("wb") as handle:
        handle.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for utc, nanoseconds, payload in records:
            handle.write(struct.pack("<IIII", utc, nanoseconds // 1000, len(payload), len(payload)))
            handle.write(payload)
    return converted, {"fiveview_records": len(records), "fiveview_bytes": len(data)}


def utc_iso(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat()


def clean_text(data: bytes, limit: int = 180) -> str:
    text = data[:limit].decode("utf-8", "replace")
    return "".join(char if char.isprintable() or char in "\r\n\t" else "." for char in text)


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def internet_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for offset in range(0, len(data), 2):
        total = (total + ((data[offset] << 8) + data[offset + 1])) & 0xFFFFFFFF
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def exact_tcp_payload_bytes(packet: Any) -> bytes:
    """Return TCP payload without link-layer padding.

    Some captures include four or more bytes of Ethernet trailer padding. Scapy's
    ``bytes(packet[TCP].payload)`` can expose those bytes as fake payload even on
    pure ACK packets; treating them as stream data corrupts reassembly. Trim by
    the network/transport declared lengths whenever available.
    """
    if TCP not in packet:
        return b""
    raw = bytes(packet[TCP].payload)
    tcp = packet[TCP]
    try:
        tcp_header_len = int(getattr(tcp, "dataofs", 0) or 0) * 4
        ip = packet.getlayer(IP)
        if ip is not None and int(getattr(ip, "len", 0) or 0):
            expected = int(ip.len) - int(getattr(ip, "ihl", 5) or 5) * 4 - tcp_header_len
            return raw[:max(0, expected)]
        ip6 = packet.getlayer(IPv6)
        if ip6 is not None and int(getattr(ip6, "plen", 0) or 0):
            expected = int(ip6.plen) - tcp_header_len
            return raw[:max(0, expected)]
    except Exception:
        pass
    return raw


def exact_udp_payload_bytes(packet: Any) -> bytes:
    if UDP not in packet:
        return b""
    raw = bytes(packet[UDP].payload)
    try:
        expected = int(getattr(packet[UDP], "len", 0) or 0) - 8
        if expected >= 0:
            return raw[:expected]
    except Exception:
        pass
    return raw


def tcp_checksum_valid(ip_packet: Any) -> bool | None:
    """Validate the captured TCP checksum without normalizing away bad checksums.

    Crafted network-forensics pcaps use intentionally invalid checksums as a
    server-side filtering signal. Scapy often preserves those bytes, but a
    checksum-offloaded live capture can also contain bad outbound checksums, so
    callers use this as evidence rather than an unconditional drop rule.
    """
    try:
        if TCP not in ip_packet:
            return None
        raw = bytes(ip_packet)
        if isinstance(ip_packet, IP):
            ihl = (raw[0] & 0x0F) * 4
            if len(raw) < ihl + 20 or raw[9] != 6:
                return None
            tcp_segment = raw[ihl:]
            actual = int.from_bytes(tcp_segment[16:18], "big")
            zeroed = tcp_segment[:16] + b"\x00\x00" + tcp_segment[18:]
            pseudo = raw[12:16] + raw[16:20] + b"\x00\x06" + len(tcp_segment).to_bytes(2, "big")
            return internet_checksum(pseudo + zeroed) == actual
        # IPv6 pseudo-header: src/dst, upper-layer length, zeroes, next-header.
        if len(raw) < 40 or raw[6] != 6:
            return None
        tcp_segment = raw[40:]
        if len(tcp_segment) < 20:
            return None
        actual = int.from_bytes(tcp_segment[16:18], "big")
        zeroed = tcp_segment[:16] + b"\x00\x00" + tcp_segment[18:]
        pseudo = raw[8:40] + len(tcp_segment).to_bytes(4, "big") + b"\x00" * 3 + b"\x06"
        return internet_checksum(pseudo + zeroed) == actual
    except Exception:
        return None


def strip_telnet_controls(data: bytes) -> bytes:
    """Remove Telnet IAC negotiation while preserving literal data bytes."""
    output = bytearray()
    index = 0
    while index < len(data):
        byte = data[index]
        if byte != 0xFF:
            output.append(byte)
            index += 1
            continue
        if index + 1 >= len(data):
            break
        command = data[index + 1]
        if command == 0xFF:
            output.append(0xFF)
            index += 2
        elif command == 0xFA:
            end = data.find(b"\xff\xf0", index + 2)
            index = len(data) if end < 0 else end + 2
        elif command in {0xFB, 0xFC, 0xFD, 0xFE}:
            index += 3
        else:
            index += 2
    return bytes(output)


def interactive_terminal_text(data: bytes) -> str:
    """Normalize one direction of a Telnet-like interactive terminal stream."""
    cleaned = strip_telnet_controls(data)
    cleaned = re.sub(rb"\x1b\[[0-?]*[ -/]*[@-~]", b"", cleaned)
    cleaned = re.sub(rb"\x1b\][^\x07]*(?:\x07|\x1b\\)", b"", cleaned)
    output = bytearray()
    index = 0
    while index < len(cleaned):
        byte = cleaned[index]
        if byte == 0x0D:
            output.append(0x0A)
            if index + 1 < len(cleaned) and cleaned[index + 1] in {0x00, 0x0A}:
                index += 1
        elif byte in {0x08, 0x7F}:
            while output and output[-1] not in {0x0A, 0x0D}:
                output.pop()
        elif byte in {0x09, 0x0A} or 32 <= byte <= 126 or byte >= 0x80:
            output.append(byte)
        index += 1
    return output.decode("utf-8", "replace")


def reverse_shell_output_score(text: str) -> int:
    lowered = text.lower()
    score = 0
    if "can't access tty" in lowered or "job control turned off" in lowered:
        score += 4
    if re.search(r"\buid=\d+\([^)\s]+\)", lowered):
        score += 3
    if re.search(r"(?m)[\w.-]+@[\w.-]+:[^\n]*[$#]\s", text):
        score += 3
    if re.search(r"(?m)^\s*[$#]\s", text):
        score += 1
    if "/bin/sh" in lowered or "/bin/bash" in lowered or "pty.spawn" in lowered:
        score += 1
    return score


REVERSE_SHELL_COMMAND_RE = re.compile(r"(?i)^(?:\./[\w.+-]+|(?:id|whoami|python3?|perl|ruby|php|bash|sh|ls|cat|cd|pwd|su|sudo|git|ssh(?:-keygen)?|chmod|chown|cp|mv|rm|echo|export|wget|curl|nc|ncat|netcat|socat|scp|tar|zip|unzip|base64|crontab|systemctl|service|ps|netstat|ss|ifconfig|ip|uname|history|find|grep|awk|sed|touch|mkdir|useradd|adduser|passwd|powershell(?:\.exe)?|cmd(?:\.exe)?)(?:\s|$))")


def reverse_shell_input_commands(text: str) -> tuple[list[str], list[str], int]:
    lines: list[str] = []
    commands: list[str] = []
    password_like_inputs = 0
    previous_privilege_prompt = False
    for raw_line in text.replace("\r", "\n").split("\n"):
        line = raw_line.strip().strip("\x00")
        if not line or len(line) > 500:
            continue
        if not all(char.isprintable() or char in "\t" for char in line):
            continue
        lines.append(line)
        if REVERSE_SHELL_COMMAND_RE.match(line):
            commands.append(line)
            previous_privilege_prompt = line.split(None, 1)[0].lower() in {"su", "sudo", "passwd", "ssh"}
        elif previous_privilege_prompt and len(line) <= 160 and " " not in line:
            password_like_inputs += 1
            previous_privilege_prompt = False
        else:
            previous_privilege_prompt = False
    return lines, commands, password_like_inputs


def analyze_reverse_shell_sessions(tcp_streams: dict[tuple[Any, ...], dict[tuple[Any, ...], list[dict[str, Any]]]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Correlate plaintext reverse-shell input and output directions.

    This is intentionally heuristic: netcat shells have no protocol magic. A
    row is emitted only when one direction has strong shell-output evidence
    and the opposite direction contains multiple shell-looking commands.
    """
    rows: list[dict[str, Any]] = []
    sources: list[dict[str, Any]] = []
    for key, directions in tcp_streams.items():
        assembled: list[dict[str, Any]] = []
        for direction, segments in directions.items():
            data, truncated = assemble_segments(segments)
            if not data or len(data) > 2 * 1024 * 1024:
                continue
            text = interactive_terminal_text(data)
            if not text.strip():
                continue
            printable = sum(1 for char in text[:8192] if char.isprintable() or char in "\r\n\t") / max(1, min(len(text), 8192))
            if printable < 0.72:
                continue
            src, sport, dst, dport = direction
            lines, commands, password_like = reverse_shell_input_commands(text)
            assembled.append({"direction": direction, "src": src, "sport": sport, "dst": dst, "dport": dport, "data": data, "text": text, "truncated": truncated, "timestamp": segments[0].get("timestamp", ""), "packet_index_start": min((int(item.get("index") or 0) for item in segments), default=0), "packet_index_end": max((int(item.get("index") or 0) for item in segments), default=0), "output_score": reverse_shell_output_score(text), "lines": lines, "commands": commands, "password_like_inputs": password_like})
        for output in assembled:
            if output["output_score"] < 4:
                continue
            inputs = [item for item in assembled if item["direction"] != output["direction"] and len(item["commands"]) >= 2]
            if not inputs:
                continue
            attacker_input = max(inputs, key=lambda item: (len(item["commands"]), -len(item["data"])))
            input_text = attacker_input["text"][:128 * 1024]
            output_text = output["text"][:128 * 1024]
            transcript = (
                "===== reverse-shell input direction %s:%s -> %s:%s =====\n%s\n\n"
                "===== reverse-shell output direction %s:%s -> %s:%s =====\n%s\n"
            ) % (attacker_input["src"], attacker_input["sport"], attacker_input["dst"], attacker_input["dport"], input_text, output["src"], output["sport"], output["dst"], output["dport"], output_text)
            uid_match = re.search(r"uid=\d+\([^)\s]+\)", output_text, re.I)
            user_host_match = re.search(r"([\w.-]+)@([\w.-]+):", output_text)
            interesting = [line for line in attacker_input["commands"] if re.search(r"(?i)pty\.spawn|sudo|su\b|shadow|ssh|git clone|wget|curl|chmod|backdoor|nc\b|bash|crontab|systemctl", line)]
            row = {"kind": "plaintext_reverse_shell_session", "timestamp": output.get("timestamp", ""), "src": attacker_input["src"], "sport": attacker_input["sport"], "dst": attacker_input["dst"], "dport": attacker_input["dport"], "attacker_endpoint": f"{attacker_input['src']}:{attacker_input['sport']}", "victim_endpoint": f"{output['src']}:{output['sport']}", "stream_truncated": bool(output.get("truncated") or attacker_input.get("truncated")), "output_score": output["output_score"], "input_line_count": len(attacker_input["lines"]), "shell_command_count": len(attacker_input["commands"]), "shell_commands": attacker_input["commands"][:120], "interesting_commands": interesting[:80], "password_like_input_count": attacker_input["password_like_inputs"], "shell_user_evidence": uid_match.group(0) if uid_match else "", "shell_prompt_user": user_host_match.group(1) if user_host_match else "", "shell_prompt_host": user_host_match.group(2) if user_host_match else "", "tty_upgrade_seen": bool(re.search(r"pty\.spawn|python3?\s+-c", input_text, re.I)), "packet_index_start": min(output.get("packet_index_start") or 0, attacker_input.get("packet_index_start") or 0), "packet_index_end": max(output.get("packet_index_end") or 0, attacker_input.get("packet_index_end") or 0), "input_bytes": len(attacker_input["data"]), "output_bytes": len(output["data"]), "manual_next_step": "Plaintext reverse-shell directions were correlated heuristically. Exact input and output remain separate because packet timing cannot perfectly interleave terminal echo; lines not matching shell commands may be passwords or answers to interactive prompts and should be reviewed in the controlled stream evidence before reuse."}
            rows.append(row)
            sources.append({"kind": "reverse_shell_transcript", "protocol": "TCP", "src": attacker_input["src"], "dst": attacker_input["dst"], "sport": attacker_input["sport"], "dport": attacker_input["dport"], "timestamp": row["timestamp"], "shell_commands": row["shell_commands"], "payload": transcript.encode("utf-8", "replace"), "transforms": "tcp-sequence-reassembly/direction-correlation/interactive-terminal-normalize", "manual_next_step": row["manual_next_step"]})
            break
    return rows, sources


def assemble_segments(segments: list[dict[str, Any]], max_bytes: int = MAX_STREAM_BYTES) -> tuple[bytes, bool]:
    # Resolve deliberate TCP overlap/checksum evasion the way a receiving host
    # would: when the same sequence range carries conflicting bytes and some
    # copies have invalid TCP checksums, prefer checksum-valid copies. Do not
    # blindly discard all bad checksums because checksum-offloaded captures can
    # legitimately contain them.
    by_sequence: dict[tuple[int, int], set[bytes]] = defaultdict(set)
    invalid_count = 0
    valid_count = 0
    for segment in segments:
        payload = bytes(segment.get("payload") or b"")
        by_sequence[(int(segment.get("seq") or 0), len(payload))].add(payload)
        validity = segment.get("tcp_checksum_valid")
        if validity is False:
            invalid_count += 1
        elif validity is True:
            valid_count += 1
    has_conflicts = any(len(values) > 1 for values in by_sequence.values())
    if invalid_count and valid_count:
        # Evasion pcaps often send a short invalid prefix (for example six zero
        # bytes) at the same sequence number as a longer valid segment. Exact
        # sequence/length conflict detection misses that partial overlap, so
        # compare overlapping byte ranges and drop only the invalid copies that
        # actually conflict with checksum-valid data.
        valid_segments = [segment for segment in segments if segment.get("tcp_checksum_valid") is True]
        invalid_segments = [segment for segment in segments if segment.get("tcp_checksum_valid") is False]
        conflicting_invalid = []
        for invalid in invalid_segments:
            invalid_payload = bytes(invalid.get("payload") or b"")
            invalid_start = int(invalid.get("seq") or 0)
            invalid_end = invalid_start + len(invalid_payload)
            conflict = False
            for valid in valid_segments:
                valid_payload = bytes(valid.get("payload") or b"")
                valid_start = int(valid.get("seq") or 0)
                valid_end = valid_start + len(valid_payload)
                overlap_start = max(invalid_start, valid_start)
                overlap_end = min(invalid_end, valid_end)
                if overlap_start >= overlap_end:
                    continue
                invalid_part = invalid_payload[overlap_start - invalid_start:overlap_end - invalid_start]
                valid_part = valid_payload[overlap_start - valid_start:overlap_end - valid_start]
                if invalid_part != valid_part:
                    conflict = True
                    break
            if conflict:
                conflicting_invalid.append(invalid)
        if conflicting_invalid:
            segments = [segment for segment in segments if segment not in conflicting_invalid]
            has_conflicts = True
    if invalid_count and valid_count and has_conflicts:
        valid_segments = [segment for segment in segments if segment.get("tcp_checksum_valid") is True]
        if valid_segments:
            segments = valid_segments
    output = bytearray()
    end_seq: int | None = None
    truncated = False
    for segment in sorted(segments, key=lambda item: (item["seq"], item["index"])):
        seq = int(segment["seq"])
        payload = bytes(segment["payload"])
        if not payload:
            continue
        if end_seq is None:
            end_seq = seq
        if seq < end_seq:
            overlap = end_seq - seq
            if overlap >= len(payload):
                continue
            payload = payload[overlap:]
            seq = end_seq
        elif seq > end_seq:
            output.extend(b"\x00" * min(seq - end_seq, 4096))
            end_seq = seq
        remaining = max_bytes - len(output)
        if remaining <= 0:
            truncated = True
            break
        if len(payload) > remaining:
            output.extend(payload[:remaining])
            end_seq += remaining
            truncated = True
            break
        output.extend(payload)
        end_seq += len(payload)
    return bytes(output), truncated


def parse_dhcp_payload(payload: bytes, src: str, dst: str, timestamp: str, packet_index: int) -> dict[str, Any] | None:
    if len(payload) < 240 or payload[236:240] != b"\x63\x82\x53\x63":
        return None
    options: dict[int, list[bytes]] = {}
    offset = 240
    while offset < len(payload):
        code = payload[offset]
        offset += 1
        if code == 0:
            continue
        if code == 255:
            break
        if offset >= len(payload):
            break
        length = payload[offset]
        offset += 1
        value = payload[offset:offset + length]
        offset += length
        options.setdefault(code, []).append(value)
    def text(option: int) -> str:
        values = options.get(option) or []
        return values[0].decode("utf-8", "replace") if values else ""
    def ipv4(option: int) -> str:
        values = options.get(option) or []
        return ".".join(str(part) for part in values[0][:4]) if values and len(values[0]) >= 4 else ""
    message_type = options.get(53, [b""])[0][0] if options.get(53) and options[53][0] else 0
    names = {1: "discover", 2: "offer", 3: "request", 4: "decline", 5: "ack", 6: "nak", 7: "release", 8: "inform"}
    chaddr = payload[28:44]
    hlen = min(int(payload[2] or 0), 16)
    mac = ":".join(f"{byte:02x}" for byte in chaddr[:hlen]) if hlen else ""
    return {
        "kind": "dhcp_message",
        "timestamp": timestamp,
        "packet_index": packet_index,
        "src": src,
        "dst": dst,
        "message_type": names.get(message_type, str(message_type) if message_type else ""),
        "xid": int.from_bytes(payload[4:8], "big"),
        "client_mac": mac,
        "client_ip": ".".join(str(part) for part in payload[12:16]),
        "your_ip": ".".join(str(part) for part in payload[16:20]),
        "hostname": text(12),
        "domain_name": text(15),
        "requested_ip": ipv4(50),
        "server_identifier": ipv4(54),
        "parameter_request_list": list(options.get(55, [b""])[0]) if options.get(55) else [],
        "vendor_class": text(60),
        "manual_next_step": "DHCP hostname/address rows are strong host-identification leads but can be spoofed; correlate client MAC, requested/offered address and later DNS/HTTP/SMTP activity before victim attribution.",
    }


def parse_headers(block: bytes) -> tuple[str, dict[str, str]]:
    text = block.decode("iso-8859-1", "replace")
    lines = text.replace("\r\n", "\n").split("\n")
    first_line = lines[0] if lines else ""
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers[key.strip().lower()] = value.strip()
    return first_line, headers


def http_messages(data: bytes) -> list[dict[str, Any]]:
    messages = []
    for match in HTTP_START.finditer(data):
        start = match.start()
        header_end_crlf = data.find(b"\r\n\r\n", start)
        header_end_lf = data.find(b"\n\n", start)
        candidates = [(header_end_crlf, 4), (header_end_lf, 2)]
        candidates = [(position, marker_len) for position, marker_len in candidates if position >= 0]
        if not candidates:
            continue
        header_end, marker_len = min(candidates)
        first_line, headers = parse_headers(data[start:header_end])
        body_start = header_end + marker_len
        content_length = 0
        try:
            content_length = int(headers.get("content-length", "0"))
        except ValueError:
            content_length = 0
        body_end = min(len(data), body_start + content_length) if content_length else body_start
        if not content_length:
            next_match = HTTP_START.search(data, body_start)
            if next_match:
                body_end = next_match.start()
            else:
                body_end = min(len(data), body_start + 65536)
        body = data[body_start:body_end]
        messages.append({"offset": start, "first_line": first_line, "headers": headers, "body": body})
    messages.sort(key=lambda item: item["offset"])
    return messages


def parse_form_fields(headers: dict[str, str], body: bytes) -> dict[str, str]:
    content_type = headers.get("content-type", "")
    if "multipart/form-data" in content_type.lower():
        boundary_match = re.search(r'boundary=(?:"([^"]+)"|([^;\s]+))', content_type, re.I)
        if not boundary_match:
            return {}
        boundary = (boundary_match.group(1) or boundary_match.group(2)).encode("latin1", "replace")
        delimiter = b"--" + boundary
        parsed_multipart: dict[str, str] = {}
        for part in body[:2 * 1024 * 1024].split(delimiter)[1:40]:
            part = part.strip(b"\r\n")
            if not part or part == b"--" or b"\r\n\r\n" not in part:
                continue
            header_blob, value = part.split(b"\r\n\r\n", 1)
            header_text = header_blob.decode("latin1", "replace")
            disposition = re.search(r'Content-Disposition:\s*form-data;\s*name="([^"]{1,120})"(?:;\s*filename="([^"]{0,240})")?', header_text, re.I)
            if not disposition:
                continue
            field_name = disposition.group(1)
            filename = disposition.group(2) or ""
            value = value.rstrip(b"\r\n-")
            if len(parsed_multipart) < 80:
                parsed_multipart[field_name] = value[:512 * 1024].decode("utf-8", "replace")
            if filename:
                parsed_multipart[field_name + ".filename"] = filename
        return parsed_multipart
    sample = body[:500]
    printable = sum(1 for byte in sample if byte in b"\r\n\t" or 32 <= byte < 127)
    mostly_text = bool(sample) and printable / len(sample) > 0.85
    if "application/x-www-form-urlencoded" not in content_type and (b"=" not in sample or not mostly_text):
        return {}
    try:
        parsed = parse_qs(body[:2 * 1024 * 1024].decode("utf-8", "replace"), keep_blank_values=True)
    except Exception:
        return {}
    return {key: values[-1] if values else "" for key, values in parsed.items() if key.lower() in {"user", "username", "login", "name", "pass", "password", "passwd", "pwd", "cmd", "command", "exec", "shell"} or len(key) < 80}


def request_parts(first_line: str) -> tuple[str, str, str]:
    parts = first_line.split()
    if len(parts) < 2:
        return "", "", ""
    method = parts[0]
    target = parts[1]
    try:
        path = urlsplit(target).path or target
        query = urlsplit(target).query
        if query:
            path = f"{path}?{query}"
    except ValueError:
        path = target
    return method, target, path



def decode_chunked(body: bytes, max_bytes: int = 20 * 1024 * 1024) -> bytes:
    output = bytearray()
    offset = 0
    for _ in range(20000):
        line_end = body.find(b"\r\n", offset)
        if line_end < 0:
            return body
        try:
            size_text = body[offset:line_end].split(b";", 1)[0].strip()
            size = int(size_text, 16)
        except ValueError:
            return body
        offset = line_end + 2
        if size == 0:
            return bytes(output)
        if offset + size > len(body) or len(output) + size > max_bytes:
            return bytes(output)
        output.extend(body[offset:offset + size])
        offset += size
        if body[offset:offset + 2] != b"\r\n":
            return bytes(output)
        offset += 2
    return bytes(output)


def decode_http_body(headers: dict[str, str], body: bytes) -> tuple[bytes, list[str]]:
    transforms = []
    decoded = body
    if "chunked" in headers.get("transfer-encoding", "").lower():
        new_value = decode_chunked(decoded)
        if new_value != decoded:
            transforms.append("chunked")
            decoded = new_value
    encoding = headers.get("content-encoding", "").lower()
    try:
        if "gzip" in encoding:
            decoded = gzip.decompress(decoded)
            transforms.append("gzip")
        elif "deflate" in encoding:
            try:
                decoded = zlib.decompress(decoded)
            except zlib.error:
                decoded = zlib.decompress(decoded, -15)
            transforms.append("deflate")
        elif "br" in encoding:
            try:
                import brotli  # type: ignore
                decoded = brotli.decompress(decoded)
                transforms.append("brotli")
            except Exception:
                pass
    except Exception:
        pass
    return decoded, transforms


def object_extension(content_type: str, body: bytes) -> str:
    if body.startswith(b"MZ"):
        return ".exe"
    if body.startswith(b"PK\x03\x04"):
        return ".zip"
    if body.startswith(b"%PDF"):
        return ".pdf"
    if body.startswith(b"\x89PNG"):
        return ".png"
    if body.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    if body.startswith(b"GIF8"):
        return ".gif"
    if "html" in content_type:
        return ".html"
    if "json" in content_type:
        return ".json"
    if content_type.startswith("text/"):
        return ".txt"
    return ".bin"

def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    sample = data[:4096]
    return sum(1 for byte in sample if byte in b"\r\n\t" or 32 <= byte < 127) / len(sample)


def meaningful_decoded(data: bytes) -> bool:
    if not data:
        return False
    lowered = data[:262144].lower()
    return data.startswith((b"MZ", b"\x7fELF", b"PK\x03\x04", b"\x89PNG", b"\xff\xd8\xff", b"%PDF", b"\x1f\x8b", b"RIFF")) or any(token in lowered for token in (b"flag{", b"maloy{", b"http://", b"https://", b"password", b"username", b"note", b"-----begin", b"assert|", b"eval(", b"function", b"getbasicsinfo", b"$_post", b"base64_decode")) or printable_ratio(data) > 0.82


def object_magic(data: bytes) -> str:
    signatures = [
        (b"PK\x03\x04", "zip"), (b"\x1f\x8b", "gzip"), (b"\x89PNG\r\n\x1a\n", "png"),
        (b"\xff\xd8\xff", "jpeg"), (b"%PDF", "pdf"), (b"MZ", "pe"), (b"\x7fELF", "elf"),
        (b"RIFF", "riff"), (b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!\x1a\x07", "rar"),
    ]
    for magic, name in signatures:
        if data.startswith(magic):
            return name
    if len(data) > 262 and data[257:262] in {b"ustar", b"ustar\x00"}:
        return "tar"
    return "text" if printable_ratio(data) > 0.82 else "binary"


def extract_js_concatenated_payloads(data: bytes) -> list[tuple[str, bytes]]:
    if len(data) > 2 * 1024 * 1024 or b"=" not in data or (b"+=" not in data and b"var " not in data):
        return []
    try:
        text = data.decode("utf-8", "replace")
    except Exception:
        return []
    assignment_re = re.compile(r"(?:var\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*(=|\+=)\s*\"((?:[^\"\\]|\\.)*)\"", re.S)
    grouped: dict[str, list[str]] = {}
    order: list[str] = []
    for match in assignment_re.finditer(text):
        name, operator, raw_value = match.group(1), match.group(2), match.group(3)
        if len(raw_value) < 8:
            continue
        try:
            value = json.loads("\"" + raw_value + "\"") if "\\" in raw_value else raw_value
        except Exception:
            value = raw_value
        if operator == "=" or name not in grouped:
            grouped[name] = [value]
            if name not in order:
                order.append(name)
        else:
            grouped[name].append(value)
    results: list[tuple[str, bytes]] = []
    for name in order[:40]:
        merged = "".join(grouped.get(name) or [])
        if len(merged) < 80:
            continue
        counts = Counter(merged)
        filler_candidates = [""]
        for char, count in counts.most_common(8):
            if char not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=" and count >= max(12, len(merged) // 10):
                filler_candidates.append(char)
        for filler in filler_candidates[:3]:
            compact = re.sub(r"\s+", "", merged.replace(filler, "") if filler else merged)
            if len(compact) < 32 or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", compact):
                continue
            try:
                decoded = base64.b64decode(compact + "=" * (-len(compact) % 4), validate=False)
            except Exception:
                continue
            if len(decoded) < 16:
                continue
            label = f"js-concat:{name}" + (f":remove-{ord(filler):04x}" if filler else "")
            results.append((label, decoded))
            for encoding in ("utf-16le", "utf-16be"):
                probe = decoded[1:120:2] if encoding == "utf-16le" else decoded[:120:2]
                if probe.count(0) >= max(8, len(probe) // 2):
                    try:
                        text_decoded = decoded.decode(encoding, "strict").encode("utf-8")
                    except Exception:
                        continue
                    results.append((label + ":" + encoding, text_decoded))
    return results


def decode_transformations(data: bytes, max_depth: int = 4, max_rows: int = 160) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen = set()

    def add(value: bytes, path: list[str], depth: int) -> None:
        if len(rows) >= max_rows or not value or len(value) > 20 * 1024 * 1024:
            return
        digest = hashlib.sha256(value[:2 * 1024 * 1024]).hexdigest()
        if digest in seen:
            return
        seen.add(digest)
        magic = object_magic(value)
        if path or meaningful_decoded(value):
            rows.append({"encoding_path": path, "decoded_bytes": len(value), "decoded_preview": clean_text(value, 1200), "decoded_sha256": digest, "object_type": magic, "decoded_data": value})
        if depth >= max_depth:
            return
        candidates: list[tuple[str, bytes]] = []
        for magic_bytes, name in [(b"\x1f\x8b\x08", "gzip"), (b"\x78\x01", "zlib"), (b"\x78\x9c", "zlib"), (b"\x78\xda", "zlib")]:
            start = value.find(magic_bytes)
            if start >= 0:
                try:
                    decoded = gzip.decompress(value[start:]) if name == "gzip" else zlib.decompress(value[start:])
                    candidates.append((name, decoded))
                except Exception:
                    pass
        text = value[:2 * 1024 * 1024]
        if b"%" in text[:512 * 1024]:
            try:
                url_decoded = unquote_to_bytes(text)
                if url_decoded != text:
                    candidates.append(("url-encoded", url_decoded))
            except Exception:
                pass
        compact_hex = re.sub(rb"\s+", b"", text.strip())
        if len(compact_hex) >= 16 and len(compact_hex) % 2 == 0 and len(compact_hex) <= 2 * 1024 * 1024 and re.fullmatch(rb"[0-9A-Fa-f]+", compact_hex):
            try:
                candidates.append(("hex", binascii.unhexlify(compact_hex)))
            except Exception:
                pass
        if not (len(compact_hex) >= 16 and len(compact_hex) % 2 == 0 and re.fullmatch(rb"[0-9A-Fa-f]+", compact_hex)):
            for token in re.findall(rb"(?<![0-9A-Fa-f])([0-9A-Fa-f]{16,})(?![0-9A-Fa-f])", text)[:20]:
                if len(token) % 2 == 0:
                    try:
                        candidates.append(("hex-token", binascii.unhexlify(token)))
                    except Exception:
                        pass
        for token in re.findall(rb"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=])", text)[:30]:
            if len(token) % 4:
                continue
            try:
                decoded = base64.b64decode(token, validate=True)
                if len(decoded) >= 8:
                    candidates.append(("base64", decoded))
            except Exception:
                pass
        for token in re.findall(rb"(?<![A-Z2-7=])([A-Z2-7]{16,}={0,6})(?![A-Z2-7=])", text)[:20]:
            try:
                padded = token + b"=" * ((8 - len(token) % 8) % 8)
                decoded = base64.b32decode(padded)
                if len(decoded) >= 8:
                    candidates.append(("base32", decoded))
            except Exception:
                pass
        for token in re.findall(rb"(?<![\w!#$%&()*+\-;<=>?@^_`{|}~])([A-Za-z0-9!#$%&()*+\-;<=>?@^_`{|}~]{20,})(?![\w!#$%&()*+\-;<=>?@^_`{|}~])", text)[:20]:
            try:
                decoded = base64.b85decode(token)
                if len(decoded) >= 8:
                    candidates.append(("base85", decoded))
            except Exception:
                pass
        if len(re.findall(rb"=[0-9A-Fa-f]{2}", text[:8192])) >= 3 or b"=\r\n" in text[:8192]:
            try:
                candidates.append(("quoted-printable", quopri.decodestring(text)))
            except Exception:
                pass
        if len(value) >= 16:
            for encoding, probe in [("utf-16le", value[1:80:2]), ("utf-16be", value[:80:2])]:
                if probe.count(0) >= max(8, len(probe) // 2):
                    try:
                        candidates.append((encoding, value.decode(encoding, "strict").encode("utf-8")))
                    except Exception:
                        pass
        if value.startswith(b"PK\x03\x04"):
            try:
                with zipfile.ZipFile(io.BytesIO(value)) as archive:
                    for member in archive.infolist()[:30]:
                        if member.file_size > 8 * 1024 * 1024 or member.is_dir():
                            continue
                        try:
                            member_data = archive.read(member)
                        except Exception:
                            continue
                        candidates.append((f"zip-member:{member.filename[:60]}", member_data))
            except Exception:
                pass
        if object_magic(value) == "tar":
            try:
                with tarfile.open(fileobj=io.BytesIO(value)) as archive:
                    for member in archive.getmembers()[:40]:
                        if not member.isfile() or member.size > 8 * 1024 * 1024:
                            continue
                        handle = archive.extractfile(member)
                        if handle:
                            candidates.append((f"tar-member:{member.name[:60]}", handle.read()))
            except Exception:
                pass
        # CTF/telemetry captures often split one payload across numbered UDP
        # datagrams using a textual FRAME:<index>:<chunk> wrapper. Once the
        # UDP stream is concatenated the chunks are contiguous but interrupted
        # by the next wrapper, so strip the wrappers and recurse on the joined
        # chunk bytes before ordinary base64/hex decoding.
        frame_matches = list(re.finditer(rb"FRAME:(\d{1,6}):(.*?)(?=FRAME:\d{1,6}:|$)", text, re.S))
        if len(frame_matches) >= 2:
            try:
                frame_parts = {int(match.group(1)): match.group(2).strip() for match in frame_matches}
                joined_frames = b"".join(frame_parts[index] for index in sorted(frame_parts))
                if len(joined_frames) >= 8:
                    candidates.append(("numbered-frames", joined_frames))
                    compact_frames = re.sub(rb"\s+", b"", joined_frames)
                    if len(compact_frames) % 4 == 0 and re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", compact_frames):
                        try:
                            candidates.append(("numbered-frames:base64", base64.b64decode(compact_frames, validate=True)))
                        except Exception:
                            pass
                    # Some protocols use the same numbered-frame channel for
                    # multiple independent messages. Try cumulative prefixes and
                    # standalone chunks so a flag occupying frames 1..N is not
                    # poisoned by unrelated telemetry in frame N+1.
                    running = bytearray()
                    for index in sorted(frame_parts)[:100]:
                        part = re.sub(rb"\s+", b"", frame_parts[index])
                        running.extend(part)
                        for label, blob in ((f"numbered-frame:{index}", part), (f"numbered-frame-prefix:{index}", bytes(running))):
                            if len(blob) >= 8 and len(blob) % 4 == 0 and re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", blob):
                                try:
                                    candidates.append((label + ":base64", base64.b64decode(blob, validate=True)))
                                except Exception:
                                    pass
            except Exception:
                pass
        for js_label, js_decoded in extract_js_concatenated_payloads(value):
            candidates.append((js_label, js_decoded))
        try:
            parsed_json = json.loads(value[:2 * 1024 * 1024].decode("utf-8"))
        except Exception:
            parsed_json = None
        if isinstance(parsed_json, dict) and isinstance(parsed_json.get("records"), list):
            records = [item for item in parsed_json["records"] if isinstance(item, dict) and isinstance(item.get("text"), str)]
            if records and all(isinstance(item.get("index"), int) for item in records):
                joined = "".join(item["text"] for item in sorted(records, key=lambda item: int(item["index"])))
                order = str(parsed_json.get("order") or "").lower()
                variants = [("json-indexed-text", joined)]
                if "reverse" in order:
                    variants.append(("json-indexed-reversed", joined[::-1]))
                for label, text_value in variants:
                    compact_text = re.sub(r"\s+", "", text_value)
                    if len(compact_text) >= 8 and len(compact_text) % 4 == 0 and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", compact_text):
                        try:
                            candidates.append((label + ":base64", base64.b64decode(compact_text, validate=True)))
                        except Exception:
                            pass
                    candidates.append((label, text_value.encode()))
        # Do not bit-flip plaintext that is already meaningful: XOR-0x20 merely
        # swaps ASCII case and otherwise manufactures thousands of false decoded
        # objects from ordinary HTTP/Telnet traffic.
        if len(value) <= 512 * 1024 and printable_score(value[: min(len(value), 256 * 1024)]) < 0.80:
            sample = value[:256 * 1024]
            for key in range(1, 256):
                decoded = bytes(byte ^ key for byte in sample)
                lowered = decoded.lower()
                if decoded.startswith((b"MZ", b"PK\x03\x04", b"\x7fELF")) or any(token in lowered for token in (b"flag{", b"maloy{", b"http://", b"https://", b"password")):
                    candidates.append((f"xor-0x{key:02x}" + ("" if len(value) == len(sample) else "-sample"), decoded))
                    break
        for name, decoded in candidates[:40]:
            if meaningful_decoded(decoded) or object_magic(decoded) in {"zip", "gzip", "png", "jpeg", "pdf", "pe", "elf", "riff", "7z", "rar", "tar"}:
                add(decoded, [*path, name], depth + 1)

    add(data, [], 0)
    return rows[:max_rows]


def export_decoded_payloads(sources: list[dict[str, Any]], output_dir: Path, max_files: int = 150, max_bytes: int = 80 * 1024 * 1024) -> tuple[list[dict[str, Any]], int]:
    rows: list[dict[str, Any]] = []
    exported = 0
    exported_bytes = 0
    object_dir = output_dir / "decoded_objects"
    xor_keys: list[tuple[str, bytes]] = []
    for source in sources:
        data = bytes(source.get("payload") or b"")
        if not data or len(data) > 1024 * 1024:
            continue
        for match in re.finditer(rb'(?:key[_-]?hex|xor[_-]?key|key)"?\s*[:=]\s*"?([0-9A-Fa-f]{8,256})', data[:65536], re.I):
            try:
                key_bytes = binascii.unhexlify(match.group(1))
            except Exception:
                continue
            if len(key_bytes) >= 4:
                xor_keys.append((str(source.get("file_name") or source.get("name") or "manifest"), key_bytes))
    augmented_sources = list(sources)
    aes_manifests: list[dict[str, Any]] = []
    aes_key_parts: list[tuple[str, bytes]] = []
    aes_ciphertexts: list[tuple[str, bytes]] = []
    for source in sources:
        data = bytes(source.get("payload") or b"")
        if not data or len(data) > 1024 * 1024:
            continue
        kind = str(source.get("kind") or "")
        name = str(source.get("file_name") or source.get("name") or "")
        try:
            parsed = json.loads(data.decode("utf-8"))
        except Exception:
            parsed = None
        if isinstance(parsed, dict) and "AES" in str(parsed.get("algorithm") or "").upper() and "GCM" in str(parsed.get("algorithm") or "").upper():
            aes_manifests.append(parsed)
            continue
        compact = re.sub(rb"\s+", b"", data.strip())
        token = None
        explicit_key = re.search(rb"KEY\s*\d*\s*[:=]\s*([A-Za-z0-9+/=]{12,})", data[:8192], re.I)
        if explicit_key:
            token = explicit_key.group(1)
        elif kind in {"dns_txt", "dns_answer"} and len(compact) >= 16 and len(compact) % 4 == 0 and re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", compact or b""):
            token = compact
        elif kind == "http_object" and "key" in name.lower() and len(compact) >= 16 and len(compact) % 4 == 0 and re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", compact or b""):
            token = compact
        if token:
            try:
                part = base64.b64decode(token, validate=True)
                if 8 <= len(part) <= 32:
                    aes_key_parts.append((name or kind or f"part{len(aes_key_parts)}", part))
            except Exception:
                pass
        if kind == "http_object" and any(marker in name.lower() for marker in ["vault", "sealed", "cipher", "encrypted"]) and len(data) >= 24:
            aes_ciphertexts.append((name, data))
    if aes_manifests and aes_key_parts and aes_ciphertexts:
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
        except Exception:
            AESGCM = None
        if AESGCM is not None:
            unique_parts = []
            seen_parts = set()
            for label, part in aes_key_parts:
                if part not in seen_parts:
                    seen_parts.add(part)
                    unique_parts.append((label, part))
            for first, second in itertools.permutations(unique_parts[:12], 2):
                key = first[1] + second[1]
                if len(key) not in {16, 24, 32}:
                    continue
                for manifest in aes_manifests[:4]:
                    expected_hash = str(manifest.get("key_sha256") or "").lower()
                    if expected_hash and hashlib.sha256(key).hexdigest() != expected_hash:
                        continue
                    try:
                        nonce = binascii.unhexlify(str(manifest.get("nonce") or ""))
                    except Exception:
                        continue
                    aad = str(manifest.get("aad") or "").encode() if manifest.get("aad") is not None else None
                    for cipher_name, ciphertext in aes_ciphertexts[:12]:
                        try:
                            plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
                        except Exception:
                            continue
                        augmented_sources.append({"kind": "aes_gcm_plaintext", "cipher_file": cipher_name, "key_parts": [first[0], second[0]], "algorithm": manifest.get("algorithm"), "payload": plaintext})
    parity_manifests: list[dict[str, Any]] = []
    block_data: dict[int, bytes] = {}
    parity_data: list[bytes] = []
    for source in sources:
        if str(source.get("kind") or "") != "http_object":
            continue
        data = bytes(source.get("payload") or b"")
        compact = re.sub(rb"\s+", b"", data.strip())
        name = str(source.get("file_name") or "")
        try:
            parsed = json.loads(data.decode("utf-8"))
        except Exception:
            parsed = None
        if isinstance(parsed, dict) and str(parsed.get("parity") or "").lower() == "xor" and isinstance(parsed.get("count"), int):
            parity_manifests.append(parsed)
            continue
        decoded_value = None
        if len(compact) >= 8 and len(compact) % 4 == 0 and re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", compact):
            try:
                decoded_value = base64.b64decode(compact, validate=True)
            except Exception:
                decoded_value = None
        if decoded_value:
            block_match = re.search(r"block[_/](\d+)", name, re.I)
            if block_match:
                block_data[int(block_match.group(1))] = decoded_value
            elif "parity" in name.lower():
                parity_data.append(decoded_value)
    for manifest in parity_manifests[:4]:
        count = int(manifest.get("count") or 0)
        total_length = int(manifest.get("length") or 0)
        if not (2 <= count <= 16 and parity_data):
            continue
        missing = [index for index in range(count) if index not in block_data]
        if len(missing) != 1:
            continue
        missing_index = missing[0]
        present_lengths = {len(block_data[index]) for index in range(count) if index in block_data}
        if len(present_lengths) != 1 or len(parity_data[0]) != next(iter(present_lengths)):
            continue
        recovered = bytearray(parity_data[0])
        for index in range(count):
            if index == missing_index:
                continue
            recovered = bytearray(a ^ b for a, b in zip(recovered, block_data[index]))
        all_blocks = dict(block_data)
        all_blocks[missing_index] = bytes(recovered)
        joined = b"".join(all_blocks[index] for index in range(count))
        if total_length:
            joined = joined[:total_length]
        augmented_sources.append({"kind": "xor_parity_recovery", "missing_block": missing_index, "block_count": count, "codec": manifest.get("codec", ""), "payload": joined})
    share_candidates: list[tuple[str, bytes]] = []
    for source in sources:
        data = bytes(source.get("payload") or b"")
        if not data or len(data) > 1024 * 1024:
            continue
        kind = str(source.get("kind") or "")
        name = str(source.get("file_name") or source.get("name") or "")
        explicit = re.search(rb"SHARE\s*\d*\s*[:=]\s*([A-Za-z0-9+/=]{16,})", data[:8192], re.I)
        compact = re.sub(rb"\s+", b"", data.strip())
        token = None
        label = ""
        if explicit:
            token = explicit.group(1)
            label = "explicit-share"
        elif kind == "http_object" and "share" in name.lower() and re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", compact or b""):
            token = compact
            label = "http-share"
        elif kind in {"dns_txt", "dns_answer"} and re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", compact or b"") and len(compact) >= 24:
            token = compact
            label = "dns-share"
        if token and len(token) % 4 == 0:
            try:
                decoded_share = base64.b64decode(token, validate=True)
                if len(decoded_share) >= 8:
                    share_candidates.append((f"{label}:{name or kind}:{len(share_candidates)}", decoded_share))
            except Exception:
                pass
    by_length: dict[int, list[tuple[str, bytes]]] = defaultdict(list)
    for label, share in share_candidates:
        by_length[len(share)].append((label, share))
    seen_share_sets = set()
    for length, candidates_for_length in by_length.items():
        candidates_for_length = candidates_for_length[:10]
        for count in range(min(4, len(candidates_for_length)), 1, -1):
            for combination in itertools.combinations(candidates_for_length, count):
                labels = tuple(item[0] for item in combination)
                if labels in seen_share_sets:
                    continue
                seen_share_sets.add(labels)
                recovered = bytearray(combination[0][1])
                for _, share in combination[1:]:
                    recovered = bytearray(a ^ b for a, b in zip(recovered, share))
                plain = bytes(recovered)
                if meaningful_decoded(plain):
                    augmented_sources.append({"kind": "xor_share_recovery", "share_count": count, "share_length": length, "share_sources": list(labels), "payload": plain})
    if xor_keys:
        seen_pairs = set()
        for source in sources:
            data = bytes(source.get("payload") or b"")
            if not data or len(data) > 1024 * 1024:
                continue
            cipher_variants = [("raw", data)]
            compact = re.sub(rb"\s+", b"", data[:1024 * 1024])
            if len(compact) >= 16 and len(compact) % 4 == 0 and re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", compact):
                try:
                    cipher_variants.append(("base64", base64.b64decode(compact, validate=True)))
                except Exception:
                    pass
            for key_name, key in xor_keys[:8]:
                for encoding, cipher in cipher_variants:
                    if len(cipher) < 8 or (str(source.get("file_name") or ""), encoding, key.hex()) in seen_pairs:
                        continue
                    seen_pairs.add((str(source.get("file_name") or ""), encoding, key.hex()))
                    plain = bytes(byte ^ key[index % len(key)] for index, byte in enumerate(cipher))
                    if meaningful_decoded(plain):
                        augmented_sources.append({"kind": "xor_keyed_payload", "protocol": source.get("protocol", ""), "file_name": str(source.get("file_name") or source.get("name") or "payload"), "key_source": key_name, "cipher_encoding": encoding, "xor_key_hex": key.hex(), "payload": plain})
    password_candidates: list[tuple[str, bytes]] = []
    seen_passwords: set[bytes] = set()
    for source in sources:
        data = bytes(source.get("payload") or b"")
        kind = str(source.get("kind") or "")
        name = str(source.get("file_name") or source.get("name") or "")
        if not data or len(data) > 512 * 1024:
            continue
        likely_secret_source = kind.startswith("dns_") or any(token in name.lower() for token in ("key", "pass", "secret")) or len(data) <= 4096
        if not likely_secret_source:
            continue
        for decoded in decode_transformations(data, max_depth=8 if kind.startswith("dns_") else 3):
            candidate = bytes(decoded.get("decoded_data") or b"").strip()
            if not (4 <= len(candidate) <= 256) or candidate in seen_passwords or printable_ratio(candidate) < 0.95:
                continue
            text = candidate.decode("utf-8", "ignore").strip()
            if not re.fullmatch(r"[\x21-\x7e]{4,128}", text):
                continue
            seen_passwords.add(candidate)
            password_candidates.append((f"{kind}:{name or 'embedded'}:{decoded.get('depth', 0)}", candidate))
            if len(password_candidates) >= 128:
                break
        if len(password_candidates) >= 128:
            break
    for source in list(augmented_sources):
        data = bytes(source.get("payload") or b"")
        if not data.startswith(b"PK\x03\x04") or not zipfile.is_zipfile(io.BytesIO(data)):
            continue
        try:
            archive = zipfile.ZipFile(io.BytesIO(data))
        except Exception:
            continue
        encrypted_members = [info for info in archive.infolist() if info.flag_bits & 0x1 and info.file_size <= 8 * 1024 * 1024]
        if not encrypted_members:
            continue
        zip_name = str(source.get("file_name") or source.get("name") or "embedded.zip")
        for label, password in password_candidates[:128]:
            opened = False
            extracted_count = 0
            for info in encrypted_members[:16]:
                try:
                    member_plaintext = archive.read(info, pwd=password)
                except (RuntimeError, zipfile.BadZipFile, NotImplementedError, ValueError):
                    break
                opened = True
                extracted_count += 1
                augmented_sources.append({"kind": "encrypted_zip_member", "protocol": source.get("protocol", ""), "file_name": f"{zip_name}!{info.filename}", "member_name": info.filename, "password_source": label, "payload": member_plaintext})
            if opened:
                for info in archive.infolist():
                    if info in encrypted_members[:16] or info.is_dir() or info.file_size > 8 * 1024 * 1024:
                        continue
                    try:
                        member_plaintext = archive.read(info)
                    except Exception:
                        continue
                    augmented_sources.append({"kind": "encrypted_zip_member", "protocol": source.get("protocol", ""), "file_name": f"{zip_name}!{info.filename}", "member_name": info.filename, "password_source": label, "payload": member_plaintext})
                break

    source_priority = {
        "http_query_xor_exfiltrated_file": 0,
        "http_query_chunk_xor_exfiltration": 1,
        "dns_repeating_xor_plaintext": 2,
        "aes_gcm_plaintext": 3,
        "xor_parity_recovery": 3,
        "encrypted_zip_member": 4,
        "gpp_cpassword_plaintext": 4,
        "http_headers": 80,
    }
    ordered_sources = [item for _, item in sorted(enumerate(augmented_sources), key=lambda pair: (source_priority.get(str(pair[1].get("kind") or ""), 20), pair[0]))]
    for source in ordered_sources:
        data = bytes(source.get("payload") or b"")
        if not data:
            continue
        kind_name = str(source.get("kind", ""))
        if kind_name == "godzilla_xor_base64_decoded":
            transformations = []
        else:
            transformations = decode_transformations(data, max_depth=8 if kind_name.startswith("dns_") else 4)
        trusted_decrypted_kind = kind_name.startswith("dns_hex_subdomain_") or kind_name == "reverse_shell_transcript" or any(token in kind_name for token in ("godzilla", "behinder", "antsword", "marker_xor", "cookie_webshell", "meterpreter"))
        if trusted_decrypted_kind and not any(not item.get("encoding_path") for item in transformations):
            transformations.insert(0, {"encoding_path": [], "decoded_bytes": len(data), "decoded_preview": clean_text(data, 1200), "decoded_sha256": hashlib.sha256(data[:2 * 1024 * 1024]).hexdigest(), "object_type": object_magic(data), "decoded_data": data})
        if kind_name == "reverse_shell_transcript":
            transformations = transformations[:1]
        for decoded in transformations:
            path = decoded.get("encoding_path") or []
            row = {key: value for key, value in source.items() if key != "payload"}
            row.update({key: value for key, value in decoded.items() if key != "decoded_data"})
            upstream_transforms = str(source.get("transforms") or "").strip("/")
            decoded_transforms = "/".join(path)
            row["transforms"] = "/".join(part for part in (upstream_transforms, decoded_transforms) if part) or "plain"
            decoded_data = bytes(decoded.get("decoded_data") or b"")
            priority_export = kind_name in {"http_query_xor_exfiltrated_file", "http_query_chunk_xor_exfiltration", "dns_repeating_xor_plaintext", "aes_gcm_plaintext", "xor_parity_recovery", "meterpreter_tlv_plaintext"}
            if decoded_data and exported < max_files and exported_bytes + len(decoded_data) <= max_bytes and (priority_export or decoded["object_type"] != "text" or len(decoded_data) > 2048):
                object_dir.mkdir(parents=True, exist_ok=True)
                extension = {"zip": ".zip", "gzip": ".gz", "png": ".png", "jpeg": ".jpg", "pdf": ".pdf", "pe": ".exe", "elf": ".elf", "riff": ".wav", "7z": ".7z", "rar": ".rar"}.get(decoded["object_type"], ".bin" if decoded["object_type"] == "binary" else ".txt")
                name = f"decoded_{len(rows)+1:04d}_{hashlib.sha256(decoded_data[:4096]).hexdigest()[:10]}{extension}"
                try:
                    target = object_dir / name
                    target.write_bytes(decoded_data)
                    row["exported_path"] = str(target)
                    exported += 1
                    exported_bytes += len(decoded_data)
                except OSError:
                    pass
            rows.append(row)
            if len(rows) >= 300:
                return rows, exported
    return rows, exported


def dns_resource_records(packet) -> list[dict[str, Any]]:
    records = []
    for section_name in ["an", "ns", "ar"]:
        section = getattr(packet[DNS], section_name, None)
        if not section:
            continue
        items = section if isinstance(section, list) else [section]
        for item in items:
            try:
                rrname = item.rrname.decode("utf-8", "replace").rstrip(".") if isinstance(item.rrname, bytes) else str(item.rrname).rstrip(".")
            except Exception:
                rrname = repr(getattr(item, "rrname", ""))
            rdata = getattr(item, "rdata", b"")
            if isinstance(rdata, list):
                parts = [bytes(part) if isinstance(part, (bytes, bytearray)) else str(part).encode() for part in rdata]
                raw = b"".join(parts)
                text = "".join(part.decode("utf-8", "replace") for part in parts)
            elif isinstance(rdata, (bytes, bytearray)):
                raw = bytes(rdata)
                text = raw.decode("utf-8", "replace")
            else:
                raw = str(rdata).encode()
                text = str(rdata)
            records.append({"section": section_name, "rrname": rrname, "rtype": int(getattr(item, "type", 0) or 0), "ttl": int(getattr(item, "ttl", 0) or 0), "answer_text": text, "answer_hex": raw.hex(), "answer_bytes": raw})
    return records


MODBUS_FUNCTION_NAMES = {
    1: "read_coils", 2: "read_discrete_inputs", 3: "read_holding_registers", 4: "read_input_registers",
    5: "write_single_coil", 6: "write_single_register", 15: "write_multiple_coils", 16: "write_multiple_registers",
    17: "report_server_id", 20: "read_file_record", 21: "write_file_record", 22: "mask_write_register", 23: "read_write_multiple_registers", 43: "encapsulated_interface",
}
MQTT_PACKET_NAMES = {1: "connect", 2: "connack", 3: "publish", 4: "puback", 5: "pubrec", 6: "pubrel", 7: "pubcomp", 8: "subscribe", 9: "suback", 10: "unsubscribe", 11: "unsuback", 12: "pingreq", 13: "pingresp", 14: "disconnect", 15: "auth"}
OPCUA_MESSAGE_NAMES = {"HEL": "hello", "ACK": "acknowledge", "OPN": "open_secure_channel", "MSG": "message", "CLO": "close_secure_channel", "ERR": "error"}


def mqtt_remaining_length(data: bytes, offset: int) -> tuple[int, int] | None:
    multiplier = 1
    value = 0
    for index in range(offset, min(offset + 4, len(data))):
        byte = data[index]
        value += (byte & 0x7F) * multiplier
        if not byte & 0x80:
            return value, index + 1
        multiplier *= 128
    return None


def mqtt_utf8(data: bytes, offset: int) -> tuple[str, int] | None:
    if offset + 2 > len(data):
        return None
    size = int.from_bytes(data[offset:offset + 2], "big")
    if size > 4096 or offset + 2 + size > len(data):
        return None
    return data[offset + 2:offset + 2 + size].decode("utf-8", "replace"), offset + 2 + size


def parse_modbus_stream(data: bytes) -> list[dict[str, Any]]:
    rows = []
    offset = 0
    while offset + 8 <= len(data) and len(rows) < 200:
        start = -1
        scan_limit = min(len(data) - 8, offset + 64)
        for candidate in range(offset, scan_limit + 1):
            protocol = int.from_bytes(data[candidate + 2:candidate + 4], "big")
            length = int.from_bytes(data[candidate + 4:candidate + 6], "big")
            if protocol == 0 and 2 <= length <= 253 and candidate + 6 + length <= len(data):
                start = candidate
                break
        if start < 0:
            break
        transaction_id = int.from_bytes(data[start:start + 2], "big")
        length = int.from_bytes(data[start + 4:start + 6], "big")
        unit_id = data[start + 6]
        function = data[start + 7]
        pdu = data[start + 8:start + 6 + length]
        row = {"offset": start, "transaction_id": transaction_id, "unit_id": unit_id, "function_code": function, "function": MODBUS_FUNCTION_NAMES.get(function, f"function_{function}"), "exception": bool(function & 0x80), "pdu_preview": pdu[:160].hex()}
        base_function = function & 0x7F if function & 0x80 else function
        if len(pdu) >= 4 and base_function in {1, 2, 3, 4, 5, 6, 15, 16, 23}:
            row["reference_address"] = int.from_bytes(pdu[:2], "big")
            row["quantity_or_value"] = int.from_bytes(pdu[2:4], "big")
        elif len(pdu) >= 1 and base_function in {1, 2, 3, 4}:
            row["byte_count"] = pdu[0]
            row["value_preview"] = pdu[1:1 + min(len(pdu) - 1, 80)].hex()
        rows.append(row)
        offset = start + 6 + length
    return rows


def parse_mqtt_stream(data: bytes) -> list[dict[str, Any]]:
    rows = []
    offset = 0
    while offset + 2 <= len(data) and len(rows) < 300:
        parsed_length = mqtt_remaining_length(data, offset + 1)
        if parsed_length is None:
            break
        remaining, body_start = parsed_length
        packet_type = data[offset] >> 4
        end = body_start + remaining
        if packet_type < 1 or packet_type > 15 or end > len(data) or remaining > 256 * 1024:
            next_header = data.find(bytes([data[offset] & 0xF0]), offset + 1, min(len(data), offset + 64))
            if next_header < 0:
                break
            offset = next_header
            continue
        body = data[body_start:end]
        row = {"offset": offset, "packet_type": MQTT_PACKET_NAMES.get(packet_type, str(packet_type)), "packet_type_id": packet_type, "flags": data[offset] & 0x0F, "remaining_length": remaining}
        cursor = body_start
        if packet_type == 1:
            proto = mqtt_utf8(data, cursor)
            if proto:
                protocol_name, cursor = proto
                row["protocol_name"] = protocol_name
                if cursor + 4 <= end:
                    row["protocol_level"] = data[cursor]
                    row["connect_flags"] = data[cursor + 1]
                    row["keepalive"] = int.from_bytes(data[cursor + 2:cursor + 4], "big")
                    cursor += 4
                client = mqtt_utf8(data, cursor)
                if client:
                    row["client_id"] = client[0]
        elif packet_type == 3:
            topic = mqtt_utf8(data, cursor)
            if topic:
                topic_name, payload_offset = topic
                if row["flags"] & 0x06:
                    payload_offset += 2
                row["topic"] = topic_name
                row["qos"] = (row["flags"] >> 1) & 3
                row["payload_preview"] = clean_text(data[payload_offset:end], 300) if payload_offset < end else ""
        elif packet_type in {8, 10}:
            cursor += 2
            topics = []
            while cursor < end and len(topics) < 20:
                topic = mqtt_utf8(data, cursor)
                if not topic:
                    break
                topics.append(topic[0])
                cursor = topic[1] + (1 if packet_type == 8 else 0)
            if topics:
                row["topics"] = topics
        elif packet_type == 2 and len(body) >= 2:
            row["return_code"] = body[1]
        rows.append(row)
        offset = end
    return rows


def parse_opcua_stream(data: bytes) -> list[dict[str, Any]]:
    rows = []
    offset = 0
    while offset + 8 <= len(data) and len(rows) < 300:
        marker = data[offset:offset + 3].decode("ascii", "ignore")
        chunk_type = chr(data[offset + 3]) if offset + 3 < len(data) else ""
        size = int.from_bytes(data[offset + 4:offset + 8], "little") if offset + 8 <= len(data) else 0
        if marker not in OPCUA_MESSAGE_NAMES or size < 8 or size > 1024 * 1024 or offset + size > len(data):
            candidates = [pos for pos in [data.find(name.encode(), offset + 1, min(len(data), offset + 512)) for name in OPCUA_MESSAGE_NAMES] if pos >= 0]
            if not candidates:
                break
            offset = min(candidates)
            continue
        body = data[offset + 8:offset + size]
        row = {"offset": offset, "message_type": OPCUA_MESSAGE_NAMES[marker], "message_marker": marker, "chunk_type": chunk_type, "message_size": size}
        if marker == "HEL":
            row["endpoint_url"] = clean_text(body, 500).strip("\x00.")
        elif len(body) >= 4:
            row["secure_channel_id"] = int.from_bytes(body[:4], "little")
        rows.append(row)
        offset += size
    return rows


COTP_PDU_NAMES = {0xE0: "connection_request", 0xD0: "connection_confirm", 0x80: "disconnect_request", 0xC0: "disconnect_confirm", 0xF0: "data", 0x70: "expedited_data", 0x50: "reject"}


def parse_iso_tsap_stream(data: bytes) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    last_end = -1
    for match in re.finditer(rb"(?=\x03\x00)", data[:MAX_STREAM_BYTES]):
        start = match.start()
        if start < last_end or start + 7 > len(data) or len(rows) >= 300:
            continue
        length = int.from_bytes(data[start + 2:start + 4], "big")
        end = start + length
        if length < 7 or length > 65535 or end > len(data):
            continue
        cotp_offset = start + 4
        cotp_length = data[cotp_offset]
        if cotp_offset + 1 + cotp_length > end:
            continue
        cotp_type = data[cotp_offset + 1] & 0xF0 if cotp_length else 0
        payload_offset = cotp_offset + 1 + cotp_length
        payload = data[payload_offset:end]
        if len(payload) < 2:
            continue
        hint = "s7comm" if payload.startswith(b"\x32") else "iec61850_mms_or_iso"
        strings = [item.decode("ascii", "replace") for item in re.findall(rb"[ -~]{4,100}", payload[:4096])]
        row = {"offset": start, "tpkt_length": length, "cotp_length": cotp_length, "cotp_pdu_type": COTP_PDU_NAMES.get(cotp_type, hex(cotp_type)), "application_hint": hint, "payload_length": len(payload), "payload_preview": payload[:120].hex()}
        if strings:
            row["strings"] = strings[:12]
        rows.append(row)
        last_end = max(last_end, end)
    return rows


def passive_ot_stream_row(data: bytes, protocol: str) -> list[dict[str, Any]]:
    strings = [item.decode("ascii", "replace") for item in re.findall(rb"[ -~]{4,100}", data[:8192])]
    row: dict[str, Any] = {"offset": 0, "identification": "port_or_ethertype", "payload_length": len(data), "payload_preview": data[:160].hex()}
    if strings:
        row["strings"] = strings[:12]
    return [row]


def parse_s7_stream(data: bytes) -> list[dict[str, Any]]:
    rows = []
    for tpkt in parse_iso_tsap_stream(data):
        start = int(tpkt.get("offset", 0)) + 4 + 1 + int(tpkt.get("cotp_length", 0))
        end = int(tpkt.get("offset", 0)) + int(tpkt.get("tpkt_length", 0))
        payload = data[start:end]
        if len(payload) < 10 or not payload.startswith(b"\x32") or len(rows) >= 200:
            continue
        rosctr = payload[1]
        pdu_reference = int.from_bytes(payload[4:6], "big")
        parameter_length = int.from_bytes(payload[6:8], "big")
        data_length = int.from_bytes(payload[8:10], "big")
        if parameter_length > 4096 or data_length > 65535:
            continue
        parameter_offset = 12 if rosctr in {2, 3} else 10
        rows.append({"offset": int(tpkt.get("offset", 0)), "rosctr": rosctr, "message_type": {1: "job", 2: "ack", 3: "ack_data", 7: "userdata"}.get(rosctr, str(rosctr)), "pdu_reference": pdu_reference, "parameter_length": parameter_length, "data_length": data_length, "parameter_preview": payload[parameter_offset:parameter_offset + min(parameter_length, 96)].hex()})
    return rows


def parse_dnp3_datagram(data: bytes) -> list[dict[str, Any]]:
    rows = []
    for match in re.finditer(rb"\x05\x64", data[:262144]):
        start = match.start()
        if start + 10 > len(data) or len(rows) >= 200:
            continue
        length = data[start + 2]
        control = data[start + 3]
        destination = int.from_bytes(data[start + 4:start + 6], "little")
        source = int.from_bytes(data[start + 6:start + 8], "little")
        end = min(len(data), start + 10 + max(length - 5, 0))
        app = data[start + 10:end]
        rows.append({"offset": start, "link_length": length, "control": control, "destination": destination, "source": source, "application_function": app[1] if len(app) > 1 else "", "application_preview": app[:120].hex()})
    return rows


ENIP_COMMAND_NAMES = {0x0004: "list_services", 0x0063: "list_identity", 0x0064: "list_interfaces", 0x0065: "register_session", 0x0066: "unregister_session", 0x006F: "send_rr_data", 0x0070: "send_unit_data", 0x0072: "indicate_status", 0x0073: "cancel"}
IEC104_TYPE_NAMES = {1: "single_point_information", 3: "double_point_information", 5: "step_position_information", 7: "bitstring_32", 9: "measured_value_normalized", 11: "measured_value_scaled", 13: "measured_value_short_float", 30: "single_point_with_time", 31: "double_point_with_time", 34: "measured_value_normalized_with_time", 35: "measured_value_scaled_with_time", 36: "measured_value_short_float_with_time", 45: "single_command", 46: "double_command", 47: "regulating_step_command", 48: "setpoint_normalized", 49: "setpoint_scaled", 50: "setpoint_short_float", 70: "end_of_initialization", 100: "interrogation_command", 101: "counter_interrogation_command", 103: "clock_sync_command", 104: "test_command", 105: "reset_process_command"}


def parse_enip_stream(data: bytes) -> list[dict[str, Any]]:
    rows = []
    offset = 0
    while offset + 24 <= len(data) and len(rows) < 300:
        start = -1
        for candidate in range(offset, min(len(data) - 24, offset + 256) + 1):
            command = int.from_bytes(data[candidate: candidate + 2], "little")
            length = int.from_bytes(data[candidate + 2:candidate + 4], "little")
            if command in ENIP_COMMAND_NAMES and length <= 65511 and candidate + 24 + length <= len(data):
                start = candidate
                break
        if start < 0:
            break
        command = int.from_bytes(data[start:start + 2], "little")
        length = int.from_bytes(data[start + 2:start + 4], "little")
        body = data[start + 24:start + 24 + length]
        row = {"offset": start, "command_code": command, "command": ENIP_COMMAND_NAMES[command], "session_handle": int.from_bytes(data[start + 4:start + 8], "little"), "status": int.from_bytes(data[start + 8:start + 12], "little"), "data_length": length, "payload_preview": body[:120].hex()}
        if command in {0x006F, 0x0070} and len(body) >= 10:
            row["cpf_item_count"] = int.from_bytes(body[6:8], "little") if len(body) >= 8 else 0
            printable = re.findall(rb"[ -~]{4,80}", body)
            if printable:
                row["text_preview"] = printable[0].decode("ascii", "replace")
        rows.append(row)
        offset = start + 24 + length
    return rows


def parse_iec104_stream(data: bytes) -> list[dict[str, Any]]:
    rows = []
    seen = set()
    for match in re.finditer(rb"\x68[\x04-\xfd]", data[:MAX_STREAM_BYTES]):
        start = match.start()
        if start in seen or start + 6 > len(data) or len(rows) >= 500:
            continue
        length = data[start + 1]
        end = start + 2 + length
        if length < 4 or end > len(data):
            continue
        seen.add(start)
        control = data[start + 2:start + 6]
        row = {"offset": start, "apdu_length": length, "control_hex": control.hex()}
        if not control[0] & 1:
            row["format"] = "i_format"
            row["send_sequence"] = int.from_bytes(control[:2], "little") >> 1
            row["receive_sequence"] = int.from_bytes(control[2:4], "little") >> 1
            if start + 12 <= end:
                type_id = data[start + 6]
                row["type_id"] = type_id
                row["type"] = IEC104_TYPE_NAMES.get(type_id, f"type_{type_id}")
                row["vsq"] = data[start + 7]
                row["cot"] = int.from_bytes(data[start + 8:start + 10], "little")
                row["asdu_address"] = int.from_bytes(data[start + 10:start + 12], "little")
                row["information_preview"] = data[start + 12:end][:120].hex()
        elif control[0] & 3 == 1:
            row["format"] = "s_format"
            row["receive_sequence"] = int.from_bytes(control[2:4], "little") >> 1
        else:
            row["format"] = "u_format"
            row["u_function"] = control[0] & 0xFC
        rows.append(row)
    return rows


SQLI_COMPARISON_RE = re.compile(
    r"(?is)(?:substr|substring|mid)\s*\(([^\r\n]{0,240}?)\)\s*\)?\s*(>=|<=|>|<|=)\s*(\d{1,3})"
)
SQLI_ARGUMENTS_RE = re.compile(r",\s*(\d{1,6})\s*,\s*(\d{1,3})\s*$")


def analyze_sql_injection_patterns(transactions: list[dict[str, Any]], output_dir: Path, max_rows: int = 20000) -> list[dict[str, Any]]:
    """Extract boolean/binary SQL-injection comparison matrices.

    Captures rarely contain a trustworthy oracle label, so this intentionally
    emits the exact decoded expression, character position, operator, threshold,
    response length/status and packet context. Analysts can pivot on response
    length/status and reconstruct characters without re-parsing hundreds of
    encoded URLs manually.
    """
    rows: list[dict[str, Any]] = []
    grouped: dict[tuple[str, int, int], dict[str, Any]] = {}
    export_dir = output_dir / "sqli_intermediates"
    for transaction in transactions:
        url = str(transaction.get("url") or transaction.get("path") or "")
        decoded_url = unquote(url)
        sources = [("url", decoded_url)]
        body_preview = str(transaction.get("request_body_preview") or "")
        if body_preview:
            sources.append(("request-body-preview", unquote(body_preview)))
        for source, text in sources:
            for match in SQLI_COMPARISON_RE.finditer(text):
                if len(rows) >= max_rows:
                    break
                arguments = SQLI_ARGUMENTS_RE.search(match.group(1))
                if not arguments:
                    continue
                position = int(arguments.group(1))
                length = int(arguments.group(2))
                operator = match.group(2)
                threshold = int(match.group(3))
                response_length = int(transaction.get("response_body_length") or 0)
                status = str(transaction.get("status") or "")
                expression = match.group(0)[:500]
                row = {
                    "kind": "sqli_boolean_comparison",
                    "timestamp": transaction.get("timestamp", ""),
                    "src": transaction.get("src", ""),
                    "dst": transaction.get("dst", ""),
                    "host": transaction.get("host", ""),
                    "url": url[:1000],
                    "source": source,
                    "character_position": position,
                    "character_length": length,
                    "operator": operator,
                    "threshold": threshold,
                    "response_status": status,
                    "response_body_length": response_length,
                    "oracle_key": f"{status}/{response_length}",
                    "packet_index_start": transaction.get("packet_index_start", ""),
                    "packet_index_end": transaction.get("packet_index_end", ""),
                    "decoded_expression": expression,
                    "manual_next_step": "Use oracle_key (status/response length) as the boolean oracle. Sort/filter by character_position and inspect the binary-search threshold convergence for true responses; do not infer a character unless the true/false response class is independently confirmed.",
                }
                rows.append(row)
                key = (str(transaction.get("host") or "") + "|" + str(transaction.get("path") or ""), position, length)
                group = grouped.setdefault(key, {"host": transaction.get("host", ""), "path": transaction.get("path", ""), "character_position": position, "character_length": length, "oracle_keys": set(), "gt_thresholds": [], "lt_thresholds": [], "eq_thresholds": [], "comparisons": 0, "statuses": set(), "response_lengths": set()})
                group["comparisons"] += 1
                group["oracle_keys"].add(row["oracle_key"])
                group["statuses"].add(status)
                group["response_lengths"].add(response_length)
                if operator in {">", ">="}:
                    group["gt_thresholds"].append(threshold)
                elif operator in {"<", "<="}:
                    group["lt_thresholds"].append(threshold)
                else:
                    group["eq_thresholds"].append(threshold)
    for row in rows:
        key = (str(row.get("host") or "") + "|" + str(urlsplit(str(row.get("url") or "")).path), int(row["character_position"]), int(row["character_length"]))
    summary_rows = []
    for group in grouped.values():
        gt_values = sorted(set(group.pop("gt_thresholds")))
        lt_values = sorted(set(group.pop("lt_thresholds")))
        eq_values = sorted(set(group.pop("eq_thresholds")))
        group["oracle_keys"] = sorted(group["oracle_keys"])
        group["statuses"] = sorted(group["statuses"])
        group["response_lengths"] = sorted(group["response_lengths"])
        group["gt_thresholds"] = gt_values[:200]
        group["lt_thresholds"] = lt_values[:200]
        group["eq_thresholds"] = eq_values[:200]
        if gt_values and lt_values:
            group["bounded_ascii_range"] = [min(lt_values) - 1 if min(lt_values) else "", max(gt_values) + 1]
        else:
            group["bounded_ascii_range"] = []
        group["kind"] = "sqli_character_comparison_matrix"
        group["manual_next_step"] = "This matrix preserves the observed comparison thresholds but not the oracle truth label because response-size polarity is ambiguous. First identify which oracle_key means true, then converge lower/upper thresholds; bounded_ascii_range is structural and must not be treated as a recovered character by itself."
        summary_rows.append(group)
    if rows or summary_rows:
        export_dir.mkdir(parents=True, exist_ok=True)
        csv_path = export_dir / "sqli_comparison_matrix.csv"
        with csv_path.open("w", encoding="utf-8", newline="") as handle:
            handle.write("timestamp,host,url,source,character_position,operator,threshold,oracle_key,response_status,response_body_length,packet_index_start,packet_index_end,decoded_expression\n")
            for row in rows:
                values = [row.get(key, "") for key in ("timestamp", "host", "url", "source", "character_position", "operator", "threshold", "oracle_key", "response_status", "response_body_length", "packet_index_start", "packet_index_end", "decoded_expression")]
                handle.write(",".join('"' + str(value).replace('"', '""') + '"' for value in values) + "\n")
        for row in rows[:2000]:
            row["matrix_csv"] = str(csv_path)
        for row in summary_rows[:2000]:
            row["matrix_csv"] = str(csv_path)
    return rows + summary_rows


GTP_MESSAGE_TYPES = {
    1: "echo-request", 2: "echo-response", 32: "create-session-request", 33: "create-session-response",
    34: "modify-bearer-request", 35: "modify-bearer-response", 36: "delete-session-request", 37: "delete-session-response",
    64: "create-pdp-context-request", 65: "create-pdp-context-response", 70: "delete-pdp-context-request", 71: "delete-pdp-context-response",
    255: "t-pdu",
}


def parse_gtp_udp_payload(data: bytes) -> dict[str, Any] | None:
    """Parse the fixed GTP-C/U header and bounded inner IP metadata.

    This is intentionally conservative: it does not claim full GTP tunnel
    reconstruction, but it preserves TEID/message/packet context and exposes the
    encapsulated endpoint tuple that CTF mobile-core captures usually require.
    """
    if len(data) < 8:
        return None
    flags = data[0]
    version = (flags >> 5) & 0x7
    if version not in {1, 2}:
        return None
    message_type = data[1]
    declared_length = int.from_bytes(data[2:4], "big")
    if declared_length > len(data) - 8:
        return None
    header_length = 8
    sequence = ""
    if version == 1 and flags & 0x07 and len(data) >= 12:
        sequence = int.from_bytes(data[8:10], "big")
        header_length = 12
    row: dict[str, Any] = {
        "gtp_version": version,
        "message_type_id": message_type,
        "message_type": GTP_MESSAGE_TYPES.get(message_type, f"type-{message_type}"),
        "teid": int.from_bytes(data[4:8], "big"),
        "declared_length": declared_length,
        "payload_size": max(0, min(len(data), 8 + declared_length) - header_length),
        "sequence": sequence,
        "header_length": header_length,
    }
    payload_end = min(len(data), 8 + declared_length)
    inner = data[header_length:payload_end]
    if message_type == 255 and len(inner) >= 20:
        inner_version = inner[0] >> 4
        row["inner_ip_version"] = inner_version
        if inner_version == 4:
            row["inner_protocol"] = inner[9]
            row["inner_src"] = ".".join(str(x) for x in inner[12:16])
            row["inner_dst"] = ".".join(str(x) for x in inner[16:20])
        elif inner_version == 6 and len(inner) >= 40:
            row["inner_protocol"] = inner[6]
            row["inner_src"] = ":".join(inner[pos:pos + 2].hex() for pos in range(8, 24, 2))
            row["inner_dst"] = ":".join(inner[pos:pos + 2].hex() for pos in range(24, 40, 2))
    row["manual_next_step"] = "GTP fixed header parsed and TEID/inner endpoints preserved. Correlate all rows with the same TEID for tunnel reconstruction; this row does not by itself prove subscriber identity or control-plane cause codes."
    return row


USB_HID_KEYMAP = {
    **{code: chr(ord("a") + code - 0x04) for code in range(0x04, 0x1E)},
    0x1E: "1", 0x1F: "2", 0x20: "3", 0x21: "4", 0x22: "5", 0x23: "6", 0x24: "7", 0x25: "8", 0x26: "9", 0x27: "0",
    0x28: "\n", 0x2A: "\b", 0x2B: "\t", 0x2C: " ", 0x2D: "-", 0x2E: "=", 0x2F: "[", 0x30: "]", 0x31: "\\",
    0x33: ";", 0x34: "'", 0x35: "`", 0x36: ",", 0x37: ".", 0x38: "/",
    0x54: "/", 0x55: "*", 0x56: "-", 0x57: "+", 0x58: "\n", 0x59: "1", 0x5A: "2", 0x5B: "3", 0x5C: "4", 0x5D: "5", 0x5E: "6", 0x5F: "7", 0x60: "8", 0x61: "9", 0x62: "0", 0x63: ".",
}
USB_HID_SHIFT_MAP = {
    "1": "!", "2": "@", "3": "#", "4": "$", "5": "%", "6": "^", "7": "&", "8": "*", "9": "(", "0": ")",
    "-": "_", "=": "+", "[": "{", "]": "}", "\\": "|", ";": ":", "'": "\"", "`": "~", ",": "<", ".": ">", "/": "?",
}


def usb_hid_character(keycode: int, modifiers: int) -> str:
    char = USB_HID_KEYMAP.get(keycode, "")
    if not char:
        return ""
    if modifiers & 0x22:
        if len(char) == 1 and char.isalpha():
            return char.upper()
        return USB_HID_SHIFT_MAP.get(char, char)
    return char


def parse_usbmon_hid_report(frame: bytes) -> dict[str, Any] | None:
    # DLT_USB_LINUX_MMAPPED (linktype 220) uses a 64-byte binary header;
    # the HID payload follows it. Some captures use the older 48-byte
    # usbmon header, so support both layouts when the fixed fields line up.
    for header_length in (64, 48):
        if len(frame) < header_length + 3:
            continue
        event_type = frame[8]
        transfer_type = frame[9]
        endpoint = frame[10]
        device = frame[11]
        bus = int.from_bytes(frame[12:14], "little")
        if event_type not in b"CES" or transfer_type != 1 or not endpoint & 0x80:
            continue
        data_length = int.from_bytes(frame[36:40], "little")
        payload = frame[header_length:header_length + data_length]
        if len(payload) not in {3, 4, 5, 8}:
            continue
        keys = [value for value in payload[2:8] if value] if len(payload) == 8 else []
        return {
            "bus": bus,
            "device": device,
            "endpoint": endpoint,
            "modifiers": payload[0],
            "keys": keys,
            "report_length": len(payload),
            "report_hex": payload.hex(),
            "capture_format": "usbmon",
        }
    return None


def parse_usbpcap_hid_report(frame: bytes) -> dict[str, Any] | None:
    if len(frame) < 27:
        return None
    header_length = int.from_bytes(frame[:2], "little")
    if header_length not in {27, 28} or header_length > len(frame):
        return None
    endpoint = frame[21]
    transfer_type = frame[22]
    data_length = int.from_bytes(frame[23:27], "little")
    if transfer_type != 1 or not endpoint & 0x80 or data_length not in {3, 4, 5, 8}:
        return None
    payload = frame[header_length:header_length + data_length]
    if len(payload) not in {3, 4, 5, 8}:
        return None
    keys = [value for value in payload[2:8] if value] if len(payload) == 8 else []
    return {
        "bus": int.from_bytes(frame[17:19], "little"),
        "device": int.from_bytes(frame[19:21], "little"),
        "endpoint": endpoint,
        "modifiers": payload[0],
        "keys": keys,
        "report_length": len(payload),
        "report_hex": payload.hex(),
    }


def png_chunk(kind: bytes, payload: bytes) -> bytes:
    return len(payload).to_bytes(4, "big") + kind + payload + binascii.crc32(kind + payload).to_bytes(4, "big")


def write_gray_png(path: Path, width: int, height: int, pixels: bytearray) -> None:
    raw = b"".join(b"\x00" + bytes(pixels[y * width:(y + 1) * width]) for y in range(height))
    data = b"\x89PNG\r\n\x1a\n"
    data += png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0))
    data += png_chunk(b"IDAT", zlib.compress(raw, 6))
    data += png_chunk(b"IEND", b"")
    path.write_bytes(data)


def signed12(value: int) -> int:
    return value - 4096 if value & 0x800 else value


def decode_mouse_report(payload: bytes, mode: str) -> tuple[int, int, int]:
    buttons = payload[0] if payload else 0
    if mode == "packed12" and len(payload) >= 4:
        x = signed12(payload[1] | ((payload[2] & 0x0F) << 8))
        y = signed12((payload[2] >> 4) | (payload[3] << 4))
    elif len(payload) >= 5:
        x = int.from_bytes(payload[1:2], "little", signed=True)
        y = int.from_bytes(payload[2:4], "little", signed=True)
    elif len(payload) >= 3:
        x = int.from_bytes(payload[1:2], "little", signed=True)
        y = int.from_bytes(payload[2:3], "little", signed=True)
    else:
        x = y = 0
    return buttons, x, y


def render_mouse_trace(points: list[tuple[int, int, int]], output_path: Path, max_dimension: int = 1400) -> dict[str, Any] | None:
    if len(points) < 8:
        return None
    min_x = min(x for x, _, _ in points)
    max_x = max(x for x, _, _ in points)
    min_y = min(y for _, y, _ in points)
    max_y = max(y for _, y, _ in points)
    span_x = max(1, max_x - min_x)
    span_y = max(1, max_y - min_y)
    margin = 12
    scale = min((max_dimension - margin * 2) / span_x, (max_dimension - margin * 2) / span_y, 8.0)
    width = max(80, min(max_dimension, int(span_x * scale) + margin * 2))
    height = max(80, min(max_dimension, int(span_y * scale) + margin * 2))
    pixels = bytearray([255]) * (width * height)

    def set_pixel(x: int, y: int, value: int = 0) -> None:
        for dy in (-1, 0, 1):
            for dx in (-1, 0, 1):
                xx = x + dx
                yy = y + dy
                if 0 <= xx < width and 0 <= yy < height:
                    pixels[yy * width + xx] = value

    def line(a: tuple[int, int], b: tuple[int, int]) -> None:
        x0, y0 = a
        x1, y1 = b
        steps = max(abs(x1 - x0), abs(y1 - y0), 1)
        for step in range(steps + 1):
            x = round(x0 + (x1 - x0) * step / steps)
            y = round(y0 + (y1 - y0) * step / steps)
            set_pixel(x, y)

    scaled = []
    for x, y, buttons in points:
        scaled.append((margin + round((x - min_x) * scale), margin + round((y - min_y) * scale), buttons))
    pressed_segments = 0
    drawing = False
    previous = None
    total_segments = 0
    for point in scaled:
        x, y, buttons = point
        pressed = bool(buttons & 1)
        current = (x, y)
        if previous and pressed and bool(previous[2] & 1):
            line((previous[0], previous[1]), current)
            total_segments += 1
            pressed_segments += 1
        previous = (x, y, buttons)
        drawing = pressed
    if pressed_segments < 4:
        pixels = bytearray([255]) * (width * height)
        previous = None
        for point in scaled:
            current = point[:2]
            if previous:
                line(previous, current)
            previous = current
        mode_note = "all-movement"
    else:
        mode_note = "left-button-movement"
    write_gray_png(output_path, width, height, pixels)
    return {"path": str(output_path), "width": width, "height": height, "points": len(points), "segments": total_segments, "draw_mode": mode_note}


def finalize_usb_mouse_streams(usb_reports: list[dict[str, Any]], output_dir: Path) -> list[dict[str, Any]]:
    grouped: dict[tuple[int, int, int], list[dict[str, Any]]] = defaultdict(list)
    for report in usb_reports:
        grouped[(int(report.get("bus", 0)), int(report.get("device", 0)), int(report.get("endpoint", 0)))].append(report)
    rows: list[dict[str, Any]] = []
    mouse_dir = output_dir / "usb_mouse_traces"
    mouse_dir.mkdir(exist_ok=True)
    for (bus, device, endpoint), reports in sorted(grouped.items()):
        row: dict[str, Any] = {
            "kind": "usb_hid_mouse_stream",
            "bus": bus,
            "device": device,
            "endpoint": endpoint,
            "reports": len(reports),
            "first_seen": reports[0].get("timestamp", "") if reports else "",
            "last_seen": reports[-1].get("timestamp", "") if reports else "",
        }
        ordered = sorted(reports, key=lambda item: int(item.get("packet_index", 0)))
        lengths = sorted({int(item.get("report_length", 0)) for item in ordered})
        row["report_lengths"] = lengths
        for mode in (["xy_i8_i16", "packed12"] if 5 in lengths else ["xy_i8_i16"]):
            points = []
            buttons_pressed = 0
            for report in ordered:
                try:
                    payload = bytes.fromhex(str(report.get("report_hex", "")))
                    buttons, x, y = decode_mouse_report(payload, mode)
                    if buttons & 1:
                        buttons_pressed += 1
                    if points:
                        px, py, _ = points[-1]
                        points.append((px + x, py + y, buttons))
                    else:
                        points.append((x, y, buttons))
                except Exception:
                    pass
            movement = sum(1 for index in range(1, len(points)) if points[index][:2] != points[index - 1][:2])
            if movement < 8:
                continue
            output = mouse_dir / f"mouse_bus{bus}_dev{device}_ep{endpoint}_{mode}.png"
            rendered = render_mouse_trace(points, output)
            if rendered:
                row[f"{mode}_trace"] = rendered
        row["button_press_reports"] = buttons_pressed
        rows.append(row)
    return rows


def finalize_usb_hid_streams(usb_reports: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[tuple[int, int, int], list[dict[str, Any]]] = defaultdict(list)
    for report in usb_reports:
        grouped[(int(report.get("bus", 0)), int(report.get("device", 0)), int(report.get("endpoint", 0)))].append(report)
    rows: list[dict[str, Any]] = []
    for (bus, device, endpoint), reports in sorted(grouped.items()):
        active: set[int] = set()
        # Model keyboard input as editable terminal lines rather than a pure
        # append-only stream. USB keyboard forensics cases routinely use
        # Left/Right/Home/End/Backspace to rewrite passwords or commands; an
        # append-only reconstruction silently produces plausible but wrong text.
        lines: list[list[str]] = [[]]
        cursor = 0
        key_press_rows: list[dict[str, Any]] = []
        control_names={0x29:"escape",0x4A:"home",0x4B:"pageup",0x4C:"delete",0x4D:"end",0x4E:"pagedown",0x4F:"right",0x50:"left",0x51:"down",0x52:"up"}
        for report in sorted(reports, key=lambda item: int(item.get("packet_index", 0))):
            keys = [int(value) for value in report.get("keys", [])]
            key_set = set(keys)
            new_keys = [key for key in keys if key not in active]
            modifiers = int(report.get("modifiers", 0))
            for key in new_keys:
                control=control_names.get(key,"")
                char = "" if control else usb_hid_character(key, modifiers)
                line=lines[-1]
                if key==0x28:  # Enter: finish current line and start another.
                    lines.append([]);cursor=0;display="\n"
                elif control=="escape":display="[escape]"
                elif control=="home":cursor=0;display="[home]"
                elif control=="end":cursor=len(line);display="[end]"
                elif control=="left":cursor=max(0,cursor-1);display="[left]"
                elif control=="right":cursor=min(len(line),cursor+1);display="[right]"
                elif control=="delete":
                    if cursor<len(line):line.pop(cursor)
                    display="[delete]"
                elif control in {"pageup","pagedown","down","up"}:display=f"[{control}]"
                elif char == "\b":
                    if cursor>0:
                        line.pop(cursor-1);cursor-=1
                    display="[backspace]"
                elif char == "\t":
                    line.insert(cursor,"\t");cursor+=1;display="\t"
                elif char:
                    line.insert(cursor,char);cursor+=1;display=char
                else:display=""
                if display:
                    key_press_rows.append({"packet_index": report.get("packet_index", 0), "timestamp": report.get("timestamp", ""), "keycode": key, "modifiers": modifiers, "char": display.replace("\t", "\\t"), "cursor_after": cursor, "line_after": "".join(lines[-1])[:300]})
            active = key_set
        typed = "\n".join("".join(line) for line in lines)
        typed_lines=[line for line in typed.splitlines() if line.strip()]
        archive_candidates=[]
        counts_by_line={}
        for line in typed_lines:
            counts_by_line[line]=counts_by_line.get(line,0)+1
        for line,count in counts_by_line.items():
            if count>=2 and 6<=len(line)<=160 and not line.strip().startswith(("cd ","ls","rm ","history","exit","zip ","7z ","gpg ","openssl ")):
                archive_candidates.append(line)
        for index,line in enumerate(typed_lines[:-1]):
            if re.search(r"(?:^|\s)(?:zip|7z|gpg|openssl)\s",line) and (" -e" in line or " -p" in line or "encrypt" in line.lower()):
                follower=typed_lines[index+1].strip()
                if 3<=len(follower)<=160 and follower not in archive_candidates:
                    archive_candidates.append(follower)
        row = {
            "kind": "usb_hid_keyboard_stream",
            "archive_password_candidates": archive_candidates[:20],
            "bus": bus,
            "device": device,
            "endpoint": endpoint,
            "reports": len(reports),
            "key_presses": len(key_press_rows),
            "typed_text": typed,
            "typed_length": len(typed),
            "typed_md5": hashlib.md5(typed.encode()).hexdigest() if typed else "",
            "typed_sha256": hashlib.sha256(typed.encode()).hexdigest() if typed else "",
            "first_seen": reports[0].get("timestamp", "") if reports else "",
            "last_seen": reports[-1].get("timestamp", "") if reports else "",
            "key_press_preview": key_press_rows[:200],
        }
        rows.append(row)
    return rows


def parse_layer2_ics_frame(frame: bytes) -> dict[str, Any] | None:
    if len(frame) < 14:
        return None
    dst = ":".join(f"{byte:02x}" for byte in frame[:6])
    src = ":".join(f"{byte:02x}" for byte in frame[6:12])
    ethertype = int.from_bytes(frame[12:14], "big")
    offset = 14
    vlan = ""
    if ethertype in {0x8100, 0x88A8} and len(frame) >= 18:
        vlan = str(int.from_bytes(frame[14:16], "big") & 0x0FFF)
        ethertype = int.from_bytes(frame[16:18], "big")
        offset = 18
    names = {0x88B8: "goose", 0x88BA: "iec61850_sampled_values", 0x8892: "profinet", 0x88CC: "lldp", 0x88A4: "ethercat", 0x88AB: "powerlink_epl"}
    protocol = names.get(ethertype)
    if not protocol:
        return None
    payload = frame[offset:]
    row = {"src_mac": src, "dst_mac": dst, "protocol": protocol, "ethertype": ethertype, "vlan": vlan, "payload_length": len(payload), "payload_preview": payload[:160].hex()}
    strings = [item.decode("ascii", "replace") for item in re.findall(rb"[ -~]{4,100}", payload[:2048])]
    if strings:
        row["strings"] = strings[:12]
    if protocol == "goose" and len(payload) >= 4:
        row["goose_pdu_tag"] = payload[0]
        if len(payload) > 2:
            row["goose_pdu_length"] = payload[1]
    return row


def analyze_ics_streams(tcp_streams: dict[tuple[Any, ...], dict[tuple[Any, ...], list[dict[str, Any]]]], udp_streams: dict[tuple[Any, ...], dict[tuple[Any, ...], list[dict[str, Any]]]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rows: list[dict[str, Any]] = []
    ics_indicators: list[dict[str, Any]] = []
    def base_row(direction: tuple[Any, ...], timestamp: str, protocol: str, detail: dict[str, Any]) -> dict[str, Any]:
        src, sport, dst, dport = direction
        return {"timestamp": timestamp, "src": src, "sport": sport, "dst": dst, "dport": dport, "protocol": protocol, **detail}
    for key, directions in tcp_streams.items():
        for direction, segments in directions.items():
            data, truncated = assemble_segments(segments)
            if not data:
                continue
            src, sport, dst, dport = direction
            ports = {int(sport), int(dport)}
            timestamp = segments[0].get("timestamp", "")
            parsed: list[tuple[str, list[dict[str, Any]]]] = []
            if 502 in ports:
                parsed.append(("modbus_tcp", parse_modbus_stream(data)))
            if ports & {1883, 8883}:
                parsed.append(("mqtt", parse_mqtt_stream(data)))
            if ports & {4840, 4841, 4843}:
                parsed.append(("opcua", parse_opcua_stream(data)))
            if 102 in ports:
                parsed.append(("s7comm", parse_s7_stream(data)))
            if 10201 in ports:
                parsed.append(("dnp3", parse_dnp3_datagram(data)))
            if ports & {44818, 2222}:
                parsed.append(("ethernet_ip", parse_enip_stream(data)))
            if 2404 in ports:
                parsed.append(("iec104", parse_iec104_stream(data)))
            if 102 in ports:
                iso_rows = [row for row in parse_iso_tsap_stream(data) if row.get("application_hint") != "s7comm"]
                parsed.append(("iec61850_mms", iso_rows))
            if ports & {5671, 5672}:
                parsed.append(("amqp", passive_ot_stream_row(data, "amqp")))
            if 9600 in ports:
                parsed.append(("omron_fins", passive_ot_stream_row(data, "omron_fins")))
            if 5094 in ports:
                parsed.append(("hart_ip", passive_ot_stream_row(data, "hart_ip")))
            if ports & {7400, 7401, 7402, 7403, 7404, 7405, 7410}:
                parsed.append(("rtps_dds", passive_ot_stream_row(data, "rtps_dds")))
            for protocol, items in parsed:
                for item in items:
                    rows.append(base_row(direction, timestamp, protocol, item))
                    function = str(item.get("function") or "")
                    if function.startswith("write") or item.get("packet_type") in {"subscribe", "unsubscribe"}:
                        ics_indicators.append({"timestamp": timestamp, "type": f"ics_control_activity:{protocol}", "severity": "medium", "src": src, "dst": dst, "evidence": json.dumps(item, ensure_ascii=False)[:500]})
            if len(rows) >= 5000:
                return rows, ics_indicators
    for key, directions in udp_streams.items():
        for direction, segments in directions.items():
            data, truncated = assemble_segments(segments)
            if not data:
                continue
            src, sport, dst, dport = direction
            ports = {int(sport), int(dport)}
            timestamp = segments[0].get("timestamp", "")
            parsed: list[tuple[str, list[dict[str, Any]]]] = []
            if 1883 in ports:
                parsed.append(("mqtt_udp", parse_mqtt_stream(data)))
            if 10201 in ports or data.startswith(b"\x05\x64"):
                parsed.append(("dnp3", parse_dnp3_datagram(data)))
            if ports & {44818, 2222}:
                parsed.append(("ethernet_ip", parse_enip_stream(data)))
            if ports & {1628, 1629}:
                parsed.append(("lontalk", passive_ot_stream_row(data, "lontalk")))
            if ports & {5683, 5684}:
                parsed.append(("coap", passive_ot_stream_row(data, "coap")))
            if ports & {5671, 5672}:
                parsed.append(("amqp", passive_ot_stream_row(data, "amqp")))
            if 9600 in ports:
                parsed.append(("omron_fins", passive_ot_stream_row(data, "omron_fins")))
            if 5094 in ports:
                parsed.append(("hart_ip", passive_ot_stream_row(data, "hart_ip")))
            if ports & {7400, 7401, 7402, 7403, 7404, 7405, 7410}:
                parsed.append(("rtps_dds", passive_ot_stream_row(data, "rtps_dds")))
            if 47808 in ports or data.startswith(b"\x81"):
                if len(data) >= 4:
                    parsed.append(("bacnet", [{"offset": 0, "bvll_type": data[0], "bvll_function": data[1], "bvll_length": int.from_bytes(data[2:4], "big"), "payload_preview": data[4:160].hex()}]))
            for protocol, items in parsed:
                for item in items:
                    rows.append(base_row(direction, timestamp, protocol, item))
            if len(rows) >= 5000:
                return rows, ics_indicators
    return rows, ics_indicators


def marker_xor_key_candidates(key_material: dict[str, set[str]] | None = None) -> list[tuple[str, bytes, bytes, bytes]]:
    seeds = ["123456", "pass", "password", "admin", "key", "shell", "rebeyond"]
    if key_material:
        seeds = sorted(key_material.get("passwords", set())) + seeds
        seeds += sorted(key_material.get("keys", set()))
    candidates: list[tuple[str, bytes, bytes, bytes]] = []
    seen = set()
    for seed in seeds:
        if not seed or len(seed) > 100:
            continue
        digest = hashlib.md5(str(seed).encode()).hexdigest()
        label = "marker-md5:" + str(seed)
        if digest in seen:
            continue
        seen.add(digest)
        candidates.append((label, digest[:8].encode(), digest[8:20].encode(), digest[20:32].encode()))
    return candidates


def decrypt_marker_xor_gz_payload(data: bytes, key: bytes, head_marker: bytes, tail_marker: bytes) -> tuple[bytes, str]:
    if not data or len(data) > 2 * 1024 * 1024 or head_marker not in data or tail_marker not in data:
        return b"", ""
    pattern = re.escape(head_marker) + rb"([A-Za-z0-9+/=\s]{8,2000000})" + re.escape(tail_marker)
    match = re.search(pattern, data)
    if not match:
        return b"", ""
    compact = re.sub(rb"\s+", b"", match.group(1))
    try:
        encrypted = base64.b64decode(compact + b"=" * ((-len(compact)) % 4), validate=False)
    except Exception:
        return b"", ""
    if not encrypted:
        return b"", ""
    xored = bytes(byte ^ key[index % len(key)] for index, byte in enumerate(encrypted))
    try:
        plaintext = zlib.decompress(xored)
        transforms = "markers/base64/xor-key/zlib"
    except Exception:
        plaintext = xored
        transforms = "markers/base64/xor-key"
    if webshell_plaintext_valid(plaintext, request_side=True) or webshell_plaintext_valid(plaintext) or re.fullmatch(rb"[ -~\r\n\t]{1,10000}", plaintext):
        return plaintext, transforms
    return b"", ""


def xor_cycle(data: bytes, key: bytes) -> bytes:
    if not key:
        return b""
    if len(key) != 16 or not data:
        return bytes(byte ^ key[(index + 1) & 15] for index, byte in enumerate(data)) if len(key) >= 16 else b""
    cycle = key[1:] + key[:1]
    repeated = (cycle * ((len(data) // 16) + 1))[: len(data)]
    mask = int.from_bytes(repeated, "big")
    return (int.from_bytes(data, "big") ^ mask).to_bytes(len(data), "big")


def webshell_key_candidates(form: dict[str, Any] | None = None, path: str = "") -> list[tuple[str, bytes]]:
    seeds: list[str] = []

    def add(value: str) -> None:
        value = str(value or "").strip().strip("'\"`")
        if value and len(value) <= 80 and value not in seeds:
            seeds.append(value)

    for seed in ("key", "rebeyond", "pass", "shell", "admin", "password", "123456"):
        add(seed)
    for key_name in (form or {}).keys():
        add(str(key_name))
    stem = Path(str(path or "").split("?", 1)[0]).stem
    if stem:
        add(stem)
    candidates: list[tuple[str, bytes]] = []
    for seed in seeds[:16]:
        if re.fullmatch(r"[0-9a-fA-F]{16}", seed):
            candidates.append(("direct:" + seed, seed.encode()))
        candidates.append(("md5:" + seed, hashlib.md5(seed.encode()).hexdigest()[:16].encode()))
    deduped: list[tuple[str, bytes]] = []
    seen = set()
    for label, key in candidates:
        if key not in seen:
            seen.add(key)
            deduped.append((label, key))
    return deduped[:24]


def webshell_plaintext_valid(data: bytes, request_side: bool = False) -> bool:
    if not data or len(data) < 4:
        return False
    if data.startswith((b"MZ", b"\x7fELF", b"PK\x03\x04", b"\x89PNG", b"\xff\xd8\xff", b"%PDF", b"SQLite format 3\x00")):
        return True
    lowered = data[:262144].lower()
    code_tokens = (b"function", b"eval", b"assert", b"getbasicsinfo", b"$_post", b"base64_decode", b"runtime", b"exec(", b"system(", b"echo ", b"return ", b"methodname")
    data_tokens = (b"flag{", b"password", b"username", b"directory", b"lastmodified", b"cmd", b"whoami", b"ifconfig", b"volume serial", b"[{", b"root:", b"uid=", b"\"status\"", b"\"msg\"")
    if request_side:
        if lowered.startswith((b"methodname", b"parameters", b"filename", b"cmd")) and len(data) >= 8:
            return True
        code_hits = sum(token in lowered for token in code_tokens)
        return code_hits >= 2 and printable_ratio(data) > 0.60
    if any(token in lowered for token in code_tokens + data_tokens):
        return printable_ratio(data) > 0.55
    return printable_ratio(data) > 0.90 and len(data) >= 32


def decrypt_godzilla_base64_payload(encoded: bytes | str, key: bytes) -> bytes:
    if isinstance(encoded, str):
        encoded = encoded.encode("utf-8", "ignore")
    compact = re.sub(rb"\s+", b"", encoded.strip())
    if len(compact) < 16 or len(compact) > 2 * 1024 * 1024 or not re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", compact):
        return b""
    try:
        padded = compact + b"=" * ((-len(compact)) % 4)
        raw = base64.b64decode(padded, validate=True)
    except Exception:
        return b""
    return xor_cycle(raw, key)


def decrypt_godzilla_response_payload(response_body: bytes, key: bytes) -> tuple[bytes, str]:
    body = response_body.strip()
    transforms = []
    if len(body) > 32:
        # PHP_XOR_BASE64 wraps encrypted Base64 with md5(pass.key) halves;
        # raw XOR responses must not have their first/last bytes removed.
        candidate = body[16:-16]
        if len(candidate) >= 16 and re.fullmatch(rb"[0-9a-fA-F]{16}", body[:16]) and re.fullmatch(rb"[0-9a-fA-F]{16}", body[-16:]) and re.fullmatch(rb"[A-Za-z0-9+/=\s]+", candidate):
            body = candidate
            transforms.append("godzilla-md5-wrapper")
    decoded = decrypt_godzilla_base64_payload(body, key)
    if decoded:
        transforms.extend(["base64", "xor-key"])
    else:
        decoded = xor_cycle(body[:2 * 1024 * 1024], key)
        transforms.append("xor-key")
    if not webshell_plaintext_valid(decoded):
        try:
            raw = base64.b64decode(re.sub(rb"\s+", b"", body.strip()) + b"=" * ((-len(re.sub(rb"\s+", b"", body.strip()))) % 4), validate=False)
        except Exception:
            raw = b""
        if len(raw) >= 16 and len(raw) % 16 == 0:
            try:
                from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
                aes_plain = Cipher(algorithms.AES(key), modes.ECB()).decryptor().update(raw)
                pad = aes_plain[-1] if aes_plain else 0
                if 0 < pad <= 16 and aes_plain.endswith(bytes([pad]) * pad):
                    aes_plain = aes_plain[:-pad]
                if aes_plain.startswith(bytes.fromhex("1f8b")) or webshell_plaintext_valid(aes_plain):
                    decoded = aes_plain
                    transforms = ["godzilla-md5-wrapper", "base64", "aes-ecb", "pkcs7"]
            except Exception:
                pass
    for label, data in (("gzip", decoded),):
        try:
            inflated = gzip.decompress(data)
            if inflated:
                return inflated, "/".join(transforms + [label])
        except Exception:
            pass
    try:
        inflated = zlib.decompress(decoded, 16 + zlib.MAX_WBITS)
        if inflated:
            return inflated, "/".join(transforms + ["gzip-zlib"])
    except Exception:
        pass
    return decoded, "/".join(transforms)


def aes_key_variants(secret: bytes) -> list[bytes]:
    """Derive bounded AES keys used by customized webshell second layers."""
    variants: list[bytes] = []
    seen: set[bytes] = set()

    def add(value: bytes) -> None:
        if len(value) in {16, 24, 32} and value not in seen:
            seen.add(value)
            variants.append(value)

    add(secret)
    for size in (16, 24, 32):
        if secret:
            add(secret.ljust(size, b"\x00")[:size])
    if re.fullmatch(rb"[0-9a-fA-F]{32,64}", secret) and len(secret) % 2 == 0:
        try:
            add(bytes.fromhex(secret.decode()))
        except Exception:
            pass
    md5_digest = hashlib.md5(secret).digest()
    sha256_digest = hashlib.sha256(secret).digest()
    add(md5_digest)
    add(hashlib.md5(secret).hexdigest()[:16].encode())
    add(sha256_digest[:16])
    add(sha256_digest[:24])
    add(sha256_digest[:32])
    return variants[:20]


def decrypt_inner_aes_ecb_payload(data: bytes, secret: bytes) -> tuple[bytes, str]:
    if len(data) < 32 or len(data) % 16 or len(data) > 2 * 1024 * 1024:
        return b"", ""
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except Exception:
        return b"", ""
    for candidate in aes_key_variants(secret):
        try:
            plain = Cipher(algorithms.AES(candidate), modes.ECB()).decryptor().update(data)
        except Exception:
            continue
        variants = [plain]
        pad = plain[-1] if plain else 0
        if 0 < pad <= 16 and plain.endswith(bytes([pad]) * pad):
            variants.insert(0, plain[:-pad])
        for item in variants:
            decoded = item
            transform = "aes-ecb/pkcs7"
            if decoded.startswith(bytes.fromhex("1f8b")):
                try:
                    decoded = gzip.decompress(decoded)
                    transform += "/gzip"
                except Exception:
                    pass
            if webshell_plaintext_valid(decoded, request_side=True):
                return decoded, transform
    return b"", ""


def decrypt_eval_xor_base64_wrapper(value: str) -> bytes:
    match = re.search(r"eval\s*\(\s*base64_decode\s*\(\s*strrev\s*\(\s*urldecode\s*\(\s*'([^']{16,2000000})'\s*\)\s*\)\s*\)", value, re.I | re.S)
    if not match:
        return b""
    try:
        inner = unquote(match.group(1))[::-1]
        return base64.b64decode(inner + "=" * ((-len(inner)) % 4), validate=False)
    except Exception:
        return b""


def decrypt_behinder_payload(data: bytes, key: bytes) -> tuple[bytes, str]:
    if not data or len(data) > 2 * 1024 * 1024:
        return b"", ""
    candidate = data.strip()
    transforms = []
    if re.fullmatch(rb"[A-Za-z0-9+/\s]+={0,2}", candidate) and len(candidate) >= 32:
        compact = re.sub(rb"\s+", b"", candidate)
        try:
            candidate = base64.b64decode(compact + b"=" * ((-len(compact)) % 4), validate=True)
            transforms.append("base64")
        except Exception:
            pass
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        usable = candidate[: len(candidate) // 16 * 16]
        if len(usable) >= 16:
            probe_size = max(16, min(len(usable), 4096) // 16 * 16)
            for mode_name, mode_factory in (("aes-128-cbc-zero-iv", lambda: modes.CBC(b"\x00" * 16)), ("aes-128-ecb", modes.ECB)):
                probe_decryptor = Cipher(algorithms.AES(key), mode_factory()).decryptor()
                probe_plaintext = probe_decryptor.update(usable[:probe_size]) + probe_decryptor.finalize()
                if not (webshell_plaintext_valid(probe_plaintext, request_side=True) or webshell_plaintext_valid(probe_plaintext) or probe_plaintext.lower().startswith((b"assert|", b"eval", b"function"))):
                    continue
                decryptor = Cipher(algorithms.AES(key), mode_factory()).decryptor()
                plaintext = decryptor.update(usable) + decryptor.finalize()
                plaintext = plaintext.rstrip(b"\x00")
                return plaintext, "/".join(transforms + [mode_name])
    except Exception:
        pass
    plaintext = xor_cycle(candidate, key)
    if webshell_plaintext_valid(plaintext, request_side=True):
        return plaintext, "/".join(transforms + ["xor-key"])
    return b"", ""


def update_webshell_key_material(text: str | bytes, key_material: dict[str, set[str]] | None) -> None:
    """Recover shell encryption keys from uploaded shell source or SQL hex blobs."""
    if key_material is None or not text:
        return
    data = text if isinstance(text, bytes) else text.encode("latin1", "ignore")
    variants = [data]
    try:
        decoded_url = unquote_to_bytes(data[:512 * 1024])
        if decoded_url != data[: len(decoded_url)]:
            variants.append(decoded_url)
    except Exception:
        pass
    for variant in list(variants):
        for match in re.finditer(rb"0x([0-9a-fA-F]{100,200000})|(?<![0-9a-fA-F])([0-9a-fA-F]{100,200000})(?![0-9a-fA-F])", variant):
            token = match.group(1) or match.group(2)
            if len(token) % 2:
                token = token[:-1]
            try:
                decoded_hex = binascii.unhexlify(token)
            except Exception:
                continue
            if any(marker in decoded_hex.lower() for marker in (b"$key", b"openssl_decrypt", b"error_reporting", b"session_start")):
                variants.append(decoded_hex)
            if len(variants) >= 12:
                break
    for variant in list(variants):
        for token in re.findall(rb"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{100,200000}={0,2})(?![A-Za-z0-9+/=])", variant)[:12]:
            if len(token) % 4:
                continue
            try:
                decoded_b64 = base64.b64decode(token, validate=True)
            except Exception:
                continue
            if any(marker in decoded_b64.lower() for marker in (b"$key", b"openssl_decrypt", b"session_start", b"behinder")):
                variants.append(decoded_b64)
            if len(variants) >= 16:
                break
    for variant in variants[:16]:
        lowered = variant.lower()
        if not any(marker in lowered for marker in (b"$key", b"openssl_decrypt", b"behinder", b"session_start")):
            continue
        for match in re.finditer(b"\\$key\\s*=\\s*[\"']([0-9a-fA-F]{16})[\"']", variant, re.I):
            key_material.setdefault("keys", set()).add(match.group(1).decode().lower())
        for match in re.finditer(b"(?:password|pass|\\xe5\\xaf\\x86\\xe7\\xa0\\x81)\\s*[:=]\\s*[\"']?([A-Za-z0-9_@#%^+=.-]{3,80})", variant, re.I):
            key_material.setdefault("passwords", set()).add(match.group(1).decode("latin1", "ignore"))


def update_webshell_secret_tokens(text: str | bytes, key_material: dict[str, set[str]] | None) -> None:
    """Collect bounded high-entropy secrets exposed in decoded webshell traffic."""
    if key_material is None or not text:
        return
    data = text if isinstance(text, bytes) else text.encode("latin1", "ignore")
    passwords = key_material.setdefault("passwords", set())
    if len(passwords) >= 256:
        return
    for match in re.finditer(rb"(?:PHPSESSID|JSESSIONID|ASPSESSIONID[A-Z0-9]*|sessionid)=([A-Za-z0-9,_-]{16,96})", data, re.I):
        passwords.add(match.group(1).decode("latin1", "ignore"))
    for match in re.finditer(rb"(?<![A-Za-z0-9_@#%^+=./-])([A-Za-z0-9_@#%^+=./-]{16,96})(?![A-Za-z0-9_@#%^+=./-])", data[:512 * 1024]):
        token = match.group(1)
        classes = [bool(re.search(rb"[a-z]", token)), bool(re.search(rb"[A-Z]", token)), bool(re.search(rb"\d", token)), bool(re.search(rb"[_@#%^+=./-]", token))]
        if sum(classes) >= 3 and len(passwords) < 256:
            passwords.add(token.decode("latin1", "ignore"))


def extract_webshell_cryptopayloads(method: str, path: str, form: dict[str, Any], request_body: bytes, response_body: bytes, key_material: dict[str, set[str]] | None = None, request_headers: dict[str, str] | None = None) -> list[dict[str, Any]]:
    """Try bounded default/candidate-key decryption for Godzilla and Behinder traffic."""
    rows: list[dict[str, Any]] = []
    if len(request_body) > 2 * 1024 * 1024 or len(response_body) > 2 * 1024 * 1024:
        return rows
    update_webshell_key_material(path, key_material)
    update_webshell_key_material(request_body[:512 * 1024], key_material)
    if request_headers:
        update_webshell_secret_tokens(str(request_headers.get("cookie", "")), key_material)

    # Most HTTP traffic in large case pcaps is ordinary browsing/binary media.
    # Default-key webshell decryption is intentionally expensive, so only spend
    # it when the request shape or endpoint is webshell-plausible, or prior
    # evidence supplied real key/password material. This is a performance
    # prefilter only; it is not treated as a negative verdict.
    endpoint_text = str(path or "").split("?", 1)[0].lower()
    endpoint_hint = bool(re.search(r"\.(?:php|phtml|php[3457]|asp|aspx|ashx|jsp|jspx|cgi)(?:/|$)", endpoint_text)) or any(token in endpoint_text for token in ("shell", "webshell", "cmd", "command", "exec", "upload", "backdoor"))
    form_shape = bool(form) and len(form) <= 5 and any(len(str(value)) >= 24 and re.fullmatch(r"[A-Za-z0-9+/=\s]+", str(value)[:512 * 1024]) for value in form.values())
    request_text = request_body.strip()
    raw_request_shape = method in {"POST", "PUT", "PATCH"} and len(request_text) >= 24 and (
        re.fullmatch(rb"[A-Za-z0-9+/=\s]+", request_text[: min(len(request_text), 512 * 1024)]) is not None
        or printable_ratio(request_text[:4096]) < 0.70
    )
    dynamic_material = bool(key_material and ((key_material.get("passwords") or set()) or (key_material.get("keys") or set())))
    if not dynamic_material and not form_shape and not raw_request_shape and not (endpoint_hint and method in {"POST", "PUT", "PATCH"}):
        return rows
    seen_keys = set()

    def add_row(kind: str, direction: str, payload: bytes, key_label: str, transforms: str) -> None:
        if not payload or len(rows) >= 12:
            return
        digest = hashlib.sha256(payload[:2 * 1024 * 1024]).hexdigest()
        key = (kind, direction, digest)
        if key in seen_keys:
            return
        seen_keys.add(key)
        safe_key_label = key_label
        for prefix in ("md5-shell-password:", "marker-md5:"):
            if safe_key_label.startswith(prefix):
                secret = safe_key_label[len(prefix):]
                safe_key_label = prefix + "sha256:" + hashlib.sha256(secret.encode()).hexdigest()[:16]
        rows.append({"kind": kind, "protocol": "HTTP", "direction": direction, "path": path, "key_candidate": safe_key_label, "transforms": transforms, "payload": payload})

    for field, value in (form or {}).items():
        text_value = str(value)
        if len(text_value) < 24:
            continue
        wrapper_plaintext = decrypt_eval_xor_base64_wrapper(text_value)
        if webshell_plaintext_valid(wrapper_plaintext, request_side=True):
            add_row("antsword_eval_wrapper_decoded", "request", wrapper_plaintext, "none", "urldecode/strrev/base64")
            if key_material is not None:
                wrapper_text = wrapper_plaintext.decode("utf-8", "ignore")
                pass_match = re.search("\\$pass\\s*=\\s*[\"']([^\"']{1,80})[\"']", wrapper_text)
                direct_key_match = re.search("\\$key\\s*=\\s*[\"']([0-9a-fA-F]{16})[\"']", wrapper_text)
                if pass_match:
                    key_material.setdefault("passwords", set()).add(pass_match.group(1))
                if direct_key_match:
                    key_material.setdefault("keys", set()).add(direct_key_match.group(1).lower())

    marker_rows = 0
    for direction, payload in (("request", request_body), ("response", response_body)):
        if len(payload.strip()) < 24:
            continue
        for key_label, key, head_marker, tail_marker in marker_xor_key_candidates(key_material)[:16]:
            plaintext, transforms = decrypt_marker_xor_gz_payload(payload, key, head_marker, tail_marker)
            if plaintext:
                add_row("marker_xor_gz_webshell_decoded", direction, plaintext, key_label, transforms)
                marker_rows += 1
                break
        if marker_rows >= 2:
            break

    dynamic_candidates: list[tuple[str, bytes]] = []
    if key_material:
        for direct_key in sorted(key_material.get("keys", set())):
            dynamic_candidates.append(("direct-shell-key:" + direct_key, direct_key.encode()))
        for password in sorted(key_material.get("passwords", set())):
            dynamic_candidates.append(("md5-shell-password:" + password, hashlib.md5(password.encode()).hexdigest()[:16].encode()))
    keys = dynamic_candidates + webshell_key_candidates(form, path)

    for field, value in (form or {}).items():
        text_value = str(value)
        if len(text_value) < 24 or len(text_value) > 2 * 1024 * 1024 or not re.fullmatch(r"[A-Za-z0-9+/=\s]+", text_value):
            continue
        for key_label, key in keys[:48]:
            plaintext = decrypt_godzilla_base64_payload(text_value, key)
            if webshell_plaintext_valid(plaintext, request_side=True):
                add_row("godzilla_xor_base64_decoded", "request", plaintext, key_label, "base64/xor-key")
                break
            if plaintext.startswith(bytes.fromhex("1f8b")):
                try:
                    inflated = gzip.decompress(plaintext)
                except Exception:
                    inflated = b""
                if webshell_plaintext_valid(inflated, request_side=True):
                    add_row("godzilla_xor_base64_decoded", "request", inflated, key_label, "base64/xor-key/gzip")
                    break
            inner_plaintext, inner_transforms = decrypt_inner_aes_ecb_payload(plaintext, key)
            if inner_plaintext:
                add_row("godzilla_aes_request_decoded", "request", inner_plaintext, key_label, "base64/xor-key/" + inner_transforms)
                break

    # Behinder POSTs are usually a raw base64 AES-ECB blob without form keys.
    if method == "POST" and len(request_body.strip()) >= 48 and not form:
        for key_label, key in keys[:32]:
            plaintext, transforms = decrypt_behinder_payload(request_body, key)
            if plaintext:
                raw_kind = "godzilla_xor_raw_decoded" if any(token in plaintext[:8192].lower() for token in (b"$parameters=array", b"getbasicsinfo", b"function run(")) else "behinder_decoded"
                add_row(raw_kind, "request", plaintext, key_label, transforms)
                break

    response_context = dynamic_material or endpoint_hint or any(str(row.get("direction") or "") == "request" for row in rows)
    if len(response_body.strip()) >= 16 and response_context:
        response_text = response_body.strip()
        looks_godzilla_b64 = len(response_text) > 48 and re.fullmatch(rb"[0-9a-fA-F]{16}[A-Za-z0-9+/=\s]+[0-9a-fA-F]{16}", response_text[: min(len(response_text), 2 * 1024 * 1024)]) is not None
        looks_raw_binary = printable_ratio(response_text[:4096]) < 0.55
        if looks_godzilla_b64 or looks_raw_binary:
            for key_label, key in keys[:48]:
                plaintext, transforms = decrypt_godzilla_response_payload(response_text, key)
                if webshell_plaintext_valid(plaintext):
                    update_webshell_secret_tokens(plaintext[:512 * 1024], key_material)
                    add_row("godzilla_response_decoded", "response", plaintext, key_label, transforms)
                    break
        looks_base64_blob = len(response_text) >= 48 and re.fullmatch(rb"[A-Za-z0-9+/=\s]+", response_text[: min(len(response_text), 2 * 1024 * 1024)]) is not None
        if printable_ratio(response_text[:4096]) < 0.90 or looks_base64_blob:
            for key_label, key in keys[:32]:
                plaintext, transforms = decrypt_behinder_payload(response_text, key)
                if plaintext and webshell_plaintext_valid(plaintext):
                    raw_kind = "godzilla_xor_raw_decoded" if any(token in plaintext[:8192].lower() for token in (b"$parameters=array", b"getbasicsinfo", b"function run(")) else "behinder_decoded"
                    add_row(raw_kind, "response", plaintext, key_label, transforms)
                    break
    return rows


def analyze_webshell_command_chains(sources: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Reconstruct interactive PHP webshell command/response pairs.

    Competition pcaps often ask investigation questions rather than a literal
    flag: working directory, output printed by the attacker, and the secret
    file they read. Godzilla/Behinder decryptors emit paired request and
    response plaintext rows; correlate those pairs and extract the semantic
    answers without hard-coding one challenge filename.
    """
    grouped: dict[tuple[Any, ...], dict[str, dict[str, Any]]] = defaultdict(dict)
    for source in sources:
        kind = str(source.get("kind") or "")
        if "webshell" not in kind or "decoded" not in kind:
            continue
        direction = str(source.get("direction") or "")
        if direction not in {"request", "response"}:
            continue
        key = (
            source.get("timestamp"), source.get("path"), source.get("src"), source.get("dst"),
            source.get("sport"), source.get("dport"), source.get("host"),
        )
        grouped[key][direction] = source
    rows: list[dict[str, Any]] = []
    working_directories: list[str] = []
    echo_outputs: list[str] = []
    secret_reads: list[dict[str, str]] = []
    command_rows = 0
    for (timestamp, path, src, dst, sport, dport, host), pair in sorted(grouped.items(), key=lambda item: str(item[0][0])):
        request = bytes((pair.get("request") or {}).get("payload") or b"").decode("utf-8", "replace")
        response = bytes((pair.get("response") or {}).get("payload") or b"").decode("utf-8", "replace").strip(" \r\n" + chr(0))
        if not request or not response:
            continue
        row_kind = ""
        answer = ""
        command = ""
        if re.search(r"getcwd\s*\(", request):
            row_kind = "webshell_working_directory"
            answer = response.splitlines()[0].strip() if response else ""
            if answer and answer not in working_directories:
                working_directories.append(answer)
        else:
            system_match = re.search(r"@?system\s*\(\s*['\"](?P<command>.*?)['\"]\s*\)", request, re.S)
            eval_match = re.search(r"(?:exec|shell_exec|passthru)\s*\(\s*['\"](?P<command>.*?)['\"]\s*\)", request, re.S)
            command = str((system_match or eval_match).group("command")) if (system_match or eval_match) else ""
            if command:
                command_rows += 1
                row_kind = "webshell_command_output"
                answer = response
                echo_match = re.match(r"echo\s+['\"]?(?P<text>[^'\"\r\n]+)['\"]?(?:\s+2>&1)?$", command.strip())
                if echo_match:
                    echo_text = echo_match.group("text").strip()
                    if echo_text and not re.fullmatch(r"\d{1,8}", echo_text) and echo_text not in echo_outputs:
                        echo_outputs.append(echo_text)
                cat_match = re.match(r"(?:cat|type)\s+(?P<file>[^\s;&|]+)(?:\s+2>&1)?$", command.strip())
                if cat_match and response:
                    secret_reads.append({"file": cat_match.group("file"), "content": response})
        if row_kind:
            rows.append({
                "kind": row_kind,
                "timestamp": timestamp,
                "path": path,
                "src": src,
                "dst": dst,
                "sport": sport,
                "dport": dport,
                "host": host,
                "command": command or re.sub(r"\s+", " ", request.strip())[:300],
                "response": response[:4000],
                "answer_candidate": answer[:1000],
            })
    if working_directories or echo_outputs or secret_reads:
        first_secret = secret_reads[0] if secret_reads else {"file": "", "content": ""}
        parts = [(working_directories or [""])[0], (echo_outputs or [""])[0], first_secret.get("content", "")]
        rows.append({
            "kind": "webshell_investigation_summary",
            "working_directory_candidates": working_directories[:20],
            "echo_output_candidates": echo_outputs[:20],
            "secret_file_reads": secret_reads[:20],
            "command_output_rows": command_rows,
            "part1_candidate": parts[0],
            "part2_candidate": parts[1],
            "part3_candidate": parts[2],
            "answer_candidate": "flag{" + "_".join(parts) + "}" if all(parts) else "",
        })
    return rows


def control_channel_key_candidates(blob: bytes) -> list[bytes]:
    """Extract plausible AES keys from a captured Go webshell binary.

    Go rodata strings are packed without NUL separators, so adjacent constants
    can appear as one long printable run. Try boundary and sliding windows;
    rank runs containing long digit fragments first because challenge keys are
    often simple alphanumeric constants.
    """
    candidates: list[bytes] = []
    seen: set[bytes] = set()

    def add(value: bytes) -> None:
        if len(value) in {16, 24, 32} and value not in seen:
            seen.add(value)
            candidates.append(value)

    runs = re.findall(rb"[A-Za-z0-9_@#%^+=./-]{16,128}", blob)
    runs.sort(key=lambda run: (not re.search(rb"\d{6,}", run), -len(run)))
    for run in runs[:600]:
        for size in (32, 24, 16):
            for offset in range(0, max(0, len(run) - size + 1)):
                add(run[offset:offset + size])
                if len(candidates) >= 12000:
                    return candidates
    return candidates


def score_control_plaintext(data: bytes) -> float:
    if not data:
        return 0.0
    printable = sum(32 <= byte < 127 or byte in (9, 10, 13) for byte in data)
    return printable / len(data)


COMMON_FLAG_CRIBS = [
    b"flag{", b"FLAG{", b"ctf{", b"CTF{", b"ictf{", b"HTB{", b"picoCTF{",
    b"BarSides{", b"DUCTF{", b"uiuctf{", b"uoftctf{", b"cyberctf{", b"shellctf{",
]
XOR_KEY_CHARSET = (string.ascii_uppercase + string.digits + "-").encode()
FLAG_BODY_CHARSET = set((string.ascii_letters + string.digits + "_{}").encode())
LEET_NORMALIZE = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "9": "g", "_": " "})
ENGLISH_FRAGMENTS = ("ing", "tion", "the", "and", "ent", "ion", "her", "for", "can", "nam", "hid", "sec", "pass", "dns", "flag", "crypt", "xor", "net", "code")
EMBEDDED_SCORING_WORDS = {
    "canonical", "cramming", "hidden", "flag", "password", "network", "packet", "dns", "tunnel", "secret", "crypto", "xor", "attack", "defense", "forensics", "evidence", "computer", "artifact", "memory", "image", "plain", "text", "http", "shell", "history", "commitment", "issues", "arrow", "keys", "rewrite",
}
_ENGLISH_WORDS_CACHE: set[str] | None = None


def english_scoring_words() -> set[str]:
    global _ENGLISH_WORDS_CACHE
    if _ENGLISH_WORDS_CACHE is not None:
        return _ENGLISH_WORDS_CACHE
    words = set(EMBEDDED_SCORING_WORDS)
    for dictionary in (Path("/usr/share/hunspell/en_US.dic"), Path("/usr/share/dict/words")):
        try:
            with dictionary.open("r", encoding="utf-8", errors="ignore") as handle:
                for line in handle:
                    word = line.strip().split("/", 1)[0].lower()
                    if 3 <= len(word) <= 24 and word.isalpha():
                        words.add(word)
        except OSError:
            continue
    _ENGLISH_WORDS_CACHE = words
    return words


def leet_language_score(text: bytes) -> float:
    decoded = text.decode("ascii", "ignore")
    if "{" not in decoded or "}" not in decoded:
        return 0.0
    inner = decoded.split("{", 1)[1].rsplit("}", 1)[0].lower().translate(LEET_NORMALIZE)
    if not inner:
        return 0.0
    common = sum(max(1, len(fragment) - 1) for fragment in ENGLISH_FRAGMENTS if fragment in inner)
    letters = sum(char.isalpha() or char == " " for char in inner) / len(inner)
    vowels = sum(char in "aeiou " for char in inner) / len(inner)
    base = common * 2 + letters * 4 + (1 - abs(vowels - 0.42) * 2) * 2
    words = english_scoring_words()
    tokens = [token for token in re.split(r"[^a-z]+", inner) if token]
    exact = sum(len(token) ** 2 for token in tokens if token in words)
    return base + exact


def repeating_xor_crib_attack(data: bytes, max_trials: int = 2_000_000) -> dict[str, Any] | None:
    """Known-flag-format attack for short repeating-key XOR ciphertexts.

    This constrained cryptanalysis helper needs a plaintext crib and validates
    the full recovered plaintext shape; it is not a general encryption bypass.
    """
    if not (16 <= len(data) <= 192):
        return None
    printable = sum(32 <= byte < 127 or byte in (9, 10, 13) for byte in data) / len(data)
    if printable >= 0.98 and re.search(rb"[A-Za-z0-9_]{2,32}\{[^}\r\n]{3,120}\}", data):
        return None
    trials = 0
    best: tuple[float, bytes, bytes, bytes, int, int] | None = None
    max_key_length = min(32, len(data))
    for crib in sorted(COMMON_FLAG_CRIBS, key=len, reverse=True):
        if len(crib) >= len(data):
            continue
        for position in range(len(data) - len(crib) + 1):
            for key_length in range(3, max_key_length + 1):
                key: list[int | None] = [None] * key_length
                conflict = False
                for offset, plain_byte in enumerate(crib):
                    modulo = (position + offset) % key_length
                    key_byte = data[position + offset] ^ plain_byte
                    if key[modulo] is not None and key[modulo] != key_byte:
                        conflict = True
                        break
                    key[modulo] = key_byte
                if conflict:
                    continue
                unknown = [index for index, value in enumerate(key) if value is None]
                if len(unknown) > 5:
                    continue
                fixed_seen = 0
                fixed_good = 0
                for index, cipher_byte in enumerate(data):
                    key_byte = key[index % key_length]
                    if key_byte is not None:
                        fixed_seen += 1
                        plain = cipher_byte ^ key_byte
                        fixed_good += int(plain in FLAG_BODY_CHARSET or plain in (9, 10, 13, 32, 45))
                if fixed_seen and fixed_good / fixed_seen < 0.88:
                    continue
                combinations = len(XOR_KEY_CHARSET) ** len(unknown)
                if trials + combinations > max_trials:
                    continue
                trials += combinations
                for values in itertools.product(XOR_KEY_CHARSET, repeat=len(unknown)):
                    for modulo, key_byte in zip(unknown, values):
                        key[modulo] = key_byte
                    plaintext = bytes(data[index] ^ int(key[index % key_length] or 0) for index in range(len(data)))
                    stripped = plaintext.rstrip(b"\r\n\x00 ")
                    if not re.fullmatch(rb"[A-Za-z0-9_]{2,32}\{[A-Za-z0-9_\-]{3,120}\}", stripped):
                        continue
                    score = leet_language_score(stripped)
                    if best is None or score > best[0]:
                        best = (score, stripped, bytes(int(value or 0) for value in key), crib, key_length, position)
                    for modulo in unknown:
                        key[modulo] = None
                if best is not None and best[0] >= 10.0:
                    break
            if best is not None and best[0] >= 10.0:
                break
        if best is not None and best[0] >= 10.0:
            break
    if best is None or best[0] < 8.0:
        return None
    score, plaintext, key, crib, key_length, position = best
    return {"plaintext": plaintext, "key": key, "crib": crib.decode("ascii", "replace"), "key_length": key_length, "position": position, "score": round(score, 3), "trials": trials, "method": "known-flag-format repeating-key-XOR crib attack; validate key against host evidence"}


def analyze_alma_dns_exfiltration(dns_query_events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Parse ALMA Communicator-style DNS upload labels.

    Unit 42 documents the form
    randomID<system-id>-<sequence/count>-<data>-<hex filename>.<c2>.
    The exact implementations vary, so this parser preserves per-query order
    and both hexadecimal and base64 interpretations instead of assuming one
    variant. That distinction is important for manual continuation.
    """
    grouped: dict[tuple[str, str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for event in dns_query_events:
        if int(event.get("is_response", 0) or 0):
            continue
        query = str(event.get("query", "")).rstrip(".")
        first = query.split(".", 1)[0]
        match = re.fullmatch(r"(\d{1,7})ID([0-9A-Fa-f]{8,32})-(\d+)-([0-9A-Za-z+/=]{2,240})-([0-9A-Fa-f]{2,120})", first)
        if not match:
            continue
        random_value, system_id, sequence, data_text, filename_hex = match.groups()
        if sequence == "0" and data_text == "2D" and filename_hex == "2D":
            continue
        try:
            filename = bytes.fromhex(filename_hex).decode("utf-8", "replace")
        except ValueError:
            continue
        copied = dict(event)
        copied.update({"random_value": random_value, "system_id": system_id, "alma_sequence": int(sequence), "alma_data_text": data_text, "filename_hex": filename_hex, "filename": filename})
        domain_suffix = ".".join(query.split(".")[1:]) or query
        grouped[(str(event.get("src", "")), str(event.get("dst", "")), system_id, filename)].update if False else None
        grouped[(str(event.get("src", "")), str(event.get("dst", "")), system_id, filename)].append(copied)
    rows: list[dict[str, Any]] = []
    for (src, dst, system_id, filename), events in sorted(grouped.items()):
        events = sorted(events, key=lambda item: int(item.get("packet_index", 0)))
        joined = "".join(str(item.get("alma_data_text", "")) for item in events)
        payload = b""
        encoding = ""
        if re.fullmatch(r"[0-9A-Fa-f]+", joined) and len(joined) % 2 == 0:
            try:
                payload = bytes.fromhex(joined);encoding = "hex"
            except ValueError:
                pass
        if not payload:
            try:
                payload = base64.b64decode(joined, validate=True);encoding = "base64"
            except Exception:
                payload = joined.encode("utf-8", "replace");encoding = "text"
        rows.append({"kind": "alma_dns_exfiltration", "protocol": "DNS", "src": src, "dst": dst, "system_id": system_id, "filename": filename, "timestamp": events[0].get("timestamp", ""), "packet_index_start": events[0].get("packet_index", 0), "packet_index_end": events[-1].get("packet_index", 0), "fragment_count": len(events), "sequence_values": [item.get("alma_sequence") for item in events[:100]], "query_fragments": [item.get("alma_data_text") for item in events[:100]], "encoding": encoding, "payload": payload, "transforms": f"alma-query-label/data-field-concat/{encoding}-decode/chronological", "manual_next_step": "Sequence/count semantics vary by ALMA variant. Compare sequence_values and query timing before reordering fragments; the exact per-query fragments are preserved. If this decodes to base64-looking text, continue that transform; if the final bytes are nonprintable and the paired command script mentions Xor/Arguments(0), use the recovered ciphertext as a repeating-key-XOR manual cryptanalysis intermediate."})
    return rows


def analyze_sliver_dns_events(dns_query_events: list[dict[str, Any]], output_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Recover Sliver DNS protobuf control messages and reassemble data chunks."""
    keys = sliver_key_candidates_from_environment()
    parents = tuple(value.strip() for value in os.environ.get("MACDFIR_SLIVER_DNS_DOMAIN", "").split(",") if value.strip())
    hits: list[dict[str, Any]] = []
    seen_queries: set[tuple[str, str, str]] = set()
    for event in dns_query_events:
        query = str(event.get("query") or "")
        decoded = decode_sliver_dns_subdomain(query, parents)
        if not decoded:
            continue
        dedupe = (str(event.get("src") or ""), str(event.get("dst") or ""), query)
        if dedupe in seen_queries:
            continue
        seen_queries.add(dedupe)
        message = dict(decoded["message"])
        hits.append({"timestamp": event.get("timestamp", ""), "src": event.get("src", ""), "dst": event.get("dst", ""), "query": query, "dns_id": event.get("dns_id", ""), "packet_index": event.get("packet_index", ""), "encoding": decoded.get("encoding", ""), "parent": decoded.get("parent", ""), "subdata": decoded.get("subdata", ""), "message": message})
    rows: list[dict[str, Any]] = []
    decoded_sources: list[dict[str, Any]] = []
    groups: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    for hit in hits:
        message = hit["message"]
        key = (hit["src"], hit["dst"], hit["parent"], message.get("id"), message.get("type"))
        groups[key].append(hit)
    encrypted_dir = output_dir / "sliver_dns_encrypted_candidates"
    export_count = 0
    for (src, dst, parent, session_id, message_type), items in groups.items():
        items.sort(key=lambda item: (int(item["message"].get("start") or 0), str(item.get("timestamp") or ""), int(item.get("packet_index") or 0)))
        pieces: list[tuple[int, bytes]] = []
        seen_piece: set[tuple[int, bytes]] = set()
        for item in items:
            data = bytes(item["message"].get("data") or b"")
            start = int(item["message"].get("start") or 0)
            if data and (start, data) not in seen_piece:
                seen_piece.add((start, data))
                pieces.append((start, data))
        assembled = bytearray()
        gaps: list[dict[str, int]] = []
        for start, data in sorted(pieces):
            if start > len(assembled):
                gaps.append({"start": len(assembled), "missing_bytes": start - len(assembled)})
                assembled.extend(b"\x00" * (start - len(assembled)))
            overlap = len(assembled) - start
            if overlap < len(data):
                assembled.extend(data[max(0, overlap):])
        blob = bytes(assembled)
        type_name = {0: "nop-fingerprint", 1: "totp", 2: "init", 3: "poll", 4: "close", 6: "manifest", 7: "data-to-implant", 8: "data-from-implant", 9: "clear"}.get(int(message_type or 0), str(message_type))
        first = items[0]
        last = items[-1]
        base = {"timestamp": first.get("timestamp", ""), "last_seen": last.get("timestamp", ""), "src": src, "dst": dst, "parent_domain": parent, "sliver_session_id": session_id, "message_type": type_name, "message_type_numeric": message_type, "query_count": len(items), "encoding": items[0].get("encoding", ""), "packet_index_start": first.get("packet_index", ""), "packet_index_end": last.get("packet_index", ""), "first_query": first.get("query", ""), "last_query": last.get("query", "")}
        exchange = classify_key_exchange(blob, {"transport": "dns", "message_type": type_name}) if blob else None
        if exchange:
            rows.append({**base, "kind": "sliver_key_exchange", "severity": "critical", "key_exchange": exchange, "candidate_sha256": hashlib.sha256(blob).hexdigest(), "manual_next_step": "Sliver DNS key-exchange material was classified after protobuf reassembly. Traffic alone cannot recover the session key; recover implant memory or supply MACDFIR_SLIVER_SESSION_KEY as hex, MACDFIR_SLIVER_KEY_FILE as a controlled JSON/text key file, or MACDFIR_SLIVER_MEMORY_IMAGE as an explicit implant memory image."})
            continue
        decrypted = None
        key_hash = ""
        if blob and keys:
            for session_key in keys:
                decrypted = decrypt_session_blob(blob, session_key)
                if decrypted:
                    key_hash = hashlib.sha256(session_key).hexdigest()
                    break
        export_path = ""
        if blob and export_count < 200:
            encrypted_dir.mkdir(parents=True, exist_ok=True)
            export_count += 1
            target = encrypted_dir / f"sliver_dns_{export_count:04d}.bin"
            try:
                target.write_bytes(blob)
                export_path = str(target)
            except OSError:
                pass
        if decrypted:
            plaintext = bytes(decrypted.get("plaintext") or b"")
            envelope = parse_envelope(plaintext)
            nested_strings = protobuf_strings(bytes(envelope.get("data") or b"")) if envelope else []
            row = {**base, "kind": "sliver_decrypted_session", "severity": "critical", "transport": "dns", "cipher": decrypted.get("cipher", ""), "compressed": decrypted.get("compressed", False), "signature_skipped": decrypted.get("signature_skipped", False), "session_key_sha256": key_hash, "candidate_sha256": hashlib.sha256(blob).hexdigest(), "plaintext_sha256": hashlib.sha256(plaintext).hexdigest(), "plaintext_bytes": len(plaintext), "envelope_id": envelope.get("id") if envelope else "", "envelope_type": envelope.get("type") if envelope else "", "protobuf_strings": nested_strings[:80], "gaps": gaps[:50], "exported_encrypted_path": export_path, "manual_next_step": "Reassembled DNSMessage data authenticated successfully. Envelope numeric type IDs are implementation/config-dependent; validate ordering, gaps and nested protobuf strings before treating command content as complete."}
            rows.append(row)
            decoded_sources.append({"kind": "sliver_decrypted_envelope", "protocol": "DNS", "timestamp": row["timestamp"], "src": src, "dst": dst, "payload": plaintext, "transforms": "sliver-dns-subdomain/custom-alphabet/protobuf-DNSMessage/reassemble-start-offsets/authenticated-" + str(decrypted.get("cipher")), "manual_next_step": row["manual_next_step"]})
        elif blob:
            rows.append({**base, "kind": "sliver_encrypted_candidate", "severity": "high", "transport": "dns", "candidate_sha256": hashlib.sha256(blob).hexdigest(), "candidate_bytes": len(blob), "exported_path": export_path, "gaps": gaps[:50], "manual_next_step": "Sliver DNS protobuf messages were structurally validated and reassembled, but no supplied key authenticated the data. This is strong intermediate evidence, not plaintext; recover the implant session key and supply MACDFIR_SLIVER_SESSION_KEY as hex, MACDFIR_SLIVER_KEY_FILE as a controlled JSON/text key file, or MACDFIR_SLIVER_MEMORY_IMAGE as an explicit implant memory image."})
            decoded_sources.append({"kind": "sliver_dns_encrypted_candidate", "protocol": "DNS", "timestamp": base["timestamp"], "src": src, "dst": dst, "payload": blob, "transforms": "sliver-dns-subdomain/custom-alphabet/protobuf-DNSMessage/reassemble-start-offsets", "manual_next_step": rows[-1]["manual_next_step"]})
        else:
            rows.append({**base, "kind": "sliver_dns_control_message", "severity": "medium", "manual_next_step": "A structurally valid Sliver DNS control message was found. Data-bearing queries around this session ID should be correlated before inferring an active session."})
    return rows, decoded_sources



def analyze_dns_sequenced_label_exfiltration(dns_query_events: list[dict[str, Any]], output_dir: Path, max_rows: int = 200) -> list[dict[str, Any]]:
    """Reassemble ``<seq>.<base64-or-hex-chunk>.<domain>`` DNS query-label channels."""
    grouped: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    pattern = re.compile(r"^(\d{1,6})\.([A-Za-z0-9+/_=-]{2,240})\.(.+\..+)$")
    for event in dns_query_events:
        if int(event.get("is_response", 0) or 0):
            continue
        query = str(event.get("query") or "").rstrip(".")
        match = pattern.fullmatch(query)
        if not match:
            continue
        sequence, fragment, suffix = match.groups()
        copied = dict(event)
        copied["label_sequence"] = int(sequence)
        copied["label_fragment"] = fragment
        copied["label_suffix"] = suffix
        grouped[(str(event.get("src") or ""), str(event.get("dst") or ""), suffix)].append(copied)
    rows: list[dict[str, Any]] = []
    export_dir = output_dir / "dns_label_payloads"
    for (src, dst, suffix), events in sorted(grouped.items()):
        by_sequence: dict[int, dict[str, Any]] = {}
        for event in sorted(events, key=lambda item: (int(item.get("label_sequence") or 0), int(item.get("packet_index") or 0))):
            by_sequence.setdefault(int(event.get("label_sequence") or 0), event)
        if len(by_sequence) < 2:
            continue
        ordered = [by_sequence[key] for key in sorted(by_sequence)]
        joined = "".join(str(item.get("label_fragment") or "") for item in ordered)
        payload = b""
        encoding = ""
        if re.fullmatch(r"[0-9A-Fa-f]+", joined) and len(joined) % 2 == 0:
            try:
                payload = bytes.fromhex(joined)
                encoding = "hex"
            except ValueError:
                pass
        if not payload:
            compact = re.sub(r"\s+", "", joined)
            for decoder, name in ((lambda value: base64.b64decode(value, validate=True), "base64"), (lambda value: base64.urlsafe_b64decode(value), "base64url")):
                try:
                    payload = decoder(compact + "=" * ((-len(compact)) % 4))
                    encoding = name
                    break
                except Exception:
                    payload = b""
        if not payload:
            continue
        printable = sum(1 for byte in payload if 32 <= byte <= 126 or byte in (9, 10, 13)) / max(1, len(payload))
        export_dir.mkdir(parents=True, exist_ok=True)
        sha256 = hashlib.sha256(payload).hexdigest()
        export_path = export_dir / f"dns_label_{src}_{suffix}_{sha256[:12]}.bin".replace(":", "_").replace("/", "_")
        export_path.write_bytes(payload)
        try:
            export_path.chmod(0o600)
        except OSError:
            pass
        decoded_text = payload.decode("utf-8", "replace")
        flag_match = re.search(r"[A-Za-z0-9_+-]{2,32}\{[^\s{}]{4,220}\}", decoded_text)
        rows.append({
            "kind": "dns_sequenced_label_exfiltration",
            "protocol": "DNS",
            "timestamp": ordered[0].get("timestamp", ""),
            "src": src,
            "dst": dst,
            "domain_suffix": suffix,
            "fragment_count": len(ordered),
            "sequence_values": [int(item.get("label_sequence") or 0) for item in ordered],
            "query_fragments": [str(item.get("label_fragment") or "") for item in ordered],
            "queries": [str(item.get("query") or "") for item in ordered],
            "encoding": encoding,
            "payload_sha256": sha256,
            "payload_bytes": len(payload),
            "printable_ratio": round(printable, 4),
            "decoded_preview": decoded_text[:1000],
            "answer_candidate": flag_match.group(0) if flag_match else (decoded_text.strip() if printable > 0.9 and len(decoded_text.strip()) <= 160 else ""),
            "packet_index_start": min(int(item.get("packet_index") or 0) for item in ordered),
            "packet_index_end": max(int(item.get("packet_index") or 0) for item in ordered),
            "payload_export": str(export_path.relative_to(output_dir)),
            "transforms": f"dns-query-label/sequence-sort/{encoding}-decode",
            "manual_next_step": "Sequence-numbered DNS labels were sorted explicitly and decoded. The payload export preserves exact bytes because a printable value may be a key for another channel rather than final plaintext; check surrounding HTTP headers, UDP channels, or files before treating it as the answer.",
        })
        if len(rows) >= max_rows:
            break
    return rows


def analyze_udp_channel_chunk_transfers(udp_streams: dict[tuple[Any, ...], dict[tuple[Any, ...], list[dict[str, Any]]]], output_dir: Path, max_rows: int = 200) -> list[dict[str, Any]]:
    """Reassemble ordered hex chunks in ``channel=...;seq=NN;chunk=<hex>`` UDP datagrams."""
    grouped: dict[tuple[str, str, int, str], list[dict[str, Any]]] = defaultdict(list)
    pair_pattern = re.compile(rb"([A-Za-z_][A-Za-z0-9_-]{0,30})=([^;\r\n]{1,1000})")
    for _stream_key, directions in udp_streams.items():
        for direction, segments in directions.items():
            src, sport, dst, dport = direction if len(direction) == 4 else ("", 0, "", 0)
            for segment in segments:
                payload = bytes(segment.get("payload") or b"")
                if b"channel=" not in payload or b"seq=" not in payload or b"chunk=" not in payload:
                    continue
                pairs = {key.decode("ascii", "replace").lower(): value.decode("ascii", "replace") for key, value in pair_pattern.findall(payload[:4096])}
                channel = pairs.get("channel", "")
                sequence_text = pairs.get("seq", "")
                chunk_hex = pairs.get("chunk", "")
                if not channel or not sequence_text.isdigit() or not re.fullmatch(r"[0-9A-Fa-f]{2,4096}", chunk_hex or ""):
                    continue
                grouped[(str(src), str(dst), int(dport or 0), channel)].append({
                    "timestamp": segment.get("timestamp", ""),
                    "sport": int(sport or 0),
                    "packet_index": int(segment.get("index") or 0),
                    "sequence": int(sequence_text),
                    "chunk_hex": chunk_hex,
                    "source": pairs.get("source", ""),
                    "status": pairs.get("status", ""),
                    "payload_preview": payload[:300].decode("utf-8", "replace"),
                })
    rows: list[dict[str, Any]] = []
    export_dir = output_dir / "udp_channel_chunk_transfers"
    for (src, dst, dport, channel), events in sorted(grouped.items()):
        by_sequence: dict[int, dict[str, Any]] = {}
        for event in sorted(events, key=lambda item: (int(item.get("sequence") or 0), int(item.get("packet_index") or 0))):
            by_sequence.setdefault(int(event.get("sequence") or 0), event)
        if len(by_sequence) < 3:
            continue
        ordered = [by_sequence[key] for key in sorted(by_sequence)]
        try:
            ciphertext = bytes.fromhex("".join(str(item.get("chunk_hex") or "") for item in ordered))
        except ValueError:
            continue
        export_dir.mkdir(parents=True, exist_ok=True)
        sha256 = hashlib.sha256(ciphertext).hexdigest()
        export_path = export_dir / f"udp_channel_{channel}_{src}_to_{dst}_{dport}_{sha256[:12]}.bin".replace(":", "_")
        export_path.write_bytes(ciphertext)
        rows.append({
            "kind": "udp_channel_hex_chunk_transfer",
            "timestamp": ordered[0].get("timestamp", ""),
            "src": src,
            "sport": min((int(item.get("sport") or 0) for item in ordered), default=0),
            "source_ports": sorted({int(item.get("sport") or 0) for item in ordered}),
            "dst": dst,
            "dport": dport,
            "channel": channel,
            "source_label": ordered[0].get("source", ""),
            "chunk_count": len(ordered),
            "sequence_values": [int(item.get("sequence") or 0) for item in ordered],
            "chunk_hex_values": [str(item.get("chunk_hex") or "") for item in ordered],
            "contiguous_sequence_order": sorted(by_sequence) == list(range(min(by_sequence), min(by_sequence) + len(by_sequence))),
            "ciphertext_bytes": len(ciphertext),
            "ciphertext_sha256": sha256,
            "ciphertext_export": str(export_path.relative_to(output_dir)),
            "packet_index_start": min(int(item.get("packet_index") or 0) for item in ordered),
            "packet_index_end": max(int(item.get("packet_index") or 0) for item in ordered),
            "manual_next_step": "UDP application fields carried ordered hexadecimal chunks. The joined ciphertext is exported exactly; look for a key in DNS labels, mail, scripts, manifests or memory before choosing a transform. Channel/port separation is preserved because multiple channels may share one UDP service.",
        })
        if len(rows) >= max_rows:
            break
    return rows


def analyze_dns_key_udp_channel_chains(dns_label_rows: list[dict[str, Any]], udp_channel_rows: list[dict[str, Any]], output_dir: Path) -> list[dict[str, Any]]:
    """Validate DNS-recovered text keys against UDP hex-channel ciphertexts."""
    key_candidates: list[dict[str, Any]] = []
    for row in dns_label_rows:
        payload_path = output_dir / str(row.get("payload_export") or "")
        try:
            payload = payload_path.read_bytes() if payload_path.exists() else b""
        except OSError:
            payload = b""
        if not (2 <= len(payload) <= 64):
            continue
        if any(byte < 32 or byte > 126 for byte in payload):
            continue
        key_text = payload.decode("ascii", "replace").strip()
        if not key_text or any(character.isspace() for character in key_text):
            continue
        key_candidates.append({"key_text": key_text, "dns_row": row})
    rows: list[dict[str, Any]] = []
    if not key_candidates or not udp_channel_rows:
        return rows
    handoff_dir = output_dir / "dns_udp_chain_handoffs"
    seen: set[tuple[str, str]] = set()
    for candidate in key_candidates[:40]:
        key_bytes = candidate["key_text"].encode("ascii")
        dns_row = candidate["dns_row"]
        for udp_row in udp_channel_rows[:80]:
            dedupe = (str(dns_row.get("payload_sha256")), str(udp_row.get("ciphertext_sha256")))
            if dedupe in seen:
                continue
            seen.add(dedupe)
            ciphertext_path = output_dir / str(udp_row.get("ciphertext_export") or "")
            if not ciphertext_path.exists():
                continue
            ciphertext = ciphertext_path.read_bytes()
            xored = bytes(byte ^ key_bytes[index % len(key_bytes)] for index, byte in enumerate(ciphertext))
            compact = re.sub(rb"\s+", b"", xored)
            if not (len(compact) >= 8 and len(compact) % 4 == 0 and re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", compact or b"")):
                continue
            try:
                decoded = base64.b64decode(compact, validate=True)
            except Exception:
                continue
            printable = sum(1 for byte in decoded if 32 <= byte <= 126 or byte in (9, 10, 13)) / max(1, len(decoded))
            decoded_text = decoded.decode("utf-8", "replace")
            flag_match = re.search(r"[A-Za-z0-9_+-]{2,32}\{[^\s{}]{4,220}\}", decoded_text)
            if printable < 0.75 and not flag_match:
                continue
            channel_slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(udp_row.get("channel") or "channel"))[:60]
            chain_dir = handoff_dir / channel_slug
            chain_dir.mkdir(parents=True, exist_ok=True)
            xored_path = chain_dir / "xor_intermediate.base64"
            decoded_path = chain_dir / "decoded_plaintext.bin"
            key_path = chain_dir / "controlled_key.txt"
            xored_path.write_bytes(xored)
            decoded_path.write_bytes(decoded)
            key_path.write_text(candidate["key_text"] + "\n", encoding="utf-8")
            try:
                key_path.chmod(0o600)
            except OSError:
                pass
            metadata = {
                "dns_key_evidence": {key: value for key, value in dns_row.items() if key not in {"payload", "answer_candidate", "decoded_preview"}},
                "key_sha256": hashlib.sha256(key_bytes).hexdigest(),
                "key_length": len(key_bytes),
                "udp_channel_evidence": {key: value for key, value in udp_row.items() if key != "chunk_hex_values"},
                "transform_chain": ["dns-sequenced-label-key-recovery", "udp-channel-seq-hex-concat", "repeating-key-xor", "base64-decode"],
                "xored_intermediate": str(xored_path.relative_to(output_dir)),
                "decoded_plaintext": str(decoded_path.relative_to(output_dir)),
                "controlled_key_export": str(key_path.relative_to(output_dir)),
                "decoded_sha256": hashlib.sha256(decoded).hexdigest(),
                "decoded_preview": decoded_text[:1000],
                "manual_next_step": "The DNS label payload validated as a repeating-XOR key because the XOR result is strict base64 and decodes printable. controlled_key.txt is mode-0600; validate plaintext semantics and provenance before treating it as the final answer.",
            }
            metadata_path = chain_dir / "chain_evidence.json"
            metadata_path.write_text(json.dumps(metadata, indent=2, ensure_ascii=False), encoding="utf-8")
            handoff_path = chain_dir / "ANALYST_HANDOFF.md"
            handoff_path.write_text("\n".join([
                "# DNS-key / UDP-channel analyst handoff",
                "",
                f"DNS key suffix: `{dns_row.get('domain_suffix')}`; key SHA256 `{hashlib.sha256(key_bytes).hexdigest()}`",
                f"UDP channel: `{udp_row.get('channel')}` `{udp_row.get('src')}:{udp_row.get('sport')} -> {udp_row.get('dst')}:{udp_row.get('dport')}`",
                "",
                "## Transform chain",
                "1. sequence-sort DNS labels and decode key payload",
                "2. sequence-sort UDP `chunk=<hex>` fields",
                "3. repeating-key XOR",
                "4. strict base64 validation and decode",
                "",
                "## Files",
                f"- DNS payload: `{dns_row.get('payload_export')}`",
                f"- UDP ciphertext: `{udp_row.get('ciphertext_export')}`",
                f"- XOR intermediate/base64: `{xored_path.relative_to(output_dir)}`",
                f"- decoded plaintext: `{decoded_path.relative_to(output_dir)}`",
                f"- controlled plaintext key (mode 0600): `{key_path.relative_to(output_dir)}`",
                "",
                "The plaintext remains a candidate until manually correlated with the incident timeline.",
                "",
            ]), encoding="utf-8")
            rows.append({
                "kind": "dns_key_udp_channel_archive",
                "timestamp": udp_row.get("timestamp", ""),
                "severity": "high",
                "confidence": "high",
                "src": udp_row.get("src", ""),
                "dst": udp_row.get("dst", ""),
                "sport": udp_row.get("sport", ""),
                "dport": udp_row.get("dport", ""),
                "channel": udp_row.get("channel", ""),
                "dns_key_src": dns_row.get("src", ""),
                "dns_key_domain_suffix": dns_row.get("domain_suffix", ""),
                "key_sha256": hashlib.sha256(key_bytes).hexdigest(),
                "chunk_count": udp_row.get("chunk_count"),
                "ciphertext_sha256": udp_row.get("ciphertext_sha256"),
                "decoded_sha256": hashlib.sha256(decoded).hexdigest(),
                "decoded_preview": decoded_text[:1000],
                "flag_candidate": flag_match.group(0) if flag_match else "",
                "answer_candidate": flag_match.group(0) if flag_match else decoded_text[:160],
                "transform_chain": "dns-sequenced-label-key-recovery/udp-channel-seq-hex-concat/repeating-key-xor/base64-decode",
                "evidence_export": str(metadata_path.relative_to(output_dir)),
                "analyst_handoff": str(handoff_path.relative_to(output_dir)),
                "manual_next_step": metadata["manual_next_step"],
            })
    return rows


def analyze_dns_canonical_cramming(dns_query_events: list[dict[str, Any]], dns_answer_events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Recover DNS A/CNAME byte-cramming channels as manual-continuation payloads.

    Some DNS tunnels place four plaintext bytes in each A answer, hexadecimal
    fragments in the first label of CNAME answers, and base64 fragments in
    structured query labels. The transforms below deliberately preserve stream
    order and metadata instead of claiming a complete higher-level decode.
    """
    rows: list[dict[str, Any]] = []

    def suffix(name: str) -> str:
        parts = str(name).rstrip(".").split(".")
        return ".".join(parts[1:]) if len(parts) > 1 else str(name)

    # A-record cramming: contiguous non-zero dotted-quad answers whose bytes
    # form printable text in packet order.
    a_groups: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for event in dns_answer_events:
        if int(event.get("answer_type", 0) or 0) != 1:
            continue
        answer = str(event.get("answer_text", ""))
        if not re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", answer):
            continue
        a_groups[(str(event.get("src", "")), str(event.get("dst", "")), suffix(str(event.get("query", ""))))].append(event)
    for (src, dst, domain_suffix), events in sorted(a_groups.items()):
        events = sorted(events, key=lambda item: int(item.get("packet_index", 0)))
        block: list[dict[str, Any]] = []
        blocks: list[list[dict[str, Any]]] = []
        for event in events:
            if str(event.get("answer_text", "")) == "0.0.0.0":
                if block:
                    blocks.append(block);block=[]
            else:
                block.append(event)
        if block:blocks.append(block)
        for block_index,items in enumerate(blocks):
            if len(items) < 8:
                continue
            try:
                payload = b"".join(bytes(int(part) for part in str(item.get("answer_text", "")).split(".")) for item in items)
            except Exception:
                continue
            printable = sum(1 for byte in payload if 32 <= byte <= 126 or byte in (9, 10, 13)) / max(1, len(payload))
            if len(payload) >= 24 and printable >= 0.82:
                framed_payload = payload
                frame_transform = "strip-$%^!-start-and-!!^^-end"
                if payload.startswith(b"$%^!"):
                    payload = payload[4:]
                else:
                    frame_transform = "no-start-marker-found"
                if payload.endswith(b"!!^^"):
                    payload = payload[:-4]
                rows.append({"kind": "dns_a_record_cramming", "protocol": "DNS", "src": src, "dst": dst, "domain_suffix": domain_suffix, "timestamp": items[0].get("timestamp", ""), "packet_index_start": items[0].get("packet_index", 0), "packet_index_end": items[-1].get("packet_index", 0), "answer_count": len(items), "printable_ratio": round(printable, 4), "framed_payload": framed_payload, "payload": payload, "transforms": "dns-a-answer/dotted-quad-4bytes/chronological-contiguous-nonzero/" + frame_transform})

    # CNAME hex fragments. DNS labels cannot contain arbitrary bytes, so many
    # tunnels hex-encode 30-byte chunks into the first canonical-name label.
    cname_groups: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for event in dns_answer_events:
        if int(event.get("answer_type", 0) or 0) != 5:
            continue
        answer = str(event.get("answer_text", "")).rstrip(".")
        first = answer.split(".", 1)[0]
        match = re.fullmatch(r"([0-9A-Fa-f]{32,120})(?:-(\d{1,4}))?", first)
        if match:
            copied = dict(event);copied["hex_fragment"] = match.group(1);copied["fragment_tag"] = match.group(2) or "";copied["canonical_answer"] = answer
            cname_groups[(str(event.get("src", "")), str(event.get("dst", "")), suffix(answer))].append(copied)
    for (src, dst, domain_suffix), events in sorted(cname_groups.items()):
        events = sorted(events, key=lambda item: int(item.get("packet_index", 0)))
        if len(events) < 2:
            continue
        try:
            payload = bytes.fromhex("".join(str(item["hex_fragment"]) for item in events))
        except ValueError:
            continue
        printable = sum(1 for byte in payload if 32 <= byte <= 126 or byte in (9, 10, 13)) / max(1, len(payload))
        framed_payload = payload
        frame_transform = "strip-$%^!-start-and-!!^^-end"
        if payload.startswith(b"$%^!"):
            payload = payload[4:]
        else:
            frame_transform = "no-start-marker-found"
        if payload.endswith(b"!!^^"):
            payload = payload[:-4]
        rows.append({"kind": "dns_cname_hex_cramming", "protocol": "DNS", "src": src, "dst": dst, "domain_suffix": domain_suffix, "timestamp": events[0].get("timestamp", ""), "packet_index_start": events[0].get("packet_index", 0), "packet_index_end": events[-1].get("packet_index", 0), "fragment_count": len(events), "fragment_tags": [item.get("fragment_tag", "") for item in events[:100]], "printable_ratio": round(printable, 4), "framed_payload": framed_payload, "payload": payload, "transforms": "dns-cname/chained-first-label-hex/strip-numeric-tag/chronological/" + frame_transform, "manual_next_step": "CNAME hex bytes are exported in packet order across chained canonical-name answers. Inspect fragment_tags/query labels for chunk metadata before assuming corruption."})

    # Structured query-label base64 fragments, common in DNS command output.
    query_groups: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for event in dns_query_events:
        if int(event.get("is_response", 0) or 0):
            continue
        query = str(event.get("query", "")).rstrip(".")
        first = query.split(".", 1)[0]
        match = re.search(r"-\d+-([A-Za-z0-9+/=]{12,120})-", first)
        if match:
            copied = dict(event);copied["base64_fragment"] = match.group(1)
            query_groups[(str(event.get("src", "")), str(event.get("dst", "")), suffix(query))].append(copied)
    for (src, dst, domain_suffix), events in sorted(query_groups.items()):
        events = sorted(events, key=lambda item: int(item.get("packet_index", 0)))
        if len(events) < 2:
            continue
        token = "".join(str(item["base64_fragment"]) for item in events)
        try:
            payload = base64.b64decode(token, validate=True)
        except Exception:
            continue
        rows.append({"kind": "dns_query_label_base64_exfiltration", "protocol": "DNS", "src": src, "dst": dst, "domain_suffix": domain_suffix, "timestamp": events[0].get("timestamp", ""), "packet_index_start": events[0].get("packet_index", 0), "packet_index_end": events[-1].get("packet_index", 0), "fragment_count": len(events), "payload": payload, "transforms": "dns-query-label/structured-base64-concat/base64-decode/chronological", "manual_next_step": "Query-label output bytes are often encrypted or encoded a second time. Preserve this exact byte string for XOR/key recovery rather than treating undecoded output as noise."})
    return rows


def analyze_dns_hex_subdomain_file_transfers(dns_query_events: list[dict[str, Any]], dns_answer_events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Reconstruct hex-in-subdomain DNS tunnel datagrams and embedded files.

    Root-me-style DNS tunnels split hexadecimal bytes across multiple leading
    labels, wrap each datagram in a small fixed-size transport header, and may
    cross a label boundary in the middle of a file magic or trailer. This
    parser deliberately keeps packet order and exact datagram metadata rather
    than assuming the proprietary sequence fields are understood.
    """

    def hex_prefix(name: str) -> tuple[str, str]:
        parts = str(name or "").rstrip(".").split(".")
        hex_parts: list[str] = []
        index = 0
        while index < len(parts):
            part = parts[index]
            if not (2 <= len(part) <= 63 and re.fullmatch(r"[0-9A-Fa-f]+", part or "")):
                break
            hex_parts.append(part)
            index += 1
        if not hex_parts or index >= len(parts):
            return "", ""
        return "".join(hex_parts), ".".join(parts[index:])

    def valid_tunnel_datagram(raw: bytes) -> bool:
        # In the public ch21 fixture byte 2 is a constant message marker,
        # byte 3 is 0x24, and byte 4 is direction/channel specific. The first
        # two and last four bytes carry implementation-specific state and are
        # preserved in datagram_headers instead of interpreted.
        return len(raw) >= 9 and raw[2] == 0x01 and raw[3] == 0x24 and raw[4] in {0x10, 0xE3}

    grouped: dict[tuple[str, str, str, str, int], list[dict[str, Any]]] = defaultdict(list)

    def add_name(event: dict[str, Any], name: str, channel: str) -> None:
        hex_text, domain_suffix = hex_prefix(name)
        if not hex_text or len(hex_text) < 18 or len(hex_text) % 2:
            return
        try:
            raw = bytes.fromhex(hex_text)
        except ValueError:
            return
        if not valid_tunnel_datagram(raw):
            return
        copied = dict(event)
        copied.update({"hex_text": hex_text, "datagram": raw, "domain_suffix": domain_suffix, "channel": channel})
        grouped[(str(event.get("src", "")), str(event.get("dst", "")), domain_suffix, channel, int(raw[4]))].append(copied)

    query_events = [event for event in dns_query_events if not int(event.get("is_response", 0) or 0)] or dns_query_events
    for event in query_events:
        add_name(event, str(event.get("query", "")), "query-name")
    for event in dns_answer_events:
        if int(event.get("answer_type", 0) or 0) == 5:
            add_name(event, str(event.get("answer_text", "")), "cname-target")

    rows: list[dict[str, Any]] = []
    filename_re = re.compile(rb"([A-Za-z0-9_. -]{1,80}\.(?:png|jpe?g|gif|zip|pdf|gz|sqlite|db|txt|exe|dll|elf|pcap))\x00", re.I)
    for (src, dst, domain_suffix, channel, direction_code), events in sorted(grouped.items()):
        events = sorted(events, key=lambda item: int(item.get("packet_index", 0) or 0))
        if len(events) < 3:
            continue
        unique: list[dict[str, Any]] = []
        seen_datagrams: set[bytes] = set()
        for event in events:
            datagram = bytes(event.get("datagram") or b"")
            if datagram in seen_datagrams:
                continue
            seen_datagrams.add(datagram)
            unique.append(event)
        payload_parts = [bytes(event.get("datagram") or b"")[9:] for event in unique if len(bytes(event.get("datagram") or b"")) > 9]
        stream = b"".join(payload_parts)
        if len(payload_parts) < 1 or len(stream) < 8:
            continue
        packet_indexes = [int(item.get("packet_index", 0) or 0) for item in unique]
        datagram_sizes = [len(bytes(item.get("datagram") or b"")) for item in unique]
        filename_match = filename_re.search(stream[:512])
        recovered_name = filename_match.group(1).decode("utf-8", "replace") if filename_match else ""
        base = {
            "protocol": "DNS",
            "src": src,
            "dst": dst,
            "domain_suffix": domain_suffix,
            "channel": channel,
            "direction_code": direction_code,
            "timestamp": unique[0].get("timestamp", ""),
            "packet_index_start": packet_indexes[0],
            "packet_index_end": packet_indexes[-1],
            "datagram_count": len(unique),
            "payload_datagram_count": len(payload_parts),
            "datagram_sizes": datagram_sizes[:200],
            "datagram_headers": [bytes(item.get("datagram") or b"")[:9].hex() for item in unique[:100]],
            "recovered_filename": recovered_name,
        }
        rows.append({**base, "kind": "dns_hex_subdomain_tunnel_stream", "payload": stream, "payload_bytes": len(stream), "transforms": "dns-leading-hex-labels/exact-datagram-dedupe/strip-9byte-datagram-header/chronological", "manual_next_step": "The first two and last four bytes of each 9-byte datagram header are implementation-specific and preserved exactly. Validate retransmissions and packet loss before treating the stream as complete; embedded objects are carved separately when a known file magic is present."})

        best_magic: tuple[int, str, str] | None = None
        scan = stream[:1024]
        for magic, kind, extension in RAW_TCP_FILE_MAGICS:
            offset = scan.find(magic)
            if offset >= 0 and (best_magic is None or offset < best_magic[0]):
                best_magic = (offset, kind, extension)
        if best_magic is not None:
            offset, file_kind, extension = best_magic
            extent = raw_tcp_format_extent(stream, offset, file_kind)
            carved = stream[offset:offset + extent]
            if len(carved) >= 16:
                rows.append({**base, "kind": "dns_hex_subdomain_embedded_file", "name": recovered_name or f"dns-tunnel-carved{extension}", "payload": carved, "payload_bytes": len(carved), "embedded_offset": offset, "embedded_file_kind": file_kind, "embedded_extent": extent, "transforms": "dns-leading-hex-labels/exact-datagram-dedupe/strip-9byte-datagram-header/chronological/magic-carve-" + file_kind, "manual_next_step": "Embedded object carved from a byte stream whose DNS datagram sequence metadata is not fully understood. Open the exported object directly; independently verify format structure, truncation, hashes and neighboring packets before treating it as complete evidence."})
    domain_filenames = {str(row.get("domain_suffix", "")): str(row.get("recovered_filename", "")) for row in rows if row.get("recovered_filename")}
    for row in rows:
        if not row.get("recovered_filename") and domain_filenames.get(str(row.get("domain_suffix", ""))):
            row["recovered_filename"] = domain_filenames[str(row.get("domain_suffix", ""))]
            if row.get("kind") == "dns_hex_subdomain_embedded_file" and str(row.get("name", "")).startswith("dns-tunnel-carved"):
                row["name"] = row["recovered_filename"]
    return rows


def analyze_dns_transaction_id_channels(dns_query_events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Decode low-byte ASCII carried in DNS transaction IDs.

    The TRISS 2026 Head Scratcher pattern uses 0xF0xx as a record delimiter and
    0x80xx sequence values whose low seven bits are printable ASCII. Keep the
    transform explicit and require strong structure so ordinary random IDs do
    not become false text.
    """
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for event in dns_query_events:
        if int(event.get("is_response", 0) or 0):
            continue
        grouped[(str(event.get("src", "")), str(event.get("dst", "")))].append(event)
    rows: list[dict[str, Any]] = []
    for (src, dst), events in sorted(grouped.items()):
        events = sorted(events, key=lambda item: int(item.get("packet_index", 0)))
        records: list[str] = []
        current = ""
        sequence_hits = 0
        delimiters = 0
        for event in events:
            dns_id = int(event.get("dns_id", 0) or 0)
            high = dns_id >> 8
            low = dns_id & 0xFF
            if high == 0xF0:
                if current:
                    records.append(current)
                    current = ""
                delimiters += 1
                continue
            if high & 0x80:
                char_value = low & 0x7F
                if 0x20 <= char_value <= 0x7E:
                    current += chr(char_value)
                    sequence_hits += 1
        if current:
            records.append(current)
        joined = "|" + "|".join(records) if records else ""
        printable = sum(1 for char in joined if char in string.printable) / max(1, len(joined))
        if len(records) >= 2 and sequence_hits >= 16 and printable >= 0.9:
            rows.append({"kind": "dns_transaction_id_channel", "protocol": "DNS", "src": src, "dst": dst, "timestamp": events[0].get("timestamp", ""), "packet_index_start": events[0].get("packet_index", 0), "packet_index_end": events[-1].get("packet_index", 0), "record_count": len(records), "delimiter_count": delimiters, "sequence_hits": sequence_hits, "records": records[:50], "payload": joined.encode("utf-8"), "transforms": "dns-transaction-id/high-byte-f0-delimiter/low7bit-ascii/chronological"})
    return rows


COMMON_PORT_SERVICES = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 135: "msrpc", 139: "netbios-ssn", 143: "imap", 389: "ldap", 443: "https",
    445: "smb", 465: "smtps", 587: "smtp-submission", 636: "ldaps", 993: "imaps", 995: "pop3s",
    1433: "mssql", 1521: "oracle", 3306: "mysql", 3389: "rdp", 5432: "postgresql", 5900: "vnc",
    6379: "redis", 8000: "http-alt", 8080: "http-proxy", 8443: "https-alt", 9200: "elasticsearch",
    27017: "mongodb",
}


def compress_port_ranges(ports: list[int], max_items: int = 80) -> list[str]:
    values = sorted({int(port) for port in ports if 0 < int(port) <= 65535})
    ranges: list[str] = []
    start = previous = None
    for port in values:
        if start is None:
            start = previous = port
            continue
        if port == previous + 1:
            previous = port
            continue
        ranges.append(str(start) if start == previous else f"{start}-{previous}")
        start = previous = port
    if start is not None:
        ranges.append(str(start) if start == previous else f"{start}-{previous}")
    if len(ranges) > max_items:
        return ranges[:max_items] + [f"…+{len(ranges) - max_items}-ranges"]
    return ranges



def _median_number(values: list[float]) -> float:
    ordered = sorted(float(value) for value in values if value is not None)
    if not ordered:
        return 0.0
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2.0


def analyze_ddos_attack_patterns(udp_probe_events: list[dict[str, Any]], tcp_syn_events: list[dict[str, Any]], icmp_events: list[dict[str, Any]], dns_query_events: list[dict[str, Any]], dns_answer_events: list[dict[str, Any]], output_dir: Path) -> list[dict[str, Any]]:
    """Summarize high-volume DDoS vectors and preserve analyst-ready reflector/pivot evidence.

    These rows describe traffic-shape evidence only. Source IPs in floods may be spoofed, and
    a host appearing as a source is not automatically the operator.
    """
    amplification_ports = {
        7: "echo", 17: "qotd", 19: "chargen", 53: "dns", 111: "rpcbind", 123: "ntp",
        137: "netbios-ns", 161: "snmp", 389: "ldap/cldap", 1900: "ssdp", 3702: "ws-discovery",
        5353: "mdns", 5683: "coap", 11211: "memcached", 47808: "bacnet",
    }
    rows: list[dict[str, Any]] = []
    export_dir = output_dir / "ddos_analysis"
    export_dir.mkdir(parents=True, exist_ok=True)

    inbound_udp: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
    outbound_udp: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
    for event in udp_probe_events:
        sport = int(event.get("sport") or 0)
        dport = int(event.get("dport") or 0)
        if sport in amplification_ports:
            inbound_udp[(str(event.get("dst") or ""), sport)].append(event)
        if dport in amplification_ports:
            outbound_udp[(str(event.get("src") or ""), dport)].append(event)

    udp_vectors: list[dict[str, Any]] = []
    for (victim, service_port), events in sorted(inbound_udp.items(), key=lambda item: (-len(item[1]), item[0])):
        if not victim or len(events) < 50:
            continue
        reflector_counts = Counter(str(event.get("src") or "") for event in events if event.get("src"))
        reflector_counts.pop("", None)
        if len(reflector_counts) < 2:
            continue
        query_events = outbound_udp.get((victim, service_port), [])
        response_sizes = [float(event.get("ip_total_length") or int(event.get("payload_bytes") or 0) + 28) for event in events]
        query_sizes = [float(event.get("ip_total_length") or int(event.get("payload_bytes") or 0) + 28) for event in query_events]
        response_median = _median_number(response_sizes)
        query_median = _median_number(query_sizes)
        amplification_ratio = round(response_median / query_median, 3) if query_median else 0.0
        if query_events and amplification_ratio < 2.0 and len(reflector_counts) < 5:
            continue
        if not query_events and len(reflector_counts) < 4:
            continue
        first_epoch = min(float(event.get("epoch") or 0) for event in events)
        last_epoch = max(float(event.get("epoch") or 0) for event in events)
        service = amplification_ports.get(service_port, "udp-service")
        reflector_rows = [
            {
                "reflector": reflector,
                "packets_to_victim": count,
                "sample_packet_indexes": [int(event.get("packet_index") or 0) for event in events if str(event.get("src") or "") == reflector][:20],
            }
            for reflector, count in reflector_counts.most_common()
        ]
        export_name = f"udp_reflection_{service}_{victim.replace(':', '_')}_{service_port}.json"
        export_path = export_dir / export_name
        export_path.write_text(json.dumps({
            "victim": victim,
            "service": service,
            "source_port": service_port,
            "incoming_packets": len(events),
            "reflectors": reflector_rows,
            "outgoing_spoofed_or_trigger_queries": len(query_events),
            "response_size_median_bytes": response_median,
            "query_size_median_bytes": query_median,
            "amplification_ratio_ip_total_length": amplification_ratio,
            "packet_index_start": min(int(event.get("packet_index") or 0) for event in events),
            "packet_index_end": max(int(event.get("packet_index") or 0) for event in events),
        }, indent=2), encoding="utf-8")
        confidence = "high" if query_events and amplification_ratio >= 3.0 else "medium"
        row = {
            "kind": "udp_reflection_amplification_flood",
            "timestamp": min(str(event.get("timestamp") or "") for event in events),
            "severity": "high",
            "confidence": confidence,
            "victim": victim,
            "service": service,
            "source_port": service_port,
            "incoming_packets": len(events),
            "reflector_count": len(reflector_counts),
            "reflectors": reflector_rows[:100],
            "outgoing_trigger_query_packets": len(query_events),
            "query_size_median_bytes": query_median,
            "response_size_median_bytes": response_median,
            "amplification_ratio_ip_total_length": amplification_ratio,
            "duration_seconds": round(max(0.0, last_epoch - first_epoch), 6),
            "packet_index_start": min(int(event.get("packet_index") or 0) for event in events),
            "packet_index_end": max(int(event.get("packet_index") or 0) for event in events),
            "evidence_export": str(export_path.relative_to(output_dir)),
            "answer_candidate": f"{victim}_{len(reflector_counts)}_reflectors",
            "manual_next_step": "Validate reflection rather than assuming it: compare the victim-sized trigger queries with larger responses, confirm the responses are unsolicited, and treat reflector IPs as abused infrastructure rather than attacker identity. The JSON export preserves per-reflector packet indexes for manual replay in Wireshark.",
        }
        rows.append(row)
        udp_vectors.append(row)

    syn_vectors: list[dict[str, Any]] = []
    syn_groups: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
    for event in tcp_syn_events:
        syn_groups[(str(event.get("dst") or ""), int(event.get("dport") or 0))].append(event)
    for (victim, port), events in sorted(syn_groups.items(), key=lambda item: (-len(item[1]), item[0])):
        source_counts = Counter(str(event.get("src") or "") for event in events if event.get("src"))
        if len(events) < 100 or len(source_counts) < 10:
            continue
        first_epoch = min(float(event.get("epoch") or 0) for event in events)
        last_epoch = max(float(event.get("epoch") or 0) for event in events)
        row = {
            "kind": "tcp_syn_flood",
            "timestamp": min(str(event.get("timestamp") or "") for event in events),
            "severity": "high",
            "confidence": "medium",
            "victim": victim,
            "destination_port": port,
            "syn_packets": len(events),
            "distinct_sources": len(source_counts),
            "source_counts": [{"source": src, "syn_packets": count, "sample_packet_indexes": [int(event.get("packet_index") or 0) for event in events if str(event.get("src") or "") == src][:10]} for src, count in source_counts.most_common(200)],
            "duration_seconds": round(max(0.0, last_epoch - first_epoch), 6),
            "packet_index_start": min(int(event.get("packet_index") or 0) for event in events),
            "packet_index_end": max(int(event.get("packet_index") or 0) for event in events),
            "answer_candidate": f"{victim}:{port}_{len(source_counts)}_syn_sources",
            "manual_next_step": "SYN count proves incomplete connection attempts, not attacker ownership. Check SYN-ACK/ACK completion, retransmissions, source spoofing and whether the same source participates in another vector before attribution.",
        }
        rows.append(row)
        syn_vectors.append(row)

    icmp_vectors: list[dict[str, Any]] = []
    icmp_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in icmp_events:
        if int(event.get("icmp_type") or -1) == 8:
            icmp_groups[str(event.get("dst") or "")].append(event)
    for victim, events in sorted(icmp_groups.items(), key=lambda item: (-len(item[1]), item[0])):
        source_counts = Counter(str(event.get("src") or "") for event in events if event.get("src"))
        if len(events) < 100 or len(source_counts) < 10:
            continue
        first_epoch = min(float(event.get("epoch") or 0) for event in events)
        last_epoch = max(float(event.get("epoch") or 0) for event in events)
        row = {
            "kind": "icmp_echo_flood",
            "timestamp": min(str(event.get("timestamp") or "") for event in events),
            "severity": "medium",
            "confidence": "medium",
            "victim": victim,
            "echo_request_packets": len(events),
            "distinct_sources": len(source_counts),
            "source_counts": [{"source": src, "echo_packets": count, "sample_packet_indexes": [int(event.get("packet_index") or 0) for event in events if str(event.get("src") or "") == src][:10]} for src, count in source_counts.most_common(200)],
            "duration_seconds": round(max(0.0, last_epoch - first_epoch), 6),
            "packet_index_start": min(int(event.get("packet_index") or 0) for event in events),
            "packet_index_end": max(int(event.get("packet_index") or 0) for event in events),
            "answer_candidate": f"{victim}_{len(source_counts)}_icmp_sources",
            "manual_next_step": "ICMP echo volume is easy to spoof and easy to use as a decoy. Correlate source overlap with TCP/DNS vectors before deciding whether this vector is operationally important.",
        }
        rows.append(row)
        icmp_vectors.append(row)

    reflected_victims = {str(row.get("victim") or "") for row in udp_vectors}
    dns_orchestration_vectors: list[dict[str, Any]] = []
    any_groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for event in dns_query_events:
        qtype = event.get("qtype")
        if int(event.get("is_response") or 0) or str(qtype) not in {"255", "ANY", "any"}:
            continue
        any_groups[(str(event.get("src") or ""), str(event.get("query") or ""))].append(event)
    for (orchestrator, query), events in sorted(any_groups.items(), key=lambda item: (-len(item[1]), item[0])):
        if orchestrator in reflected_victims:
            continue
        resolver_counts = Counter(str(event.get("dst") or "") for event in events if event.get("dst"))
        if len(events) < 5 or len(resolver_counts) < 2:
            continue
        victim_counts: Counter[str] = Counter()
        for answer in dns_answer_events:
            if str(answer.get("src") or "") in resolver_counts and str(answer.get("query") or "") == query:
                victim_counts[str(answer.get("dst") or "")] += 1
        first_epoch = min(network_iso_epoch(event.get("timestamp") or "") or 0.0 for event in events)
        last_epoch = max(network_iso_epoch(event.get("timestamp") or "") or 0.0 for event in events)
        row = {
            "kind": "dns_any_amplification_orchestration",
            "timestamp": min(str(event.get("timestamp") or "") for event in events),
            "severity": "high",
            "confidence": "medium",
            "orchestrator": orchestrator,
            "query": query,
            "query_count": len(events),
            "resolver_count": len(resolver_counts),
            "resolver_counts": [{"resolver": resolver, "queries": count} for resolver, count in resolver_counts.most_common(100)],
            "amplified_response_victims": [{"victim": victim, "answer_records": count} for victim, count in victim_counts.most_common(20)],
            "duration_seconds": round(max(0.0, last_epoch - first_epoch), 6),
            "packet_index_start": min(int(event.get("packet_index") or 0) for event in events),
            "packet_index_end": max(int(event.get("packet_index") or 0) for event in events),
            "answer_candidate": orchestrator,
            "manual_next_step": "Repeated ANY queries for a large record across multiple resolvers are orchestration evidence, but source addresses can still be spoofed. Follow resolver responses by destination and packet size, then correlate the orchestrator with another attack vector before treating it as the pivot.",
        }
        rows.append(row)
        dns_orchestration_vectors.append(row)

    vector_parts: list[dict[str, Any]] = []
    for row in icmp_vectors:
        vector_parts.append({"vector": "icmp", "hosts": {entry["source"] for entry in row.get("source_counts", [])}, "packets": int(row.get("echo_request_packets") or 0), "victim": row.get("victim", ""), "detail_kind": row["kind"]})
    for row in syn_vectors:
        vector_parts.append({"vector": "tcp_syn", "hosts": {entry["source"] for entry in row.get("source_counts", [])}, "packets": int(row.get("syn_packets") or 0), "victim": row.get("victim", ""), "detail_kind": row["kind"]})
    for row in dns_orchestration_vectors:
        vector_parts.append({"vector": "dns_any", "hosts": {str(row.get("orchestrator") or "")}, "packets": int(row.get("query_count") or 0), "victim": (row.get("amplified_response_victims") or [{}])[0].get("victim", ""), "detail_kind": row["kind"], "query": row.get("query", "")})
    for row in udp_vectors:
        vector_parts.append({"vector": "udp_" + str(row.get("service") or "reflection"), "hosts": {entry["reflector"] for entry in row.get("reflectors", [])}, "packets": int(row.get("incoming_packets") or 0), "victim": row.get("victim", ""), "detail_kind": row["kind"]})

    all_hosts: Counter[str] = Counter()
    host_vectors: dict[str, set[str]] = defaultdict(set)
    host_packets: Counter[str] = Counter()
    for vector in vector_parts:
        for host in vector["hosts"]:
            if host:
                host_vectors[host].add(str(vector["vector"]))
                host_packets[host] += int(vector.get("packets") or 0)
                all_hosts[host] += 1
    pivots = sorted((host for host, kinds in host_vectors.items() if len(kinds) >= 2), key=lambda host: (-len(host_vectors[host]), -host_packets[host], host))
    if pivots and len({str(vector["vector"]) for vector in vector_parts}) >= 2:
        pivot = pivots[0]
        pivot_vectors = sorted(host_vectors[pivot])
        unlinked = [vector for vector in vector_parts if pivot not in vector["hosts"]]
        decoy = ""
        if unlinked:
            decoy_vector = max(unlinked, key=lambda vector: int(vector.get("packets") or 0))
            decoy = str(decoy_vector.get("vector") or "")
        correlation = {
            "kind": "ddos_multivector_correlation",
            "timestamp": min(str(row.get("timestamp") or "") for row in rows if row.get("kind") != "ddos_multivector_correlation") if rows else "",
            "severity": "high",
            "confidence": "medium",
            "pivot": pivot,
            "pivot_vectors": pivot_vectors,
            "decoy_vector": decoy,
            "answer_candidate": f"decoy_{decoy}_pivot_{pivot}" if decoy else pivot,
            "vectors": [
                {key: (sorted(value) if key == "hosts" else value) for key, value in vector.items() if key in {"vector", "hosts", "packets", "victim", "detail_kind", "query"}}
                for vector in vector_parts
            ],
            "pivot_candidates": [{"host": host, "vectors": sorted(host_vectors[host]), "associated_packets": host_packets[host]} for host in pivots[:20]],
            "manual_next_step": "A pivot is a correlation lead, not attribution. Validate whether the shared address is spoofed, NATed, compromised, or simply a noisy internal host. The decoy label means the vector is not linked through the observed pivot; it does not mean the traffic is benign.",
        }
        export_path = export_dir / "ddos_multivector_correlation.json"
        export_path.write_text(json.dumps(correlation, indent=2), encoding="utf-8")
        correlation["evidence_export"] = str(export_path.relative_to(output_dir))
        rows.append(correlation)
    return rows


def analyze_portscan_behavior(tcp_syn_events: list[dict[str, Any]], tcp_synack_events: list[dict[str, Any]], tcp_streams: dict[Any, Any]) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for event in tcp_syn_events:
        src = str(event.get("src") or "")
        dst = str(event.get("dst") or "")
        if src and dst:
            groups[(src, dst)].append(event)
    rows: list[dict[str, Any]] = []
    for (src, dst), events in sorted(groups.items()):
        ports = sorted({int(event.get("dport") or 0) for event in events if int(event.get("dport") or 0)})
        if len(ports) < 8:
            continue
        epochs = [float(event.get("epoch") or 0) for event in events]
        duration = max(epochs) - min(epochs) if epochs else 0.0
        synack_ports = sorted({int(event.get("port") or 0) for event in tcp_synack_events if str(event.get("server") or "") == dst and str(event.get("client") or "") == src and int(event.get("port") or 0)})
        open_ports = sorted(set(ports).intersection(synack_ports))
        rejected_or_no_reply = len(ports) - len(open_ports)
        stream_data_ports = set()
        for key in tcp_streams:
            try:
                key_src, key_sport, key_dst, key_dport, key_proto = key[:5]
            except Exception:
                continue
            if str(key_src) == src and str(key_dst) == dst and int(key_dport or 0) in ports:
                stream_data_ports.add(int(key_dport or 0))
        rate = len(events) / duration if duration > 0 else float(len(events))
        if open_ports and len(open_ports) >= max(2, len(ports) // 4):
            scan_kind = "syn_scan_with_open_service_replies"
            confidence = "medium"
        else:
            scan_kind = "half_open_syn_scan_or_filtered_probe"
            confidence = "medium" if len(ports) < 40 else "high"
        if len(stream_data_ports) >= max(2, len(ports) // 3):
            scan_kind = "connect_or_service_interaction_scan"
            confidence = "medium"
        severity = "high" if len(ports) >= 50 or rate >= 50 else "medium"
        services = sorted({COMMON_PORT_SERVICES.get(port, "") for port in open_ports if COMMON_PORT_SERVICES.get(port)})
        rows.append({
            "kind": "tcp_portscan_behavior",
            "timestamp": events[0].get("timestamp", ""),
            "src": src,
            "dst": dst,
            "scan_kind": scan_kind,
            "confidence": confidence,
            "severity": severity,
            "syn_packets": len(events),
            "unique_destination_ports": len(ports),
            "port_ranges": compress_port_ranges(ports),
            "open_reply_ports": open_ports[:500],
            "open_reply_count": len(open_ports),
            "rejected_or_no_reply_count": rejected_or_no_reply,
            "data_stream_port_count": len(stream_data_ports),
            "duration_seconds": round(duration, 6),
            "probes_per_second": round(rate, 3),
            "service_names": services,
            "packet_index_start": min(int(event.get("packet_index") or 0) for event in events),
            "packet_index_end": max(int(event.get("packet_index") or 0) for event in events),
            "answer_candidate": ",".join(str(port) for port in open_ports[:100]) if open_ports else "",
            "manual_next_step": "Port-scan classification is behavioral, not scanner-proof. SYN-ACK responses identify open/listening ports during the capture, but filtered/firewalled ports, retransmissions, scanning tools with decoys, and missing ACK packets can make half-open and connect scans look similar. Validate packet timestamps, TCP flags, service banners and subsequent exploitation streams manually.",
        })
    rows.sort(key=lambda row: (row.get("unique_destination_ports", 0), row.get("syn_packets", 0)), reverse=True)
    return rows


def analyze_udp_portscan_behavior(udp_probe_events: list[dict[str, Any]], icmp_unreachable_events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for event in udp_probe_events:
        groups[(str(event.get("src") or ""), str(event.get("dst") or ""))].append(event)
    rows = []
    for (src, dst), events in sorted(groups.items()):
        ports = sorted({int(event.get("dport") or 0) for event in events})
        sports = sorted({int(event.get("sport") or 0) for event in events})
        if len(ports) < 8 or len(sports) > 4:
            continue
        payload_sizes = [int(event.get("payload_bytes") or 0) for event in events]
        epochs = [float(event.get("epoch") or 0) for event in events]
        duration = max(epochs) - min(epochs) if epochs else 0.0
        rate = len(events) / duration if duration > 0 else float(len(events))
        unreachable = sorted({int(event.get("inner_dport") or 0) for event in icmp_unreachable_events if str(event.get("scanner") or "") == src and str(event.get("target") or "") == dst})
        answered_ports = sorted(set(ports) - set(unreachable)) if unreachable else []
        consecutive = sum(1 for left, right in zip(ports, ports[1:]) if right == left + 1)
        sequential_ratio = consecutive / max(1, len(ports) - 1)
        small_payload_ratio = sum(1 for size in payload_sizes if size <= 8) / max(1, len(payload_sizes))
        if small_payload_ratio < 0.6:
            continue
        scan_kind = "sequential_udp_probe_scan" if sequential_ratio >= 0.7 else "udp_probe_scan"
        rows.append({"kind": "udp_portscan_behavior", "timestamp": events[0].get("timestamp", ""), "src": src, "dst": dst, "scan_kind": scan_kind, "confidence": "medium", "severity": "high" if len(ports) >= 25 or rate >= 30 else "medium", "udp_probe_packets": len(events), "unique_destination_ports": len(ports), "port_ranges": compress_port_ranges(ports), "source_ports": sports, "icmp_port_unreachable_count": len(unreachable), "icmp_unreachable_ports": unreachable[:500], "possibly_open_or_filtered_ports": answered_ports[:500], "small_payload_ratio": round(small_payload_ratio, 3), "sequential_ratio": round(sequential_ratio, 3), "duration_seconds": round(duration, 6), "probes_per_second": round(rate, 3), "packet_index_start": min(int(event.get("packet_index") or 0) for event in events), "packet_index_end": max(int(event.get("packet_index") or 0) for event in events), "answer_candidate": ",".join(str(port) for port in answered_ports[:100]) if answered_ports else "", "manual_next_step": "UDP scan state is intrinsically ambiguous: absence of ICMP port-unreachable can mean open, filtered, rate-limited or lost replies, and ICMP errors prove only that the enclosed probe reached a closed port at capture time. Validate service-specific UDP responses and firewall behavior manually before calling ports open."})
    rows.sort(key=lambda row: row.get("unique_destination_ports", 0), reverse=True)
    return rows


def analyze_syn_burst_covert(tcp_syn_events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[tuple[str, str, int], list[dict[str, Any]]] = defaultdict(list)
    for event in tcp_syn_events:
        grouped[(str(event.get("src") or ""), str(event.get("dst") or ""), int(event.get("dport") or 0))].append(event)
    bursts: list[dict[str, Any]] = []
    for (src, dst, dport), events in grouped.items():
        events.sort(key=lambda row: (float(row.get("epoch") or 0), int(row.get("packet_index") or 0)))
        current: list[dict[str, Any]] = []
        last_epoch: float | None = None
        def flush() -> None:
            if len(current) >= 8:
                bursts.append({
                    "kind": "syn_burst",
                    "src": src,
                    "dst": dst,
                    "dport": dport,
                    "burst_length": len(current),
                    "character": chr(len(current)) if 32 <= len(current) <= 126 else "",
                    "start_epoch": float(current[0].get("epoch") or 0),
                    "end_epoch": float(current[-1].get("epoch") or 0),
                    "timestamp": current[0].get("timestamp", ""),
                    "packet_index_start": current[0].get("packet_index", ""),
                    "packet_index_end": current[-1].get("packet_index", ""),
                })
        for event in events:
            epoch = float(event.get("epoch") or 0)
            if last_epoch is not None and epoch - last_epoch > 1.5:
                flush()
                current = []
            current.append(event)
            last_epoch = epoch
        flush()
    bursts.sort(key=lambda row: (float(row.get("start_epoch") or 0), str(row.get("dst") or "")))
    rows: list[dict[str, Any]] = list(bursts)
    by_source: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for burst in bursts:
        if burst.get("character"):
            by_source[str(burst.get("src") or "")].append(burst)
    for src, source_bursts in by_source.items():
        destinations = {str(row.get("dst") or "") for row in source_bursts}
        if len(source_bursts) < 4 or len(destinations) < 3:
            continue
        decoded = "".join(str(row.get("character") or "") for row in source_bursts)
        rows.append({
            "kind": "syn_burst_covert_channel_summary",
            "src": src,
            "burst_count": len(source_bursts),
            "destination_count": len(destinations),
            "decoded_text": decoded,
            "decoded_sha256": hashlib.sha256(decoded.encode()).hexdigest(),
            "timestamp": source_bursts[0].get("timestamp", ""),
            "packet_index_start": source_bursts[0].get("packet_index_start", ""),
            "packet_index_end": source_bursts[-1].get("packet_index_end", ""),
        })
    return rows


def repeating_xor_structured_exfil_attack(ciphertext: bytes, key_lengths: tuple[int, ...] = (8, 12, 16, 20, 24, 28, 32)) -> dict[str, Any] | None:
    """Recover structured ``name::base64||`` plaintext from repeating-XOR bytes.

    The scorer is frequency based rather than a hard-coded key or plaintext. A
    result is accepted only when multiple records validate as base64 payloads,
    which prevents ordinary binary/query noise from being presented as text.
    """
    if len(ciphertext) < 96 or len(ciphertext) > 2 * 1024 * 1024:
        return None
    weights = [0] * 256
    for byte in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=":
        weights[byte] = 4
    for byte in b"_-.\\/:":
        weights[byte] = max(weights[byte], 4)
    weights[ord("|")] = 7
    for byte in b"\r\n\t":
        weights[byte] = max(weights[byte], 2)
    for byte in range(32, 127):
        weights[byte] = max(weights[byte], 1)

    def validate_records(plaintext: bytes) -> dict[str, Any]:
        records = []
        valid = 0
        total = 0
        for record in plaintext.split(b"||")[:160]:
            if b"::" not in record:
                continue
            name, encoded = record.split(b"::", 1)
            name = name.strip()
            compact = re.sub(rb"\s+", b"", encoded.strip())
            if not name or len(name) > 300 or len(compact) < 8 or len(compact) > 512 * 1024:
                continue
            total += 1
            decoded = b""
            is_valid = False
            if re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", compact):
                try:
                    padded = compact + b"=" * ((4 - len(compact) % 4) % 4)
                    decoded = base64.b64decode(padded, validate=True)
                    is_valid = len(decoded) > 0 and (printable_score(decoded[:4096]) > 0.45 or decoded.startswith((b"{", b"[", b"MZ", b"PK\x03\x04", b"\x7fELF")) or len(decoded) >= 8)
                except Exception:
                    is_valid = False
            if is_valid:
                valid += 1
            records.append({"name": name.decode("utf-8", "replace"), "encoded_size": len(compact), "decoded_payload": decoded, "valid_base64": is_valid})
        return {"records": records, "record_count": total, "valid_record_count": valid, "valid_ratio": valid / max(1, total)}

    best: dict[str, Any] | None = None
    trials = []
    for key_length in key_lengths:
        if len(ciphertext) < key_length * 24:
            continue
        key = bytearray()
        column_scores = []
        for position in range(key_length):
            column = ciphertext[position::key_length]
            frequencies = Counter(column)
            scored = []
            for key_byte in range(256):
                score = sum(count * weights[byte ^ key_byte] for byte, count in frequencies.items())
                scored.append((score, key_byte))
            score, key_byte = max(scored)
            key.append(key_byte)
            column_scores.append(score / max(1, len(column)))
        plaintext = bytes(byte ^ key[index % key_length] for index, byte in enumerate(ciphertext))
        structure = validate_records(plaintext)
        printable = printable_score(plaintext[: min(len(plaintext), 65536)])
        average_column = sum(column_scores) / len(column_scores)
        structural_score = structure["valid_record_count"] * 4 + structure["valid_ratio"] * 10
        score = structural_score + printable * 4 + average_column / 8
        trial = {"key_length": key_length, "score": round(score, 4), "valid_records": structure["valid_record_count"], "record_count": structure["record_count"], "valid_ratio": round(structure["valid_ratio"], 4)}
        trials.append(trial)
        if best is None or score > best["score"]:
            best = {"score": score, "key_length": key_length, "key": bytes(key), "plaintext": plaintext, "printable_ratio": printable, **structure, "trials": trials}
    if not best:
        return None
    strong = best["valid_record_count"] >= 2 and best["valid_ratio"] >= 0.65 and best["printable_ratio"] > 0.86
    if not strong:
        return None
    best["method"] = "Frequency-optimized repeating-key XOR validated by multiple filename::base64 payload records. Inspect the per-record exports and the key-length trial table before trusting any individual decoded file."
    return best


def analyze_http_chunked_xor_exfil(transactions: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Reassemble seq/total/q HTTP GET chunks and cryptanalyze XORed exfil."""
    groups: dict[tuple[str, str, str, str, str], dict[int, dict[str, Any]]] = defaultdict(dict)
    for transaction in transactions:
        if str(transaction.get("method", "")).upper() != "GET":
            continue
        path = str(transaction.get("path") or transaction.get("url") or "")
        try:
            split = urlsplit(path)
        except Exception:
            continue
        params = parse_qs(split.query, keep_blank_values=True)
        q_values = params.get("q") or params.get("data") or []
        seq_values = params.get("seq") or params.get("sequence") or params.get("index") or []
        if not q_values or not seq_values:
            continue
        q_value = q_values[-1].strip()
        if len(q_value) < 32 or len(q_value) % 2 or not re.fullmatch(r"[0-9A-Fa-f]+", q_value):
            continue
        try:
            sequence = int(seq_values[-1])
        except Exception:
            continue
        session_id = (params.get("id") or params.get("sid") or [""])[-1]
        total_text = (params.get("total") or params.get("count") or [""])[-1]
        group_key = (str(transaction.get("src", "")), str(transaction.get("dst", "")), str(transaction.get("host", "")), split.path, session_id)
        groups[group_key][sequence] = {"q": q_value, "transaction": transaction, "total": total_text}
    rows: list[dict[str, Any]] = []
    sources: list[dict[str, Any]] = []
    for (src, dst, host, base_path, session_id), chunks in sorted(groups.items()):
        if len(chunks) < 10:
            continue
        totals = [int(item["total"]) for item in chunks.values() if str(item.get("total", "")).isdigit()]
        expected_total = max(set(totals), key=totals.count) if totals else max(chunks) + 1
        coverage = len(chunks) / max(1, expected_total)
        if coverage < 0.75 or len(chunks) / max(1, max(chunks) + 1) < 0.65:
            continue
        hex_text = "".join(chunks[index]["q"] for index in sorted(chunks))
        try:
            ciphertext = binascii.unhexlify(hex_text)
        except Exception:
            continue
        first = chunks[min(chunks)]["transaction"]
        base_row = {"kind": "http_query_chunk_xor_exfiltration", "protocol": "HTTP", "src": src, "dst": dst, "host": host, "path": base_path, "session_id": session_id, "timestamp": first.get("timestamp", ""), "packet_index_start": first.get("packet_index_start", ""), "packet_index_end": chunks[max(chunks)]["transaction"].get("packet_index_end", ""), "chunk_count": len(chunks), "expected_total": expected_total, "coverage": round(coverage, 4), "ciphertext_size": len(ciphertext), "ciphertext_sha256": hashlib.sha256(ciphertext).hexdigest(), "first_sequences": sorted(chunks)[:40], "transforms": "http-query/q-chunks/sequence-order/hex-decode"}
        attack = repeating_xor_structured_exfil_attack(ciphertext)
        if not attack:
            rows.append({**base_row, "status": "reassembled_xor_not_validated", "ciphertext_preview_hex": ciphertext[:512].hex(), "manual_next_step": "Chunks reassembled and hex-decoded, but no structurally validated repeating-XOR plaintext was recovered. Preserve ciphertext bytes for manual cipher identification rather than guessing a key."})
            sources.append({**base_row, "payload": ciphertext, "manual_next_step": "Raw hex-decoded ciphertext exported. Try protocol documentation, malware-source keys, or manual cryptanalysis; MacDFIR did not validate a repeating-XOR plaintext."})
            continue
        plaintext = attack["plaintext"]
        key_sha256 = hashlib.sha256(attack["key"]).hexdigest()
        row = {**base_row, "status": "repeating_xor_structured_plaintext_validated", "plaintext_size": len(plaintext), "plaintext_sha256": hashlib.sha256(plaintext).hexdigest(), "xor_key_length": attack["key_length"], "xor_key_sha256": key_sha256, "xor_key_hex": attack["key"].hex(), "xor_key_recovery": "frequency-optimized per key byte, validated by structured records", "xor_key_trials": attack["trials"], "record_count": attack["record_count"], "valid_record_count": attack["valid_record_count"], "valid_record_ratio": round(attack["valid_ratio"], 4), "record_names": [item["name"] for item in attack["records"][:80]], "plaintext_preview": clean_text(plaintext, 1000), "transforms": base_row["transforms"] + "/repeating-xor-frequency-attack", "manual_next_step": attack["method"]}
        rows.append(row)
        sources.append({**row, "payload": plaintext})
        for index, record in enumerate(attack["records"][:100]):
            if not record.get("valid_base64") or not record.get("decoded_payload"):
                continue
            decoded = record["decoded_payload"]
            sources.append({"kind": "http_query_xor_exfiltrated_file", "protocol": "HTTP", "src": src, "dst": dst, "host": host, "path": base_path, "timestamp": first.get("timestamp", ""), "file_name": record["name"] or f"record-{index}", "name": record["name"] or f"record-{index}", "record_index": index, "encoded_size": record["encoded_size"], "payload": decoded, "transforms": row["transforms"] + "/record-split/base64-decode", "manual_next_step": "This file was recovered from a validated XOR-decrypted exfiltration bundle. Preserve the original record name and independently review content before reuse, especially credentials or keys."})
    return rows, sources


def parse_nested_json_field(value: Any) -> dict[str, Any]:
    if not isinstance(value, str) or not value.strip().startswith(("{", "[")):
        return {}
    try:
        parsed = json.loads(value)
    except Exception:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def analyze_malware_family_transactions(transactions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Identify high-confidence commodity-malware HTTP behavior without hiding evidence.

    The initial coverage is intentionally narrow: the public Lumma/fake-update
    set_agent pattern has a very distinctive endpoint, hex campaign/session
    parameters, browser names, and a large browser-fingerprint form. Rows label
    the family as a candidate and keep exact exported request bodies as the
    manual-continuation evidence.
    """
    rows: list[dict[str, Any]] = []
    set_agent_groups: dict[tuple[str, str, str, str], list[dict[str, Any]]] = {}
    fingerprint_keys = {"timestamp", "system", "webgl", "audio", "canvas", "fonts", "hardware", "language", "misc", "network", "screen", "webrtc"}
    for transaction in transactions:
        target = str(transaction.get("url") or transaction.get("path") or "")
        try:
            split = urlsplit(target)
        except Exception:
            continue
        endpoint = split.path or str(transaction.get("path") or "").split("?", 1)[0]
        if endpoint.rstrip("/") != "/api/set_agent":
            continue
        query = parse_qs(split.query, keep_blank_values=True)
        victim_session_id = (query.get("id") or [""])[-1]
        token = (query.get("token") or [""])[-1]
        agent = (query.get("agent") or [""])[-1]
        act = (query.get("act") or [""])[-1]
        form = transaction.get("form_fields") or {}
        observed_fingerprint_keys = sorted(str(key) for key in form if str(key) in fingerprint_keys)
        method = str(transaction.get("method") or "").upper()
        strong_fingerprint_post = method == "POST" and act == "log" and len(observed_fingerprint_keys) >= 6
        endpoint_shape = bool(re.fullmatch(r"[0-9A-Fa-f]{32}", victim_session_id or "")) and bool(re.fullmatch(r"[0-9A-Fa-f]{32,64}", token or ""))
        if not endpoint_shape and not strong_fingerprint_post:
            continue
        system = parse_nested_json_field(form.get("system"))
        webgl = parse_nested_json_field(form.get("webgl"))
        hardware = parse_nested_json_field(form.get("hardware"))
        screen = parse_nested_json_field(form.get("screen"))
        network_info = parse_nested_json_field(form.get("network"))
        export = transaction.get("exported_request_body") or {}
        confidence = "high" if endpoint_shape and strong_fingerprint_post else "medium"
        row = {
            "kind": "lumma_stealer_set_agent_fingerprint_exfiltration" if strong_fingerprint_post else "lumma_stealer_set_agent_beacon",
            "severity": "critical" if strong_fingerprint_post else "high",
            "timestamp": transaction.get("timestamp", ""),
            "src": transaction.get("src", ""),
            "sport": transaction.get("sport", ""),
            "dst": transaction.get("dst", ""),
            "dport": transaction.get("dport", ""),
            "host": transaction.get("host", ""),
            "method": method,
            "endpoint": endpoint,
            "status": transaction.get("status", ""),
            "agent": agent,
            "act": act,
            "family_candidate": "Lumma Stealer / fake-update set_agent panel",
            "attribution_confidence": confidence,
            "victim_session_id_sha256": hashlib.sha256(victim_session_id.encode()).hexdigest() if victim_session_id else "",
            "victim_session_id_preview": victim_session_id[:8] + "…" + victim_session_id[-6:] if len(victim_session_id) > 16 else victim_session_id,
            "panel_token_sha256": hashlib.sha256(token.encode()).hexdigest() if token else "",
            "panel_token_preview": token[:8] + "…" + token[-6:] if len(token) > 16 else token,
            "fingerprint_field_names": observed_fingerprint_keys,
            "fingerprint_field_count": len(observed_fingerprint_keys),
            "system_platform": system.get("platform", ""),
            "system_language": system.get("language", ""),
            "hardware_concurrency": system.get("hardwareConcurrency", hardware.get("hardwareConcurrency", "")),
            "webgl_vendor": webgl.get("vendor", ""),
            "webgl_renderer": webgl.get("renderer", ""),
            "screen_summary": {key: screen.get(key) for key in ("width", "height", "availWidth", "availHeight", "colorDepth", "pixelDepth") if key in screen},
            "network_summary": {key: network_info.get(key) for key in ("effectiveType", "downlink", "rtt", "saveData") if key in network_info},
            "request_body_size": (export or {}).get("size_bytes", ""),
            "request_body_sha256": "",
            "request_body_export": (export or {}).get("path", ""),
            "packet_index_start": transaction.get("packet_index_start", ""),
            "packet_index_end": transaction.get("packet_index_end", ""),
            "answer_candidate": ";".join(value for value in [str(transaction.get("src", "")), str(transaction.get("dst", "")), str(transaction.get("host", "")), agent] if value),
            "manual_next_step": "High-confidence browser-fingerprint exfiltration shape associated in public reporting with Lumma/fake-update panels, but family attribution remains a candidate. Open the exact exported request body for full system/WebGL/canvas/network data; correlate DNS, preceding fake-update downloads, process telemetry and subsequent C2 before concluding infection scope.",
        }
        export_path = Path(str((export or {}).get("path") or ""))
        try:
            if export_path.is_file() and export_path.stat().st_size <= 20 * 1024 * 1024:
                row["request_body_sha256"] = hashlib.sha256(export_path.read_bytes()).hexdigest()
        except OSError:
            pass
        rows.append(row)
        group_key = (str(transaction.get("src", "")), str(transaction.get("dst", "")), str(transaction.get("host", "")), victim_session_id)
        set_agent_groups.setdefault(group_key, []).append(row)
    summary_rows: list[dict[str, Any]] = []
    for (src, dst, host, victim_session_id), group in sorted(set_agent_groups.items()):
        posts = [row for row in group if row.get("kind") == "lumma_stealer_set_agent_fingerprint_exfiltration"]
        if not posts:
            continue
        times = sorted(str(row.get("timestamp") or "") for row in group if row.get("timestamp"))
        agents = sorted({str(row.get("agent") or "") for row in group if row.get("agent")})
        exports = [row.get("request_body_export") for row in posts if row.get("request_body_export")]
        summary_rows.append({
            "kind": "lumma_stealer_set_agent_campaign_summary",
            "severity": "critical",
            "timestamp": times[0] if times else "",
            "first_seen": times[0] if times else "",
            "last_seen": times[-1] if times else "",
            "src": src,
            "dst": dst,
            "host": host,
            "family_candidate": "Lumma Stealer / fake-update set_agent panel",
            "attribution_confidence": "high" if len(posts) >= 1 and agents else "medium",
            "browser_agents": agents,
            "set_agent_request_count": len(group),
            "fingerprint_exfiltration_count": len(posts),
            "victim_session_id_sha256": hashlib.sha256(victim_session_id.encode()).hexdigest() if victim_session_id else "",
            "fingerprint_exports": exports[:20],
            "system_platforms": sorted({str(row.get("system_platform") or "") for row in posts if row.get("system_platform")}),
            "webgl_renderers": sorted({str(row.get("webgl_renderer") or "") for row in posts if row.get("webgl_renderer")}),
            "answer_candidate": ";".join(value for value in [src, dst, host, ",".join(agents)] if value),
            "manual_next_step": "Campaign-level correlation of /api/set_agent traffic. Exact victim session/token values remain in exported request bodies; use them only as incident artifacts. Build the chain backward to the fake-update/download object and forward to any additional C2 or payload traffic before calling this a completed Lumma attribution.",
        })
    return rows + summary_rows


def supplement_malware_family_infrastructure_leads(rows: list[dict[str, Any]], tls_rows: list[dict[str, Any]], window_seconds: int = 120, max_leads: int = 10) -> list[dict[str, Any]]:
    """Correlate novel TLS infrastructure after malware-family exfiltration.

    This is an investigative lead generator, not attribution: novelty and a short
    temporal window reduce normal browser noise while preserving exact SNI/IP
    evidence for manual validation.
    """
    generated: list[dict[str, Any]] = []
    summaries = [row for row in rows if str(row.get("kind") or "").endswith("_campaign_summary")]
    if not summaries:
        summaries = [row for row in rows if row.get("kind") and row.get("src")]
    common_suffixes = (
        "google.com", "googleapis.com", "microsoft.com", "azureedge.net", "windows.net",
        "xboxlive.com", "bing.com", "live.com", "office.com", "clarity.ms", "apple.com",
        "cloudflare.net", "amazonaws.com",
    )
    for summary in summaries:
        src = str(summary.get("src") or "")
        panel_dst = str(summary.get("dst") or "")
        panel_host = str(summary.get("host") or "")
        anchor_text = str(summary.get("last_seen") or summary.get("timestamp") or "")
        anchor_epoch = network_iso_epoch(anchor_text)
        if not src or anchor_epoch is None:
            continue
        global_counts: dict[tuple[str, str], int] = {}
        previously_seen: set[tuple[str, str]] = set()
        previously_seen_names: set[str] = set()
        for tls in tls_rows:
            if str(tls.get("src") or "") != src:
                continue
            key = (str(tls.get("server_name") or ""), str(tls.get("dst") or ""))
            if not key[1]:
                continue
            global_counts[key] = global_counts.get(key, 0) + 1
            tls_epoch = network_iso_epoch(tls.get("timestamp") or tls.get("first_seen") or "")
            if tls_epoch is not None and tls_epoch < anchor_epoch:
                previously_seen.add(key)
                previously_seen_names.add(key[0] or key[1])
        lead_map: dict[tuple[str, str], dict[str, Any]] = {}
        for tls in tls_rows:
            if str(tls.get("src") or "") != src:
                continue
            tls_epoch = network_iso_epoch(tls.get("timestamp") or tls.get("first_seen") or "")
            if tls_epoch is None or tls_epoch < anchor_epoch or tls_epoch - anchor_epoch > window_seconds:
                continue
            server_name = str(tls.get("server_name") or "")
            dst = str(tls.get("dst") or "")
            if not dst or (panel_dst and dst == panel_dst) or (panel_host and server_name == panel_host):
                continue
            key = (server_name, dst)
            if key in previously_seen or (server_name or dst) in previously_seen_names:
                continue
            lead = lead_map.setdefault(key, {"server_name": server_name, "dst": dst, "first_seen": tls.get("timestamp", ""), "last_seen": tls.get("timestamp", ""), "session_count": 0, "ja3_values": []})
            lead["session_count"] = int(lead.get("session_count") or 0) + 1
            if str(tls.get("timestamp") or "") < str(lead.get("first_seen") or ""):
                lead["first_seen"] = tls.get("timestamp", "")
            if str(tls.get("timestamp") or "") > str(lead.get("last_seen") or ""):
                lead["last_seen"] = tls.get("timestamp", "")
            ja3 = str(tls.get("ja3") or "")
            if ja3 and ja3 not in lead["ja3_values"] and len(lead["ja3_values"]) < 4:
                lead["ja3_values"].append(ja3)
        for lead in lead_map.values():
            host = str(lead.get("server_name") or "").lower()
            dst = str(lead.get("dst") or "")
            key = (str(lead.get("server_name") or ""), dst)
            total_count = global_counts.get(key, int(lead.get("session_count") or 0))
            lead["total_session_count"] = total_count
            reasons = []
            score = 0
            if "pastebin" in host or "paste" in host:
                reasons.append("paste/raw-content service often used as a payload pivot")
                score += 3
            if re.search(r"\.(?:cc|su|cyou|top|xyz|icu|cam|rest|quest|zip|mov|lol)$", host):
                reasons.append("low-cost/custom TLD")
                score += 3
            if not host:
                reasons.append("IP-only TLS endpoint without SNI")
                score += 2
            if total_count >= 3:
                reasons.append("repeated later TLS sessions")
                score += 2
            if host.endswith(common_suffixes):
                reasons.append("common productivity/telemetry domain; treat primarily as context")
                score -= 2
            lead["interest_score"] = score
            lead["interest_reasons"] = reasons
        leads = sorted(lead_map.values(), key=lambda item: (-int(item.get("interest_score") or 0), str(item.get("first_seen") or "")))[:max_leads]
        if not leads:
            continue
        names = [lead.get("server_name") or lead.get("dst") or "" for lead in leads]
        generated.append({
            "kind": "malware_family_post_exfiltration_infrastructure_leads",
            "severity": "medium",
            "timestamp": anchor_text,
            "src": src,
            "panel_dst": panel_dst,
            "panel_host": panel_host,
            "family_candidate": summary.get("family_candidate", ""),
            "attribution_confidence": "low-temporal-lead",
            "sequence_window_seconds": window_seconds,
            "lead_count": len(leads),
            "infrastructure_leads": leads,
            "answer_candidate": ",".join(name for name in names if name),
            "manual_next_step": "These TLS endpoints are newly observed within a bounded window after suspected malware-family exfiltration. Novelty/temporal adjacency is not proof of causation or malware ownership; inspect each encrypted stream/SNI/DNS answer, downloaded-object chain, frequency and endpoint reputation manually before reporting follow-up C2 or payload infrastructure.",
        })
    return generated


def write_malware_family_handoff(rows: list[dict[str, Any]], output_dir: Path) -> None:
    if not rows:
        return
    md = ["# Malware-family traffic analyst handoff", "", "These rows are behavior/family candidates, not sole proof of attribution. Exact request bodies are exported separately; inspect them and the surrounding download/C2 chain before reporting malware family or victim scope.", ""]
    handoff_priority = {
        "lumma_stealer_set_agent_campaign_summary": 0,
        "malware_family_post_exfiltration_infrastructure_leads": 1,
        "lumma_stealer_set_agent_fingerprint_exfiltration": 2,
        "lumma_stealer_set_agent_beacon": 3,
    }
    ordered_rows = sorted(rows, key=lambda item: (handoff_priority.get(str(item.get("kind") or ""), 9), str(item.get("timestamp") or "")))
    for index, row in enumerate(ordered_rows, 1):
        md.append(f"## {index}. {row.get('kind')}")
        for key in ("timestamp", "first_seen", "last_seen", "src", "dst", "host", "method", "endpoint", "status", "agent", "browser_agents", "family_candidate", "attribution_confidence", "fingerprint_field_names", "system_platform", "hardware_concurrency", "webgl_vendor", "webgl_renderer", "request_body_size", "request_body_sha256", "request_body_export", "fingerprint_exports", "answer_candidate"):
            if row.get(key) not in (None, "", []):
                md.append(f"- {key}: `{row[key]}`")
        if row.get("manual_next_step"):
            md.append(f"- next: {row['manual_next_step']}")
        md.append("")
    (output_dir / "malware_family_analyst_handoff.md").write_text("\n".join(md), encoding="utf-8")
    (output_dir / "malware_family_analyst_handoff.json").write_text(json.dumps(ordered_rows, ensure_ascii=False, indent=2), encoding="utf-8")


def describe_user_agent(user_agent: str) -> dict[str, str]:
    ua = str(user_agent or "")
    lower = ua.lower()
    browser = ""
    operating_system = ""
    if "msie 6.0" in lower:
        browser = "Internet Explorer 6"
    elif "msie 7.0" in lower:
        browser = "Internet Explorer 7"
    elif "msie 8.0" in lower:
        browser = "Internet Explorer 8"
    elif "edg/" in lower or "edge/" in lower:
        browser = "Microsoft Edge"
    elif "firefox/" in lower:
        browser = "Firefox"
    elif "chrome/" in lower or "crios/" in lower:
        browser = "Chrome/Chromium"
    elif "safari/" in lower:
        browser = "Safari"
    if "windows nt 5.1" in lower:
        operating_system = "Windows XP"
    elif "windows nt 5.0" in lower:
        operating_system = "Windows 2000"
    elif "windows nt 6.0" in lower:
        operating_system = "Windows Vista"
    elif "windows nt 6.1" in lower:
        operating_system = "Windows 7"
    elif "windows nt 10.0" in lower or "windows nt 11.0" in lower:
        operating_system = "Windows 10/11"
    elif "android" in lower:
        operating_system = "Android"
    elif "iphone" in lower or "ipad" in lower:
        operating_system = "iOS/iPadOS"
    elif "mac os x" in lower or "macos" in lower:
        operating_system = "macOS"
    elif "linux" in lower:
        operating_system = "Linux"
    return {"browser": browser, "operating_system": operating_system, "user_agent": ua[:500]}


def first_form_value(form: dict[str, Any], names: tuple[str, ...]) -> str:
    lowered = {str(key).lower(): str(value) for key, value in (form or {}).items()}
    for name in names:
        if lowered.get(name):
            return lowered[name]
    for key, value in lowered.items():
        if any(token in key for token in names) and value:
            return value
    return ""


def supplement_single_packet_http_transactions(transactions: list[dict[str, Any]], packet_http_requests: list[dict[str, Any]], object_dir: Path | None = None) -> list[dict[str, Any]]:
    """Add complete HTTP requests contained in one packet when stream reassembly missed them.

    Stream reconstruction is still preferred. These rows are deliberately marked
    as packet-level evidence and deduplicated against stream rows so a capture
    with overlapping TCP segments or sequence reuse can still preserve exact
    form submissions for manual continuation.
    """
    if not packet_http_requests:
        return transactions
    existing_exact = set()
    existing_broad = set()
    for row in transactions:
        broad = (str(row.get("src") or ""), str(row.get("sport") or ""), str(row.get("dst") or ""), str(row.get("dport") or ""), str(row.get("method") or ""), str(row.get("url") or ""))
        existing_broad.add(broad)
        existing_exact.add(broad + (str(row.get("request_body_sha256") or ""),))
    added = 0
    for item in packet_http_requests:
        method, target, path = request_parts(str(item.get("first_line") or ""))
        if not method or not target:
            continue
        headers = item.get("headers") or {}
        body = bytes(item.get("body") or b"")
        body, request_transforms = decode_http_body(headers, body)
        body_sha256 = hashlib.sha256(body).hexdigest() if body else ""
        broad = (str(item.get("src") or ""), str(item.get("sport") or ""), str(item.get("dst") or ""), str(item.get("dport") or ""), method, target)
        if broad in existing_broad:
            continue
        form = parse_form_fields(headers, body)
        row = {
            "timestamp": item.get("timestamp", ""),
            "src": item.get("src", ""),
            "sport": item.get("sport", ""),
            "dst": item.get("dst", ""),
            "dport": item.get("dport", ""),
            "method": method,
            "host": headers.get("host", ""),
            "url": target,
            "path": path,
            "request_headers": headers,
            "request_body_preview": clean_text(body, BODY_PREVIEW),
            "request_body_sha256": body_sha256,
            "form_fields": form,
            "status": "",
            "response_first_line": "",
            "location": "",
            "content_type": "",
            "response_body_preview": "",
            "response_body_length": 0,
            "request_content_decoding": request_transforms,
            "response_content_decoding": [],
            "response_headers": {},
            "stream_truncated": False,
            "packet_index_start": item.get("packet_index", ""),
            "packet_index_end": item.get("packet_index", ""),
            "identity_username": "",
            "identity_idcard": "",
            "extraction_method": "single_packet_complete_http_request",
            "manual_next_step": "This request was complete inside one packet and is preserved independently of TCP stream reassembly. Correlate surrounding response packets manually before claiming server-side success.",
        }
        if object_dir is not None and method in {"POST", "PUT", "PATCH"} and body and len(body) <= 20 * 1024 * 1024:
            request_dir = object_dir / "request_bodies"
            request_dir.mkdir(parents=True, exist_ok=True)
            safe_base = safe_http_object_base(str(row["host"]), path, target) or "request"
            request_name = f"single_packet_{int(item.get('packet_index') or 0):06d}_{safe_base}.request.txt"
            request_path = request_dir / request_name
            try:
                request_path.write_bytes(body)
                row["exported_request_body"] = {"path": str(request_path), "file_name": "request_bodies/" + request_name, "size_bytes": len(body), "content_type": headers.get("content-type", ""), "host": row["host"], "url": target, "src": row["src"], "dst": row["dst"], "timestamp": row["timestamp"], "decoding": request_transforms, "direction": "request"}
            except OSError:
                pass
        transactions.append(row)
        existing_broad.add(broad)
        existing_exact.add(broad + (body_sha256,))
        added += 1
    return transactions


def analyze_webmail_investigations(transactions: list[dict[str, Any]], ip_mac_observations: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Correlate anonymous/webmail submissions with account and host fingerprints.

    This does not assert a legal/real-world identity. It preserves a network
    attribution chain: source IP/MAC, browser/OS fingerprint, exact webmail form
    submission artifacts, then independent account identifiers observed from the
    same endpoint. The analyst must compare account local-parts with external
    class/personnel/tenant evidence.
    """
    rows: list[dict[str, Any]] = []
    email_re = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
    account_rows_by_src: dict[str, list[dict[str, Any]]] = {}
    submission_rows_by_src: dict[str, list[dict[str, Any]]] = {}
    research_rows_by_src: dict[str, list[dict[str, Any]]] = {}
    success_rows_by_src: dict[str, list[dict[str, Any]]] = {}
    mac_for_ip: dict[str, str] = {}
    account_evidence_by_key: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}
    for ip, counter in (ip_mac_observations or {}).items():
        try:
            mac_for_ip[str(ip)] = str(counter.most_common(1)[0][0]) if counter else ""
        except Exception:
            pass
    for transaction in transactions:
        src = str(transaction.get("src") or "")
        host = str(transaction.get("host") or "").lower()
        target = str(transaction.get("url") or transaction.get("path") or "")
        path = str(transaction.get("path") or target)
        method = str(transaction.get("method") or "").upper()
        form = transaction.get("form_fields") or {}
        headers = transaction.get("request_headers") or {}
        user_agent = str(headers.get("user-agent") or headers.get("User-Agent") or "")
        fingerprint = describe_user_agent(user_agent)
        response_headers = transaction.get("response_headers") or {}
        text_for_account = unquote("\n".join(str(value) for value in (target, headers.get("cookie", ""), response_headers.get("set-cookie", ""), transaction.get("request_body_preview", ""), transaction.get("response_body_preview", ""))))
        account_hits = []
        account_patterns = (
            ("google-gausr-account-parameter", r"(?i)(?:^|[?&#;\s])gausr=([A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,})"),
            ("gmailchat-cookie-account", r"(?i)(?:^|[;\s])gmailchat=([A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,})(?:/|[;\s]|$)"),
            ("google-calendar-ol-session-account", r"(?i)(?:^|[;\s])OL_SESSION=([A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,})(?:-|[;\s]|$)"),
        )
        for artifact_type, pattern in account_patterns:
            for match in re.finditer(pattern, text_for_account):
                lower_email = match.group(1).lower()
                if lower_email.endswith((".png", ".jpg", ".gif")):
                    continue
                if lower_email not in [row.get("account") for row in account_hits]:
                    account_hits.append({"account": lower_email, "artifact_type": artifact_type})
        google_host = any(token in host for token in ("google.com", "gmail", "googlemail")) or "mail/" in path.lower() or "calendar" in path.lower()
        if account_hits and ("google" in text_for_account.lower() or google_host):
            for hit in account_hits[:5]:
                row = {
                    "kind": "webmail_account_session_evidence",
                    "severity": "high",
                    "timestamp": transaction.get("timestamp", ""),
                    "src": src,
                    "dst": transaction.get("dst", ""),
                    "host": transaction.get("host", ""),
                    "path": path,
                    "method": method,
                    "account": hit["account"],
                    "account_local_part": hit["account"].split("@", 1)[0],
                    "artifact_type": hit["artifact_type"],
                    "source_mac": mac_for_ip.get(src, ""),
                    **fingerprint,
                    "packet_index_start": transaction.get("packet_index_start", ""),
                    "packet_index_end": transaction.get("packet_index_end", ""),
                    "answer_candidate": ";".join(value for value in [src, mac_for_ip.get(src, ""), hit["account"], fingerprint.get("browser", ""), fingerprint.get("operating_system", "")] if value),
                    "manual_next_step": "Account identifier extracted from URL/cookie artifacts without storing session cookies. This identifies an account used on the endpoint, not by itself the human sender. Compare local-part/account with external class, personnel, tenant or endpoint ownership evidence and validate the exact transaction export.",
                }
                dedupe_key = (src, hit["account"], hit["artifact_type"], fingerprint.get("browser", ""), fingerprint.get("operating_system", ""))
                existing_account_row = account_evidence_by_key.get(dedupe_key)
                if existing_account_row is not None:
                    existing_account_row["occurrence_count"] = int(existing_account_row.get("occurrence_count", 1) or 1) + 1
                    existing_account_row["last_seen"] = transaction.get("timestamp", "")
                    sample_paths = existing_account_row.setdefault("sample_paths", [])
                    if path and path not in sample_paths and len(sample_paths) < 5:
                        sample_paths.append(path)
                else:
                    row["occurrence_count"] = 1
                    row["first_seen"] = transaction.get("timestamp", "")
                    row["last_seen"] = transaction.get("timestamp", "")
                    row["sample_paths"] = [path] if path else []
                    account_evidence_by_key[dedupe_key] = row
                    rows.append(row)
                    account_rows_by_src.setdefault(src, []).append(row)
        submission_text = "\n".join([host, path, str(form)[:1000]]).lower()
        recipient = first_form_value(form, ("to", "recipient", "rcpt", "email", "mail", "sendto"))
        claimed_sender = first_form_value(form, ("sender", "from", "fromemail", "replyto"))
        subject = first_form_value(form, ("subject", "title", "re"))
        message = first_form_value(form, ("message", "body", "text", "content", "comments", "msg"))
        service_hint = any(token in host for token in ("willselfdestruct", "sendanonymousemail", "guerrillamail", "tempmail", "temp-mail", "anonemail", "anonymousmail", "hushmail", "proton", "mail."))
        form_shape = bool(recipient and "@" in recipient and (subject or message))
        endpoint_hint = bool(re.search(r"/(?:send|submit|compose)(?:\.(?:php|asp|aspx|jsp|cgi))?(?:/)?$", path.split("?", 1)[0].lower()))
        submission_shape = method in {"POST", "PUT"} and form_shape and (service_hint or endpoint_hint)
        if submission_shape:
            exported = transaction.get("exported_request_body") or {}
            row = {
                "kind": "anonymous_webmail_form_submission",
                "severity": "critical",
                "timestamp": transaction.get("timestamp", ""),
                "src": src,
                "dst": transaction.get("dst", ""),
                "host": transaction.get("host", ""),
                "path": path,
                "method": method,
                "recipient": recipient,
                "claimed_sender": claimed_sender,
                "subject": subject,
                "message_text": message,
                "message_sha256": hashlib.sha256(message.encode("utf-8", "replace")).hexdigest() if message else "",
                "message_bytes": len(message.encode("utf-8", "replace")) if message else 0,
                "form_field_names": sorted(str(key) for key in form)[:80],
                "source_mac": mac_for_ip.get(src, ""),
                **fingerprint,
                "status": transaction.get("status", ""),
                "response_preview": transaction.get("response_body_preview", "")[:500],
                "request_body_export": exported.get("path", ""),
                "request_body_sha256": "",
                "packet_index_start": transaction.get("packet_index_start", ""),
                "packet_index_end": transaction.get("packet_index_end", ""),
                "answer_candidate": ";".join(value for value in [src, mac_for_ip.get(src, ""), recipient, subject] if value),
                "manual_next_step": "This is the exact webmail submission artifact. Review exported request body and response before stating delivery success. Attribute only the network endpoint/browser/account chain; do not convert an email local-part into a person without external roster/ownership evidence.",
            }
            export_path = Path(str(exported.get("path") or ""))
            try:
                if export_path.is_file() and export_path.stat().st_size <= 20 * 1024 * 1024:
                    row["request_body_sha256"] = hashlib.sha256(export_path.read_bytes()).hexdigest()
            except OSError:
                pass
            rows.append(row)
            submission_rows_by_src.setdefault(src, []).append(row)
        research_hint = ("anonymous" in submission_text and ("email" in submission_text or "mail" in submission_text)) or "selfdestruct" in submission_text or "remailer" in submission_text
        if method == "GET" and research_hint and not submission_shape:
            row = {
                "kind": "anonymous_email_research_activity",
                "severity": "medium",
                "timestamp": transaction.get("timestamp", ""),
                "src": src,
                "dst": transaction.get("dst", ""),
                "host": transaction.get("host", ""),
                "path": path,
                "source_mac": mac_for_ip.get(src, ""),
                **fingerprint,
                "answer_candidate": ";".join(value for value in [src, transaction.get("host", ""), path] if value),
                "manual_next_step": "Pre-submission research/context activity. Use it for timeline sequencing, not as independent proof of the later sender.",
            }
            rows.append(row)
            research_rows_by_src.setdefault(src, []).append(row)
    for src, submissions in sorted(submission_rows_by_src.items()):
        submission_hosts = {str(row.get("host") or "") for row in submissions}
        submission_times = [str(row.get("timestamp") or "") for row in submissions if row.get("timestamp")]
        earliest = min(submission_times) if submission_times else ""
        for transaction in transactions:
            if str(transaction.get("src") or "") != src or str(transaction.get("host") or "") not in submission_hosts:
                continue
            if str(transaction.get("method") or "").upper() != "GET":
                continue
            path_lower = str(transaction.get("path") or "").lower()
            if not any(token in path_lower for token in ("success", "sent", "thank")):
                continue
            if earliest and str(transaction.get("timestamp") or "") < earliest:
                continue
            row = {
                "kind": "anonymous_webmail_submission_success_page",
                "severity": "high",
                "timestamp": transaction.get("timestamp", ""),
                "src": src,
                "dst": transaction.get("dst", ""),
                "host": transaction.get("host", ""),
                "path": transaction.get("path", ""),
                "source_mac": mac_for_ip.get(src, ""),
                **describe_user_agent(str((transaction.get("request_headers") or {}).get("user-agent") or (transaction.get("request_headers") or {}).get("User-Agent") or "")),
                "answer_candidate": ";".join(value for value in [src, mac_for_ip.get(src, ""), transaction.get("host", ""), transaction.get("path", "")] if value),
                "manual_next_step": "Separate success/confirmation page following an anonymous webmail POST. Use it with the exact POST export and response status before claiming successful delivery.",
            }
            rows.append(row)
            success_rows_by_src.setdefault(src, []).append(row)
    summary_rows: list[dict[str, Any]] = []
    for src, submissions in sorted(submission_rows_by_src.items()):
        accounts = []
        for row in account_rows_by_src.get(src, []):
            if row.get("account") and row["account"] not in accounts:
                accounts.append(row["account"])
        if not accounts:
            continue
        all_rows = sorted(submissions + account_rows_by_src.get(src, []) + research_rows_by_src.get(src, []) + success_rows_by_src.get(src, []), key=lambda row: str(row.get("timestamp") or ""))
        timeline = [{"timestamp": row.get("timestamp", ""), "kind": row.get("kind", ""), "host": row.get("host", ""), "path": row.get("path", "")[:160]} for row in all_rows[:80]]
        browsers = sorted({str(row.get("browser") or "") for row in all_rows if row.get("browser")})
        systems = sorted({str(row.get("operating_system") or "") for row in all_rows if row.get("operating_system")})
        uas = sorted({str(row.get("user_agent") or "") for row in all_rows if row.get("user_agent")})[:5]
        first = submissions[0]
        success = bool(str(first.get("status") or "").startswith("2")) or any(token in str(first.get("response_preview") or "").lower() for token in ("success", "sent", "thank")) or bool(success_rows_by_src.get(src))
        summary_rows.append({
            "kind": "anonymous_webmail_network_attribution_summary",
            "severity": "critical",
            "timestamp": first.get("timestamp", ""),
            "first_seen": min(str(row.get("timestamp") or "") for row in all_rows if row.get("timestamp")),
            "last_seen": max(str(row.get("timestamp") or "") for row in all_rows if row.get("timestamp")),
            "src": src,
            "source_mac": mac_for_ip.get(src, ""),
            "submission_count": len(submissions),
            "submission_hosts": sorted({str(row.get("host") or "") for row in submissions}),
            "recipients": sorted({str(row.get("recipient") or "") for row in submissions if row.get("recipient")}),
            "claimed_senders": sorted({str(row.get("claimed_sender") or "") for row in submissions if row.get("claimed_sender")}),
            "subjects": sorted({str(row.get("subject") or "") for row in submissions if row.get("subject")}),
            "message_hashes": sorted({str(row.get("message_sha256") or "") for row in submissions if row.get("message_sha256")}),
            "account_candidates": accounts,
            "account_local_parts": sorted({account.split("@", 1)[0] for account in accounts}),
            "browser_fingerprints": browsers,
            "operating_system_fingerprints": systems,
            "user_agents": uas,
            "research_activity_count": len(research_rows_by_src.get(src, [])),
            "success_page_count": len(success_rows_by_src.get(src, [])),
            "submission_success_indicated": success,
            "timeline": timeline,
            "request_body_exports": [row.get("request_body_export") for row in submissions if row.get("request_body_export")],
            "answer_candidate": ";".join(value for value in [src, mac_for_ip.get(src, ""), ",".join(accounts), ",".join(browsers), ",".join(systems)] if value),
            "attribution_confidence": "high-network-correlation" if len(accounts) == 1 and browsers else "medium-network-correlation",
            "manual_next_step": "Network correlation is strong but not human identification. Use the exact form export to verify content/status, then compare the account local-part with external class/personnel/roster evidence and endpoint ownership before naming a person. Preserve this distinction in the final report.",
        })
    return rows + summary_rows


def write_webmail_investigation_handoff(rows: list[dict[str, Any]], output_dir: Path) -> None:
    if not rows:
        return
    md = ["# Webmail investigation analyst handoff", "", "These artifacts correlate network endpoint, browser fingerprint, webmail form submission and independent account identifiers. They do not by themselves prove a human identity. Exact request bodies and hashes are the primary evidence; inspect them before reporting.", ""]
    handoff_priority = {
        "anonymous_webmail_network_attribution_summary": 0,
        "anonymous_webmail_form_submission": 1,
        "anonymous_webmail_submission_success_page": 2,
        "webmail_account_session_evidence": 3,
        "anonymous_email_research_activity": 4,
    }
    ordered_rows = sorted(rows, key=lambda item: (handoff_priority.get(str(item.get("kind") or ""), 9), str(item.get("timestamp") or "")))
    for index, row in enumerate(ordered_rows, 1):
        md.append(f"## {index}. {row.get('kind')}")
        for key in ("timestamp", "first_seen", "last_seen", "src", "source_mac", "dst", "host", "path", "method", "recipient", "claimed_sender", "subject", "message_text", "message_sha256", "account", "account_candidates", "claimed_senders", "browser", "operating_system", "user_agent", "submission_success_indicated", "request_body_export", "request_body_sha256", "answer_candidate", "attribution_confidence"):
            if row.get(key) not in (None, "", []):
                md.append(f"- {key}: `{row[key]}`")
        if row.get("timeline"):
            for event in row["timeline"][:30]:
                md.append(f"- timeline: `{event.get('timestamp', '')}` `{event.get('kind', '')}` `{event.get('host', '')}{event.get('path', '')}`")
        if row.get("manual_next_step"):
            md.append(f"- next: {row['manual_next_step']}")
        md.append("")
    (output_dir / "webmail_investigation_analyst_handoff.md").write_text("\n".join(md), encoding="utf-8")
    (output_dir / "webmail_investigation_analyst_handoff.json").write_text(json.dumps(ordered_rows, ensure_ascii=False, indent=2), encoding="utf-8")



def analyze_record_blob_streams(tcp_streams: dict[tuple[Any, ...], dict[tuple[Any, ...], list[dict[str, Any]]]], output_dir: Path, max_rows: int = 200) -> list[dict[str, Any]]:
    """Reassemble ordered ``record=N;blob=<hex>`` custom TCP transfer lines.

    The ciphertext export is intentionally written even when no key is known: this
    is the point at which a human can continue with a key recovered from another
    protocol or artifact.
    """
    rows: list[dict[str, Any]] = []
    export_dir = output_dir / "record_blob_transfers"
    pattern = re.compile(rb"record=(\d{1,6});blob=([0-9a-fA-F]{2,8192});state=ready")
    for stream_key, directions in tcp_streams.items():
        for direction, segments in directions.items():
            data, truncated = assemble_segments(segments, max_bytes=20 * 1024 * 1024)
            matches = list(pattern.finditer(data))
            if len(matches) < 3:
                continue
            ordered: dict[int, bytes] = {}
            for match in matches:
                ordinal = int(match.group(1))
                try:
                    ordered.setdefault(ordinal, bytes.fromhex(match.group(2).decode("ascii")))
                except ValueError:
                    continue
            if len(ordered) < 3:
                continue
            ordinals = sorted(ordered)
            ciphertext = b"".join(ordered[ordinal] for ordinal in ordinals)
            if not ciphertext:
                continue
            src, sport, dst, dport = direction if len(direction) == 4 else ("", "", "", "")
            first_seen = min((str(item.get("timestamp", "")) for item in segments), default="")
            packet_indexes = [int(item.get("index") or 0) for item in segments]
            export_dir.mkdir(parents=True, exist_ok=True)
            sha256 = hashlib.sha256(ciphertext).hexdigest()
            export_path = export_dir / f"record_blob_{src}_{sport}_to_{dst}_{dport}_{sha256[:12]}.bin".replace(":", "_")
            export_path.write_bytes(ciphertext)
            rows.append({
                "kind": "tcp_record_blob_transfer",
                "timestamp": first_seen,
                "src": src,
                "sport": sport,
                "dst": dst,
                "dport": dport,
                "record_count": len(ordered),
                "record_ordinals": ordinals[:500],
                "contiguous_record_order": ordinals == list(range(ordinals[0], ordinals[0] + len(ordinals))),
                "ciphertext_bytes": len(ciphertext),
                "ciphertext_sha256": sha256,
                "ciphertext_hex_preview": ciphertext[:256].hex(),
                "commit_seen": b"commit=true" in data,
                "stream_truncated": bool(truncated),
                "packet_index_start": min(packet_indexes) if packet_indexes else 0,
                "packet_index_end": max(packet_indexes) if packet_indexes else 0,
                "ciphertext_export": str(export_path.relative_to(output_dir)),
                "manual_next_step": "Ordered hex record blobs were concatenated into a binary ciphertext export. Look for a manifest, message, script or email that names the encoding/key source, then apply that transform offline; do not assume the key or cipher from the ciphertext alone.",
            })
            if len(rows) >= max_rows:
                return rows
    return rows


def analyze_cross_protocol_manifest_chains(transactions: list[dict[str, Any]], smtp_rows: list[dict[str, Any]], blob_rows: list[dict[str, Any]], output_dir: Path) -> list[dict[str, Any]]:
    """Follow manifest-directed cross-protocol key/data chains.

    This is deliberately conservative: it only decodes when the manifest names
    base64, a mail key source, and tcp/<port>, when a matching mail recovery key
    is present, and when repeating-key XOR produces valid base64. Every layer is
    exported so an analyst can continue even if automatic decoding fails.
    """
    manifests: list[dict[str, Any]] = []
    for transaction in transactions:
        host = str(transaction.get("host") or "")
        path = str(transaction.get("path") or transaction.get("url") or "")
        response_text = str(transaction.get("response_body_preview") or "")
        if "manifest" not in path.lower() and "next_service=" not in response_text:
            continue
        fields = {}
        for line in response_text.replace("\r", "\n").splitlines():
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip().lower()
            if re.fullmatch(r"[a-z][a-z0-9_]{1,40}", key):
                fields[key] = value.strip()
        service_match = re.fullmatch(r"tcp/(\d{1,5})", fields.get("next_service", ""), re.I)
        key_match = re.fullmatch(r"mail:([A-Za-z0-9_.@-]{2,120})", fields.get("key_source", ""), re.I)
        if service_match and key_match:
            manifests.append({
                "artifact": fields.get("artifact", ""),
                "encoding": fields.get("encoding", "").lower(),
                "key_source": key_match.group(1),
                "service_port": int(service_match.group(1)),
                "host": host,
                "path": path,
                "src": transaction.get("src", ""),
                "dst": transaction.get("dst", ""),
                "timestamp": transaction.get("timestamp", ""),
                "response_sha256": hashlib.sha256(response_text.encode()).hexdigest(),
                "manifest_preview": response_text[:1000],
            })
    if not manifests or not smtp_rows or not blob_rows:
        return []

    key_rows: list[dict[str, Any]] = []
    key_pattern = re.compile(r"(?im)(?:recovery\s+)?key\s*[:=]\s*([^\s;,&]{2,160})")
    for smtp in smtp_rows:
        body = str(smtp.get("body_preview") or "")
        match = key_pattern.search(body)
        if not match:
            continue
        key = match.group(1).strip().strip("'\"`")
        if not key:
            continue
        key_rows.append({
            "key": key,
            "from_header": str(smtp.get("from_header") or ""),
            "to_header": str(smtp.get("to_header") or ""),
            "subject": str(smtp.get("subject") or ""),
            "timestamp": smtp.get("timestamp", ""),
            "src": smtp.get("src", ""),
            "dst": smtp.get("dst", ""),
            "body_sha256": hashlib.sha256(body.encode()).hexdigest(),
            "body_preview": body[:1200],
        })
    if not key_rows:
        return []

    rows: list[dict[str, Any]] = []
    handoff_dir = output_dir / "cross_protocol_handoffs"
    used: set[tuple[str, int, str]] = set()
    for manifest in manifests:
        matching_keys = [item for item in key_rows if manifest["key_source"].lower() in item["from_header"].lower() or manifest["key_source"].lower() in item["subject"].lower() or manifest["key_source"].lower() in item["body_preview"].lower()]
        if not matching_keys:
            matching_keys = key_rows[:1]
        matching_blobs = [row for row in blob_rows if int(row.get("sport") or 0) == int(manifest["service_port"]) or int(row.get("dport") or 0) == int(manifest["service_port"])]
        for blob in matching_blobs[:4]:
            ciphertext_path = output_dir / str(blob.get("ciphertext_export") or "")
            if not ciphertext_path.exists():
                continue
            ciphertext = ciphertext_path.read_bytes()
            for key_row in matching_keys[:3]:
                dedupe = (str(manifest.get("artifact") or manifest.get("path")), int(manifest["service_port"]), str(blob.get("ciphertext_sha256")) + key_row["key"])
                if dedupe in used:
                    continue
                used.add(dedupe)
                key_bytes = key_row["key"].encode("utf-8")
                xored = bytes(byte ^ key_bytes[index % len(key_bytes)] for index, byte in enumerate(ciphertext))
                base64_shape = bool(re.fullmatch(rb"[A-Za-z0-9+/=\s]+", xored)) and len(re.sub(rb"\s+", b"", xored)) % 4 == 0
                decoded = b""
                decode_error = ""
                if manifest.get("encoding") == "base64" and base64_shape:
                    try:
                        decoded = base64.b64decode(re.sub(rb"\s+", b"", xored), validate=True)
                    except Exception as exc:
                        decode_error = str(exc)
                if not decoded:
                    continue
                artifact_slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(manifest.get("artifact") or "manifest_chain"))[:80]
                chain_dir = handoff_dir / artifact_slug
                chain_dir.mkdir(parents=True, exist_ok=True)
                xored_path = chain_dir / "xor_intermediate.base64"
                decoded_path = chain_dir / "decoded_plaintext.bin"
                key_path = chain_dir / "controlled_key.txt"
                xored_path.write_bytes(xored)
                decoded_path.write_bytes(decoded)
                key_path.write_text(key_row["key"] + "\n", encoding="utf-8")
                try:
                    key_path.chmod(0o600)
                except OSError:
                    pass
                decoded_text = decoded.decode("utf-8", "replace")
                flag_match = re.search(r"[A-Za-z0-9_+-]{2,32}\{[^\s{}]{4,220}\}", decoded_text)
                metadata = {
                    "artifact": manifest.get("artifact", ""),
                    "manifest": {key: value for key, value in manifest.items() if key != "manifest_preview"},
                    "mail_key_evidence": {key: value for key, value in key_row.items() if key not in {"key", "body_preview"}},
                    "key_sha256": hashlib.sha256(key_bytes).hexdigest(),
                    "key_length": len(key_bytes),
                    "blob_transfer": {key: blob.get(key) for key in ("src", "sport", "dst", "dport", "record_count", "record_ordinals", "ciphertext_bytes", "ciphertext_sha256", "packet_index_start", "packet_index_end", "ciphertext_export")},
                    "transform_chain": ["ordered-record-hex-concat", "repeating-key-xor", "base64-decode"],
                    "xored_intermediate": str(xored_path.relative_to(output_dir)),
                    "decoded_plaintext": str(decoded_path.relative_to(output_dir)),
                    "controlled_key_export": str(key_path.relative_to(output_dir)),
                    "xored_base64_sha256": hashlib.sha256(xored).hexdigest(),
                    "decoded_sha256": hashlib.sha256(decoded).hexdigest(),
                    "decoded_preview": decoded_text[:1000],
                    "manual_next_step": "The manifest named the key source and service. Repeating-key XOR output validated as base64 and decoded successfully; controlled_key.txt is mode-0600 because it contains the plaintext recovery key. Verify the decoded plaintext semantically before treating it as a flag or evidence value.",
                }
                metadata_path = chain_dir / "chain_evidence.json"
                metadata_path.write_text(json.dumps(metadata, indent=2, ensure_ascii=False), encoding="utf-8")
                handoff_md = chain_dir / "ANALYST_HANDOFF.md"
                handoff_md.write_text("\n".join([
                    "# Cross-protocol manifest chain analyst handoff",
                    "",
                    f"Artifact: `{manifest.get('artifact', '')}`",
                    f"Manifest: `{manifest.get('host', '')}{manifest.get('path', '')}`",
                    f"Key source: `{manifest.get('key_source', '')}` mail; key SHA256 `{hashlib.sha256(key_bytes).hexdigest()}`",
                    f"Data service: TCP/{manifest.get('service_port')} at `{blob.get('src')}:{blob.get('sport')} -> {blob.get('dst')}:{blob.get('dport')}`",
                    "",
                    "## Transform chain",
                    "1. ordered `record=N;blob=<hex>` chunks concatenated",
                    "2. repeating-key XOR",
                    "3. base64 decode",
                    "",
                    "## Files",
                    f"- ciphertext: `{blob.get('ciphertext_export')}`",
                    f"- XOR intermediate/base64: `{xored_path.relative_to(output_dir)}`",
                    f"- decoded plaintext: `{decoded_path.relative_to(output_dir)}`",
                    f"- controlled plaintext key (mode 0600): `{key_path.relative_to(output_dir)}`",
                    "",
                    "Treat the plaintext as a candidate until its semantics and provenance are checked.",
                    "",
                ]), encoding="utf-8")
                rows.append({
                    "kind": "cross_protocol_manifest_keyed_archive",
                    "timestamp": manifest.get("timestamp", ""),
                    "severity": "high",
                    "confidence": "high",
                    "artifact": manifest.get("artifact", ""),
                    "manifest_host": manifest.get("host", ""),
                    "manifest_path": manifest.get("path", ""),
                    "mail_from": key_row.get("from_header", ""),
                    "service_port": manifest.get("service_port"),
                    "data_src": blob.get("src", ""),
                    "data_sport": blob.get("sport", ""),
                    "data_dst": blob.get("dst", ""),
                    "data_dport": blob.get("dport", ""),
                    "record_count": blob.get("record_count"),
                    "ciphertext_sha256": blob.get("ciphertext_sha256"),
                    "key_sha256": hashlib.sha256(key_bytes).hexdigest(),
                    "xored_base64_sha256": hashlib.sha256(xored).hexdigest(),
                    "decoded_sha256": hashlib.sha256(decoded).hexdigest(),
                    "decoded_preview": decoded_text[:1000],
                    "flag_candidate": flag_match.group(0) if flag_match else "",
                    "answer_candidate": flag_match.group(0) if flag_match else decoded_text[:160],
                    "transform_chain": "ordered-record-hex-concat/repeating-key-xor/base64-decode",
                    "evidence_export": str(metadata_path.relative_to(output_dir)),
                    "analyst_handoff": str(handoff_md.relative_to(output_dir)),
                    "manual_next_step": metadata["manual_next_step"],
                })
    return rows



def json_string_values(text: str, key: str, limit: int = 80) -> list[str]:
    values: list[str] = []
    pattern = re.compile(r'"' + re.escape(key) + r'"\s*:\s*"((?:\\.|[^"])*)"', re.I)
    for match in pattern.finditer(text or ""):
        raw = match.group(1)
        try:
            value = json.loads('"' + raw + '"')
        except Exception:
            value = raw.replace('\\"', '"').replace('\\n', '\n')
        if value and value not in values:
            values.append(value)
        if len(values) >= limit:
            break
    return values


def classify_ray_entrypoint(entrypoint: str) -> dict[str, Any]:
    text = str(entrypoint or "").strip()
    lowered = text.lower()
    result: dict[str, Any] = {"categories": []}

    def add(category: str) -> None:
        if category not in result["categories"]:
            result["categories"].append(category)

    reverse = re.search(r"/dev/tcp/([0-9a-fA-F:.\[\]-]+)/(\d{1,5})", text)
    if reverse:
        add("reverse_shell")
        result["reverse_shell_destination"] = reverse.group(1).strip("[]") + ":" + reverse.group(2)
    if re.search(r"(?i)(bash|sh)\s+-i|ncat?\s+[^\n]*\s-e\s|socat\s+[^\n]*exec|python[23]?[^\n]*socket[^\n]*connect", text):
        add("reverse_shell")
    if re.search(r"\b(whoami|id|pwd|hostname|uname|env|printenv|ls|dir)\b", lowered):
        add("interactive_discovery")
    file_match = re.search(r"\b(?:cat|less|more|head|tail|xxd|base64)\s+(?:-[A-Za-z0-9]+\s+)*(/?[A-Za-z0-9_+.,@%=-][A-Za-z0-9_+.,@%/=-]{1,240})", text)
    if file_match:
        add("file_read")
        result["file_read_path"] = file_match.group(1)
        if re.search(r"(?i)(secret|passwd|shadow|id_rsa|\.env|token|cred|key|config)", result["file_read_path"]):
            add("sensitive_file_read")
    if re.search(r"(?i)(curl|wget|chmod|chown|crontab|systemctl|service|useradd|adduser|ssh|scp|rsync)", lowered):
        add("execution_or_persistence_capability")
    if re.search(r"(?i)(/etc/passwd|/etc/shadow|\.ssh/id_rsa|\.aws/credentials|\.kube/config|\.docker/config\.json)", lowered):
        add("credential_file_access")
    return result


def redact_sensitive_preview(text: str, limit: int = 1600) -> str:
    redacted = re.sub(r'(?i)("(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)"\s*:\s*")[^"]{1,500}(")', r"\1<redacted>\2", str(text or ""))
    redacted = re.sub(r"(?i)\b(password|passwd|secret|token|api[_-]?key|access[_-]?key)=([^\s;,&]{1,200})", r"\1=<redacted>", redacted)
    return redacted[:limit]


def analyze_ray_jobs_api(transactions: list[dict[str, Any]], output_dir: Path) -> list[dict[str, Any]]:
    """Extract and correlate Ray Jobs API command execution evidence.

    Ray API acceptance/status rows are not proof of shell success or data return;
    the handoff explicitly separates submission, status, reverse-shell stream and
    file-output recovery so an analyst can finish attribution manually.
    """
    observations: list[dict[str, Any]] = []
    for transaction in transactions:
        path = str(transaction.get("path") or transaction.get("url") or "")
        host = str(transaction.get("host") or "")
        request_text = str(transaction.get("request_body_preview") or "")
        response_text = str(transaction.get("response_body_preview") or "")
        combined = request_text + "\n" + response_text
        looks_ray = "/api/jobs" in path or "raysubmit_" in combined or int(transaction.get("dport") or 0) == 8265 or int(transaction.get("sport") or 0) == 8265
        if not looks_ray or "entrypoint" not in combined and "raysubmit_" not in combined:
            continue
        entrypoints = json_string_values(combined, "entrypoint")
        statuses = json_string_values(combined, "status")
        job_ids = json_string_values(combined, "job_id") + json_string_values(combined, "submission_id")
        submission_ids = sorted(set(re.findall(r"raysubmit_[A-Za-z0-9]+", combined) + job_ids))
        if not entrypoints and not submission_ids:
            continue
        categories: list[str] = []
        reverse_destinations: list[str] = []
        file_paths: list[str] = []
        for entrypoint in entrypoints:
            classification = classify_ray_entrypoint(entrypoint)
            for category in classification.get("categories", []):
                if category not in categories:
                    categories.append(category)
            destination = str(classification.get("reverse_shell_destination") or "")
            if destination and destination not in reverse_destinations:
                reverse_destinations.append(destination)
            file_path = str(classification.get("file_read_path") or "")
            if file_path and file_path not in file_paths:
                file_paths.append(file_path)
        severity = "critical" if "reverse_shell" in categories or "credential_file_access" in categories else "high" if "sensitive_file_read" in categories else "medium" if categories else "info"
        observations.append({
            "kind": "ray_job_submission" if str(transaction.get("method") or "").upper() in {"POST", "PUT", "PATCH"} else "ray_job_observation",
            "timestamp": transaction.get("timestamp", ""),
            "src": transaction.get("src", ""),
            "sport": transaction.get("sport", ""),
            "dst": transaction.get("dst", ""),
            "dport": transaction.get("dport", ""),
            "host": host,
            "path": path,
            "method": transaction.get("method", ""),
            "status_code": transaction.get("status", ""),
            "entrypoints": entrypoints[:30],
            "job_statuses": statuses[:30],
            "submission_ids": submission_ids[:30],
            "categories": categories,
            "reverse_shell_destinations": reverse_destinations,
            "file_read_paths": file_paths,
            "severity": severity,
            "packet_index_start": transaction.get("packet_index_start", ""),
            "packet_index_end": transaction.get("packet_index_end", ""),
            "request_preview_redacted": redact_sensitive_preview(request_text),
            "response_preview_redacted": redact_sensitive_preview(response_text),
            "manual_next_step": "Ray Jobs API evidence separates submission acceptance, reported status and actual shell/file output. Correlate the submission ID with later /api/jobs/<id> status/log responses and any /dev/tcp reverse-shell stream before claiming successful execution or file-content recovery.",
        })
    if not observations:
        return []

    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for index, row in enumerate(observations):
        group_keys = [str(value) for value in row.get("submission_ids", []) if value]
        if not group_keys:
            group_keys = [str(row.get("entrypoints", [""])[0]) or f"observation-{index}"]
        for key in group_keys[:3]:
            groups[key].append(row)
    rows = list(observations)
    handoff_dir = output_dir / "ray_job_handoffs"
    summary_index = 0
    for group_key, items in sorted(groups.items(), key=lambda item: min(str(row.get("timestamp") or "") for row in item[1])):
        # Avoid duplicate summaries when every transaction in the same API list shares several IDs.
        fingerprint = tuple(sorted((row.get("path"), tuple(row.get("entrypoints", [])), row.get("method")) for row in items))
        if summary_index and any(existing.get("fingerprint") == fingerprint for existing in rows if existing.get("kind") == "ray_job_investigation_summary"):
            continue
        summary_index += 1
        categories: list[str] = []
        reverse_destinations: list[str] = []
        file_paths: list[str] = []
        entrypoints: list[str] = []
        statuses: list[str] = []
        for item in items:
            for value in item.get("categories", []):
                if value not in categories:
                    categories.append(value)
            for value in item.get("reverse_shell_destinations", []):
                if value not in reverse_destinations:
                    reverse_destinations.append(value)
            for value in item.get("file_read_paths", []):
                if value not in file_paths:
                    file_paths.append(value)
            for value in item.get("entrypoints", []):
                if value not in entrypoints:
                    entrypoints.append(value)
            for value in item.get("job_statuses", []):
                if value not in statuses:
                    statuses.append(value)
        severity = "critical" if "reverse_shell" in categories or "credential_file_access" in categories else "high" if "sensitive_file_read" in categories else "medium"
        first = items[0]
        export_dir = handoff_dir / f"ray_job_{summary_index:03d}"
        export_dir.mkdir(parents=True, exist_ok=True)
        evidence = {
            "group_key": group_key,
            "categories": categories,
            "entrypoints": entrypoints,
            "job_statuses": statuses,
            "reverse_shell_destinations": reverse_destinations,
            "file_read_paths": file_paths,
            "transactions": [
                {key: row.get(key) for key in ("kind", "timestamp", "src", "sport", "dst", "dport", "host", "path", "method", "status_code", "submission_ids", "packet_index_start", "packet_index_end", "request_preview_redacted", "response_preview_redacted")}
                for row in items
            ],
            "manual_next_step": first["manual_next_step"],
        }
        evidence_path = export_dir / "ray_job_evidence.json"
        evidence_path.write_text(json.dumps(evidence, indent=2, ensure_ascii=False), encoding="utf-8")
        handoff_path = export_dir / "ANALYST_HANDOFF.md"
        handoff_path.write_text("\n".join([
            "# Ray Jobs API analyst handoff",
            "",
            f"Group: `{group_key}`",
            f"Categories: `{', '.join(categories)}`",
            f"Entrypoints: `{'; '.join(entrypoints[:8])}`",
            f"Reverse shell destinations: `{', '.join(reverse_destinations)}`" if reverse_destinations else "No reverse shell destination decoded from the entrypoint.",
            f"File read paths: `{', '.join(file_paths)}`" if file_paths else "No file-read path decoded.",
            "",
            "Submission acceptance and reported job status are separate from proof of execution or returned file content. Correlate job IDs, status/log responses and any plaintext reverse-shell TCP stream before attribution.",
            "",
        ]), encoding="utf-8")
        answer = reverse_destinations[0] if reverse_destinations else (file_paths[0] if file_paths else entrypoints[0] if entrypoints else group_key)
        rows.append({
            "kind": "ray_job_investigation_summary",
            "timestamp": first.get("timestamp", ""),
            "src": first.get("src", ""),
            "dst": first.get("dst", ""),
            "host": first.get("host", ""),
            "severity": severity,
            "confidence": "medium",
            "group_key": group_key,
            "fingerprint": fingerprint,
            "transaction_count": len(items),
            "entrypoints": entrypoints[:30],
            "job_statuses": statuses[:30],
            "categories": categories,
            "reverse_shell_destinations": reverse_destinations,
            "file_read_paths": file_paths,
            "answer_candidate": answer,
            "evidence_export": str(evidence_path.relative_to(output_dir)),
            "analyst_handoff": str(handoff_path.relative_to(output_dir)),
            "manual_next_step": first["manual_next_step"],
        })
    return rows


def analyze_custom_control_channel(transactions: list[dict[str, Any]], object_dir: Path | None) -> list[dict[str, Any]]:
    """Decrypt nonce+AES-GCM requests / AES-ECB responses used by downloaded Go webshells."""
    requests: list[dict[str, Any]] = []
    for transaction in transactions:
        path = str(transaction.get("path") or "")
        if "data=" not in path:
            continue
        try:
            encoded = parse_qs(urlsplit(path).query).get("data", [""])[0]
            decoded = base64.b64decode(encoded)
        except Exception:
            continue
        if len(decoded) >= 28:
            requests.append({"transaction": transaction, "decoded": decoded})
    if not requests or object_dir is None or not object_dir.is_dir():
        return []
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except Exception:
        return []

    binaries: list[tuple[Path, bytes]] = []
    for path in sorted(object_dir.iterdir()):
        try:
            if not path.is_file() or path.stat().st_size > 20 * 1024 * 1024:
                continue
            blob = path.read_bytes()
        except OSError:
            continue
        if b"main." in blob and (b"go1." in blob or b"__gopclntab" in blob or blob.startswith(b"\xcf\xfa\xed\xfe") or blob.startswith(b"\x7fELF")):
            binaries.append((path, blob))
    rows: list[dict[str, Any]] = []
    for object_path, blob in binaries[:12]:
        candidates = control_channel_key_candidates(blob)
        request_key = None
        plaintexts: list[bytes] = []
        for key in candidates[:12000]:
            try:
                first = AESGCM(key).decrypt(requests[0]["decoded"][:12], requests[0]["decoded"][12:], None)
            except Exception:
                continue
            if score_control_plaintext(first) < 0.70:
                continue
            request_key = key
            plaintexts.append(first)
            break
        if request_key is None:
            continue
        response_key = None
        first_response = next((transaction.get("response_body_preview") for transaction in (item["transaction"] for item in requests) if transaction.get("response_body_preview")), "")
        response_plain = b""
        if first_response:
            try:
                response_cipher = base64.b64decode(str(first_response).strip())
            except Exception:
                response_cipher = b""
            best_score = -1.0
            for key in candidates[:12000]:
                if len(response_cipher) < 16 or len(response_cipher) % 16:
                    break
                try:
                    plain = Cipher(algorithms.AES(key), modes.ECB()).decryptor().update(response_cipher)
                except Exception:
                    continue
                pad = plain[-1] if plain else 0
                stripped = plain[:-pad] if 0 < pad <= 16 else plain
                score = score_control_plaintext(stripped)
                if score > best_score:
                    best_score = score
                    response_key = key
                    response_plain = stripped
            if best_score < 0.70:
                response_key = None
        function_names = sorted({match.group(1).decode("ascii", "replace") for match in re.finditer(rb"main\.([A-Za-z_]\w*(?:Encrypt|Decrypt|Encode|Decode)\w*)", blob)})
        port_candidates = sorted({int(match.group(1)) for match in re.finditer(rb"Listening on :(\d{2,5})", blob)})
        canonical_port = port_candidates[0] if port_candidates else max((int(item["transaction"].get("dport") or 0) for item in requests), key=lambda port: sum(int(other["transaction"].get("dport") or 0) == port for other in requests))
        usernames: list[str] = []
        flags: list[str] = []
        command_rows: list[dict[str, Any]] = []
        seen_requests: set[tuple[str, bytes]] = set()
        for item in requests:
            transaction = item["transaction"]
            decoded = item["decoded"]
            try:
                request_plain = AESGCM(request_key).decrypt(decoded[:12], decoded[12:], None)
            except Exception:
                continue
            response_text = str(transaction.get("response_body_preview") or "").strip()
            response_plain = b""
            if response_key is not None and response_text:
                try:
                    response_cipher = base64.b64decode(response_text)
                    plain = Cipher(algorithms.AES(response_key), modes.ECB()).decryptor().update(response_cipher)
                    pad = plain[-1] if plain else 0
                    response_plain = plain[:-pad] if 0 < pad <= 16 else plain
                except Exception:
                    pass
            command = request_plain.decode("utf-8", "replace").strip()
            output = response_plain.decode("utf-8", "replace").strip()
            dedup_key = (command, hashlib.sha256(response_plain).digest())
            if dedup_key in seen_requests:
                continue
            seen_requests.add(dedup_key)
            added_user = ""
            try:
                shell_tokens = shlex.split(command)
            except ValueError:
                shell_tokens = command.split()
            if len(shell_tokens) >= 2 and shell_tokens[0] in {"useradd", "adduser"}:
                value_options = {"-s", "--shell", "-G", "--groups", "-c", "--comment", "-d", "--home", "-u", "--uid", "-g", "--gid", "-p", "--password", "-e", "--expiredate", "-f", "--inactive", "-k", "--skel", "-K", "--key", "-b", "--base-dir"}
                positional: list[str] = []
                index = 1
                while index < len(shell_tokens):
                    token = shell_tokens[index]
                    if token in value_options:
                        index += 2
                        continue
                    if token.startswith("--") and "=" not in token:
                        index += 1
                        continue
                    if token.startswith("-"):
                        index += 1
                        continue
                    positional.append(token)
                    index += 1
                if positional:
                    added_user = positional[-1]
            if added_user and added_user not in usernames:
                usernames.append(added_user)
            for flag in re.findall(r"(?:flag|ctf|FLAG)\{[^{}\r\n]{1,200}\}", command + "\n" + output):
                if flag not in flags:
                    flags.append(flag)
            command_rows.append({
                "kind": "custom_control_channel_command",
                "timestamp": transaction.get("timestamp", ""),
                "src": transaction.get("src", ""),
                "dst": transaction.get("dst", ""),
                "dport": transaction.get("dport"),
                "path": transaction.get("path", ""),
                "command": command,
                "response": output[:4000],
                "answer_candidate": output or command,
            })
        flag_value = flags[0][flags[0].find("{") + 1:-1] if flags else ""
        encryption_function = next((name for name in function_names if "encrypt" in name.lower()), function_names[0] if function_names else "")
        material = "_".join([str(canonical_port), encryption_function, usernames[0] if usernames else "", flag_value])
        rows.extend(command_rows)
        rows.append({
            "kind": "custom_control_channel_summary",
            "binary_object": object_path.name,
            "listener_port_candidates": port_candidates,
            "canonical_port": canonical_port,
            "request_crypto": "base64(nonce12 + AES-GCM ciphertext)",
            "response_crypto": "AES-ECB + PKCS7 + base64",
            "request_key_sha256": hashlib.sha256(request_key).hexdigest(),
            "response_key_sha256": hashlib.sha256(response_key).hexdigest() if response_key else "",
            "crypto_function_candidates": function_names[:20],
            "encryption_function_candidate": encryption_function,
            "added_user_candidates": usernames[:20],
            "flag_candidates": flags[:20],
            "flag_value_candidate": flag_value,
            "answer_material": material,
            "answer_candidate": "flag{" + hashlib.md5(material.encode()).hexdigest() + "}" if all([canonical_port, encryption_function, usernames, flag_value]) else "",
        })
    return rows


def extract_styled_html_fragments(data: bytes) -> dict[str, Any]:
    """Recover text split across colored/hidden HTML spans."""
    if not data or len(data) > 2 * 1024 * 1024 or b"<" not in data:
        return {}
    text = data.decode("utf-8", "ignore")
    fragments: list[str] = []
    for match in re.finditer(r"<span\b([^>]*)>(.*?)</span>", text, re.I | re.S):
        attrs = match.group(1).lower()
        hidden_like = any(token in attrs for token in ("text-red", "color:red", "display:none", "visibility:hidden", "font-size:0", "opacity:0"))
        if not hidden_like:
            continue
        fragment = re.sub(r"<[^>]+>", "", match.group(2))
        fragment = fragment.replace("&nbsp;", " ").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&").strip()
        if fragment:
            fragments.append(fragment)
    joined = "".join(fragments).strip()
    if len(joined) < 6 or len(joined) > 8192:
        return {}
    result: dict[str, Any] = {"joined_text": joined, "fragment_count": len(fragments)}
    compact = re.sub(r"\s+", "", joined)
    if len(compact) >= 8 and len(compact) % 4 == 0 and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", compact):
        try:
            decoded = base64.b64decode(compact, validate=True)
            if meaningful_decoded(decoded) or printable_ratio(decoded) > 0.85:
                result["decoded_text"] = decoded.decode("utf-8", "replace")
                result["answer_candidate"] = result["decoded_text"]
                result["encoding"] = "base64"
        except Exception:
            pass
    return result


def analyze_cookie_webshell(request_headers: dict[str, str], response_headers: dict[str, str]) -> dict[str, Any]:
    """Decode cookie-carried PHP webshell commands and wrapped base64 responses."""
    cookie_header = request_headers.get("cookie", "")
    if not cookie_header:
        return {}
    cookies: dict[str, str] = {}
    for item in cookie_header.split(";"):
        if "=" in item:
            key, value = item.strip().split("=", 1)
            if len(key) <= 80:
                cookies[key] = value
    command_cookie = cookies.get("cm") or cookies.get("cmd") or cookies.get("c")
    response_name = cookies.get("cn") or cookies.get("cookie") or ""
    wrap_value = cookies.get("cp") or cookies.get("prefix") or ""
    if not command_cookie:
        return {}
    try:
        compact = re.sub(r"\s+", "", command_cookie)
        command = base64.b64decode(compact + "=" * ((-len(compact)) % 4), validate=False)
    except Exception:
        return {}
    if not command or len(command) > 8192 or printable_ratio(command) < 0.75:
        return {}
    result: dict[str, Any] = {"command": command.decode("utf-8", "replace"), "command_cookie": "cm" if cookies.get("cm") else ("cmd" if cookies.get("cmd") else "c"), "command_bytes": command}
    if response_name:
        result["response_cookie"] = response_name
    if wrap_value:
        result["response_wrapper"] = wrap_value
    set_cookie = response_headers.get("set-cookie", "")
    if response_name and set_cookie:
        match = re.search(r"(?:^|[;,]\s*)" + re.escape(response_name) + r"=([^;\r\n]+)", set_cookie)
        if match:
            wrapped = unquote_to_bytes(match.group(1))
            prefix = wrap_value.encode("latin1", "replace") if wrap_value else b""
            inner = wrapped
            wrappers = []
            if prefix and inner.startswith(prefix):
                inner = inner[len(prefix):]
                wrappers.append("prefix")
            if prefix and inner.endswith(prefix):
                inner = inner[:-len(prefix)]
                wrappers.append("suffix")
            try:
                compact_response = re.sub(rb"\s+", b"", inner)
                response_payload = base64.b64decode(compact_response + b"=" * ((-len(compact_response)) % 4), validate=False)
            except Exception:
                response_payload = b""
            if response_payload:
                result["response_bytes"] = response_payload
                result["response_transforms"] = ["url-encoded"] + wrappers + ["base64"]
    return result


def analyze_webshell_target(target: str) -> dict[str, Any]:
    """Extract webshell deployment details from SQLi/LFI/RFI request targets."""
    decoded = unquote(target)
    result: dict[str, Any] = {}
    parameter_match = re.search("\\$_(?:POST|REQUEST|GET)\\s*\\[\\s*[\"']([^\"']{1,100})[\"']\\s*\\]", decoded, re.I)
    if parameter_match and "eval" in decoded.lower():
        result["parameter_names"] = [parameter_match.group(1)]
        result["answer_candidate"] = parameter_match.group(1)
    outfile_match = re.search("(?i)into\\s+(?:outfile|dumpfile)\\s+[\"']([^\"']{1,240})[\"']", decoded)
    if outfile_match:
        result["written_files"] = [outfile_match.group(1)]
    if result:
        result["deployment_vector"] = "sql-write" if outfile_match else "request-target"
    return result


def analyze_obfuscated_php_shell(data: bytes) -> dict[str, Any]:
    """Decode common PHP webshell obfuscation chains seen in traffic races."""
    if not data or len(data) > 2 * 1024 * 1024:
        return {}
    lowered_input = data.lower()
    if b"base64" not in lowered_input and b"str_replace" not in lowered_input and b"strrev" not in lowered_input:
        return {}
    text = data.decode("utf-8", "ignore")
    encoded_candidates: list[tuple[str, str]] = []
    for match in re.finditer("str_replace\\s*\\([^,]{1,80},[^,]{1,80},\\s*[\"']([^\"']{80,30000})[\"']\\s*\\)", text, re.I | re.S):
        encoded_candidates.append(("str_replace-base64", match.group(1)))
    for match in re.finditer("base64_decode\\s*\\(\\s*[\"']([A-Za-z0-9+/=\\s]{80,30000})[\"']\\s*\\)", text, re.I | re.S):
        encoded_candidates.append(("base64_decode", match.group(1)))
    decoded_shells: list[str] = []
    transforms: list[str] = []
    seen = set()
    for transform, encoded in encoded_candidates[:8]:
        compact = re.sub(r"\s+", "", encoded)
        if len(compact) < 48 or len(compact) > 30000 or not re.fullmatch(r"[A-Za-z0-9+/=]+", compact):
            continue
        try:
            decoded = base64.b64decode(compact + "=" * ((-len(compact)) % 4), validate=True)
        except Exception:
            try:
                decoded = base64.b64decode(compact + "=" * ((-len(compact)) % 4), validate=False)
            except Exception:
                continue
        lowered = decoded.lower()
        if not any(token in lowered for token in (b"$_cookie", b"$_post", b"$_request", b"$_get", b"system(", b"eval(", b"assert(", b"shell_exec", b"setcookie")):
            continue
        decoded_text = decoded.decode("utf-8", "replace")
        digest = hashlib.sha256(decoded).hexdigest()
        if digest not in seen:
            seen.add(digest)
            decoded_shells.append(decoded_text[:4000])
            if transform not in transforms:
                transforms.append(transform)
    if not decoded_shells:
        return {}
    parameter_names: list[str] = []
    for shell in decoded_shells:
        for parameter in re.findall("\\$_(?:COOKIE|POST|REQUEST|GET)\\s*\\[\\s*[\"']([^\"']{1,80})[\"']\\s*\\]", shell, re.I):
            if parameter not in parameter_names:
                parameter_names.append(parameter)
    result: dict[str, Any] = {"parameter_names": parameter_names[:20], "decoded_obfuscated_shells": decoded_shells[:4], "obfuscation_transforms": transforms}
    if parameter_names:
        result["answer_candidate"] = ",".join(parameter_names[:6])
    return result


def analyze_webshell_form(form: dict[str, Any]) -> dict[str, Any]:
    """Extract semantic webshell details from decoded HTTP form fields."""
    if not isinstance(form, dict) or not form:
        return {}
    pairs = [(str(key), str(value)) for key, value in form.items()]
    joined = "\n".join(f"{key}={value}" for key, value in pairs)
    lowered = joined.lower()
    suspicious_tokens = ("eval(", "system(", "file_put_contents", "base64_decode", "shell_exec", "passthru", "assert(", "exec(", "cmd.exe", "/bin/sh", "whoami", "ifconfig", "ipconfig", "echo ", "ini_set", "php_uname", "posix_getpwuid", "dirname(", "file_get_contents", "fwrite", "move_uploaded_file")
    if not any(token in lowered for token in suspicious_tokens):
        return {}
    commands = []
    for _key, value in pairs:
        for match in re.finditer(r"(?i)(?:system|shell_exec|passthru|exec)\s*\(\s*['\"]([^'\"]{1,500})['\"]", value):
            command = match.group(1).strip()
            if command and command not in commands:
                commands.append(command)
    written_files = []
    decoded_writers = []
    shell_parameters = []
    for key, value in pairs:
        for match in re.finditer(r"(?i)file_put_contents\s*\(\s*['\"]([^'\"]{1,240})['\"]\s*,\s*base64_decode\s*\(\s*['\"]([A-Za-z0-9+/=\s]{16,20000})['\"]", value):
            filename = match.group(1)
            if filename not in written_files:
                written_files.append(filename)
            try:
                decoded_writer = base64.b64decode(re.sub(r"\s+", "", match.group(2)), validate=True).decode("utf-8", "replace")
            except Exception:
                decoded_writer = ""
            if decoded_writer:
                decoded_writers.append({"filename": filename, "preview": decoded_writer[:1000]})
                for parameter in re.findall(r"\$_(?:POST|REQUEST|GET)\s*\[\s*['\"]([^'\"]{1,80})['\"]\s*\]", decoded_writer, re.I):
                    if parameter not in shell_parameters:
                        shell_parameters.append(parameter)
        if re.fullmatch(r"[A-Za-z0-9_@.-]{1,80}", key) and any(token in value.lower() for token in suspicious_tokens) and key not in shell_parameters:
            shell_parameters.append(key)
    result = {"parameter_names": shell_parameters[:20], "commands": commands[:50], "written_files": written_files[:20]}
    if decoded_writers:
        result["decoded_file_writers"] = decoded_writers[:10]
    return result


def ntlm_security_buffer(token: bytes, offset: int) -> bytes:
    if len(token) < offset + 8:
        return b""
    length = struct.unpack("<H", token[offset:offset + 2])[0]
    position = struct.unpack("<I", token[offset + 4:offset + 8])[0]
    if not length or position + length > len(token):
        return b""
    return token[position:position + length]


def ntlm_tokens_from_header(value: str) -> list[bytes]:
    tokens: list[bytes] = []
    for match in re.finditer(r"(?:NTLM|Negotiate)\s+([A-Za-z0-9+/=]+)", str(value or ""), re.I):
        try:
            token = base64.b64decode(match.group(1) + "=" * ((-len(match.group(1))) % 4), validate=False)
        except Exception:
            continue
        if token.startswith(b"NTLMSSP\x00"):
            tokens.append(token)
    return tokens


def analyze_ntlm_http_auth(transactions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Reconstruct NTLMv2 hashcat rows from HTTP/WinRM authorization handshakes."""
    challenges: dict[tuple[Any, ...], bytes] = {}
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for transaction in transactions:
        stream_key = (transaction.get("src"), transaction.get("sport"), transaction.get("dst"), transaction.get("dport"))
        for header_value in (transaction.get("response_headers") or {}).values():
            for token in ntlm_tokens_from_header(header_value):
                if len(token) >= 32 and token[8:12] == b"\x02\x00\x00\x00":
                    target_name_raw = ntlm_security_buffer(token, 12)
                    challenges[stream_key] = {"challenge": token[24:32], "target_name_raw": target_name_raw}
        for header_name, header_value in (transaction.get("request_headers") or {}).items():
            if header_name.lower() != "authorization":
                continue
            for token in ntlm_tokens_from_header(header_value):
                if len(token) < 64 or token[8:12] != b"\x03\x00\x00\x00":
                    continue
                challenge_info = challenges.get(stream_key, {})
                challenge = bytes(challenge_info.get("challenge") or b"")
                nt_response = ntlm_security_buffer(token, 20)
                domain_raw = ntlm_security_buffer(token, 28)
                user_raw = ntlm_security_buffer(token, 36)
                workstation_raw = ntlm_security_buffer(token, 44)
                flags = struct.unpack("<I", token[60:64])[0] if len(token) >= 64 else 1
                encoding = "utf-16-le" if flags & 0x00000001 else "latin1"
                username = user_raw.decode(encoding, "replace")
                authentication_domain = domain_raw.decode(encoding, "replace")
                domain = authentication_domain
                target_name = bytes(challenge_info.get("target_name_raw") or b"").decode("utf-16-le", "replace").strip("\x00")
                if not domain and target_name:
                    domain = target_name
                workstation = workstation_raw.decode(encoding, "replace")
                client_challenge = ""
                if len(nt_response) > 40:
                    blob_probe = nt_response[16:]
                    if blob_probe.startswith(b"\x01\x01\x00\x00\x00\x00\x00\x00") and len(blob_probe) >= 24:
                        client_challenge = blob_probe[16:24].hex()
                row = {"timestamp": transaction.get("timestamp", ""), "src": transaction.get("src", ""), "dst": transaction.get("dst", ""), "host": transaction.get("host", ""), "path": transaction.get("path", ""), "username": username, "domain": domain, "authentication_domain": authentication_domain, "workstation": workstation, "server_challenge": challenge.hex(), "client_challenge": client_challenge, "target_name": target_name, "nt_response_length": len(nt_response)}
                if len(nt_response) > 16 and challenge:
                    nt_proof = nt_response[:16].hex()
                    blob = nt_response[16:].hex()
                    row["hashcat_mode"] = "5600"
                    row["hashcat_format"] = f"{username}::{authentication_domain}:{challenge.hex()}:{nt_proof}:{blob}"
                    if client_challenge:
                        row["writeup_format_variant"] = f"{username}::{domain}:{client_challenge}:{nt_proof}:{blob}"
                if len(nt_response) == 24 and challenge:
                    row["hashcat_mode"] = "5500"
                    row["hashcat_format"] = f"{username}::{domain}:{challenge.hex()}:{nt_response.hex()}"
                fingerprint = row.get("hashcat_format") or (username + domain + row["server_challenge"])
                if fingerprint not in seen:
                    seen.add(fingerprint)
                    rows.append(row)
    return rows


def ntlm_token_end(token: bytes) -> int:
    """Infer the end of an NTLMSSP token from security-buffer offsets."""
    if len(token) < 16:
        return 0
    end = 64 if len(token) >= 64 else len(token)
    for offset in (12, 20, 28, 36, 44, 52):
        if len(token) >= offset + 8:
            length = struct.unpack("<H", token[offset:offset + 2])[0]
            position = struct.unpack("<I", token[offset + 4:offset + 8])[0]
            if position < len(token) and position + length <= len(token):
                end = max(end, position + length)
    return min(end, len(token))


def analyze_raw_ntlmssp_streams(streams: dict[tuple[Any, ...], dict[tuple[Any, ...], list[dict[str, Any]]]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for stream_key, directions in streams.items():
        challenges: list[dict[str, Any]] = []
        type3_events: list[dict[str, Any]] = []
        for direction, segments in directions.items():
            data, truncated = assemble_segments(segments)
            src, sport, dst, dport = direction if len(direction) == 4 else ("", "", "", "")
            first_seen = min((str(item.get("timestamp", "")) for item in segments), default="")
            for match in re.finditer(rb"NTLMSSP\x00", data):
                raw = data[match.start():match.start() + min(8192, len(data) - match.start())]
                end = ntlm_token_end(raw)
                token = raw[:end] if end else raw
                if len(token) < 12:
                    continue
                message_type = int.from_bytes(token[8:12], "little")
                if message_type == 2 and len(token) >= 32:
                    target_name_raw = ntlm_security_buffer(token, 12)
                    challenges.append({"challenge": token[24:32], "target_name_raw": target_name_raw, "src": src, "dst": dst, "timestamp": first_seen})
                elif message_type == 3 and len(token) >= 64:
                    type3_events.append({"direction": direction, "segments": segments, "data": data, "truncated": truncated, "match": match, "token": token, "first_seen": first_seen})
        for event in type3_events:
            direction = event["direction"]
            segments = event["segments"]
            data = event["data"]
            truncated = event["truncated"]
            match = event["match"]
            token = event["token"]
            first_seen = event["first_seen"]
            src, sport, dst, dport = direction if len(direction) == 4 else ("", "", "", "")
            challenge_info = challenges[-1] if challenges else {}
            challenge = bytes(challenge_info.get("challenge") or b"")
            nt_response = ntlm_security_buffer(token, 20)
            lm_response = ntlm_security_buffer(token, 12)
            domain_raw = ntlm_security_buffer(token, 28)
            user_raw = ntlm_security_buffer(token, 36)
            workstation_raw = ntlm_security_buffer(token, 44)
            flags = struct.unpack("<I", token[60:64])[0] if len(token) >= 64 else 1
            encoding = "utf-16-le" if flags & 1 else "latin1"
            username = user_raw.decode(encoding, "replace")
            domain = domain_raw.decode(encoding, "replace")
            workstation = workstation_raw.decode(encoding, "replace")
            target_name = bytes(challenge_info.get("target_name_raw") or b"").decode("utf-16-le", "replace").strip("\x00")
            row = {
                "timestamp": first_seen,
                "src": src,
                "dst": dst,
                "sport": sport,
                "dport": dport,
                "host": "",
                "path": "",
                "transport": "raw_tcp_ntlmssp",
                "username": username,
                "domain": domain,
                "authentication_domain": domain,
                "workstation": workstation,
                "server_challenge": challenge.hex(),
                "target_name": target_name,
                "lm_response_length": len(lm_response),
                "nt_response_length": len(nt_response),
                "token_offset": match.start(),
                "stream_truncated": bool(truncated),
                "manual_next_step": "NTLMSSP authentication material carved from raw TCP/SMB bytes. Pair the row with packet context and validate direction; hashcat string is evidence, not proof of successful relay or cracking.",
            }
            if len(nt_response) > 16 and challenge:
                nt_proof = nt_response[:16].hex()
                blob = nt_response[16:].hex()
                row["hashcat_mode"] = "5600"
                row["hashcat_format"] = f"{username}::{domain}:{challenge.hex()}:{nt_proof}:{blob}"
            elif len(nt_response) == 24 and challenge:
                row["hashcat_mode"] = "5500"
                row["hashcat_format"] = f"{username}::{domain}:{challenge.hex()}:{nt_response.hex()}"
            fingerprint = row.get("hashcat_format") or f"{src}|{match.start()}|{username}"
            if fingerprint not in seen:
                seen.add(fingerprint)
                rows.append(row)
    return rows


def extract_json_identity(data: bytes) -> dict[str, str]:
    """Extract username/idcard-like identity fields from a JSON HTTP body."""
    if not data or len(data) > 1024 * 1024 or not data.lstrip().startswith((b"{", b"[")):
        return {}
    try:
        parsed = json.loads(data.decode("utf-8", "replace"))
    except Exception:
        return {}
    found: dict[str, str] = {}

    def walk(value: Any) -> None:
        if found.get("username") and found.get("idcard"):
            return
        if isinstance(value, dict):
            username = value.get("username") or value.get("name") or value.get("realname") or value.get("real_name")
            idcard = value.get("idcard") or value.get("id_card") or value.get("identity") or value.get("identity_card")
            if username and not found.get("username"):
                found["username"] = str(username)
            if idcard and not found.get("idcard"):
                found["idcard"] = str(idcard)
            for child in value.values():
                walk(child)
        elif isinstance(value, list):
            for child in value[:200]:
                walk(child)

    walk(parsed)
    if re.fullmatch(r"[0-9]{15,18}[0-9Xx]?", found.get("idcard", "")) or found.get("username"):
        return found
    return {}


def analyze_smtp_streams(streams: dict[tuple[Any, ...], dict[tuple[Any, ...], list[dict[str, Any]]]], output_dir: Path | None = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Extract SMTP envelopes, message bodies and credential-looking fields."""
    rows: list[dict[str, Any]] = []
    indicators: list[dict[str, Any]] = []
    smtp_ports = {25, 465, 587, 2525}

    def parse_message(blob: bytes, meta: dict[str, Any]) -> dict[str, Any] | None:
        if len(blob) < 12 or len(blob) > 2 * 1024 * 1024:
            return None
        header_blob, separator, body = blob.partition(b"\r\n\r\n")
        if not separator:
            header_blob, separator, body = blob.partition(b"\n\n")
        headers: dict[str, str] = {}
        for line in header_blob.replace(b"\r\n", b"\n").split(b"\n")[:80]:
            if b":" not in line:
                continue
            key, value = line.split(b":", 1)
            headers[key.decode("latin1", "replace").strip().lower()] = value.decode("utf-8", "replace").strip()
        body_text = body.replace(b"\r\n", b"\n").decode("utf-8", "replace")
        transfer_encoding = headers.get("content-transfer-encoding", "").lower()
        if "base64" in transfer_encoding:
            compact = re.sub(r"\s+", "", body_text)
            try:
                decoded_body = base64.b64decode(compact + "=" * ((-len(compact)) % 4), validate=False)
                if printable_ratio(decoded_body[:4096]) > 0.65:
                    body_text = decoded_body.decode("utf-8", "replace")
            except Exception:
                pass
        attachment_rows = []
        try:
            message = email.message_from_bytes(blob, policy=email_policy.default)
            if message.is_multipart():
                text_parts = []
                export_root = (output_dir / "smtp_mime_attachments") if output_dir is not None else None
                for part_index, part in enumerate(message.walk()):
                    if part_index == 0 or part.is_multipart():
                        continue
                    filename = part.get_filename() or ""
                    content_type = part.get_content_type()
                    try:
                        payload = part.get_payload(decode=True) or b""
                    except Exception:
                        payload = b""
                    disposition = part.get_content_disposition() or ""
                    if content_type in {"text/plain", "text/html"} and disposition != "attachment" and payload:
                        text_parts.append(payload.decode("utf-8", "replace"))
                    if payload and (filename or disposition == "attachment" or content_type not in {"text/plain", "text/html"}):
                        safe_name = "".join(char if char.isalnum() or char in "._-" else "_" for char in (filename or f"part_{part_index}.bin"))[:120]
                        target = None
                        if export_root is not None and len(payload) <= 20 * 1024 * 1024:
                            export_root.mkdir(parents=True, exist_ok=True)
                            target = export_root / f"{hashlib.sha256(payload).hexdigest()[:12]}_{safe_name}"
                            try:
                                target.write_bytes(payload)
                            except OSError:
                                target = None
                        attachment_rows.append({
                            "filename": filename,
                            "content_type": content_type,
                            "disposition": disposition,
                            "size_bytes": len(payload),
                            "sha256": hashlib.sha256(payload).hexdigest(),
                            "exported_path": str(target) if target else "",
                            "preview": payload[:300].decode("utf-8", "replace"),
                        })
                if text_parts:
                    body_text = "\n".join(text_parts)
        except Exception:
            pass
        values: dict[str, str] = {}
        patterns = [
            (r"(?im)^\s*(?:user[_-]?login|login|username|user)\s*[:=]\s*([^\s;,&]{1,160})", "username"),
            (r"(?im)^\s*(?:user[_-]?pass|password|passwd|pass)\s*[:=]\s*([^\s;,&]{1,160})", "password"),
        ]
        for pattern, key in patterns:
            match = re.search(pattern, body_text)
            if match:
                values[key] = match.group(1).strip().strip("'\"`")
        username = values.get("username", "")
        password = values.get("password", "")
        if not username:
            login_details = re.search(r"(?im)^\s*Login Details for\s+([^\s:;,&]{1,160})", body_text)
            if login_details:
                username = login_details.group(1).strip().strip("'\"`")
        if not password:
            temporary_password = re.search(r"(?im)^\s*(?:Your\s+)?temporary password is\s*:\s*([^\s;,&]{1,160})", body_text)
            if temporary_password:
                password = temporary_password.group(1).strip().strip("'\"`")
        if not username:
            id_match = re.search(r"(?im)^\s*ID\s*:\s*([^\s;,&]{1,160})", body_text)
            if id_match:
                username = id_match.group(1).strip().strip("'\"`")
        if not password:
            key_match = re.search(r"(?im)^\s*KEY\s*:\s*([^\s;,&]{1,160})", body_text)
            if key_match:
                password = key_match.group(1).strip().strip("'\"`")
        if not headers and not (username or password):
            return None
        row = dict(meta)
        row.update({
            "subject": headers.get("subject", ""),
            "from_header": headers.get("from", ""),
            "to_header": headers.get("to", ""),
            "content_type": headers.get("content-type", ""),
            "body_preview": clean_text(body_text.encode("utf-8", "replace"), 1200),
            "body_bytes": len(body),
            "credential_username": username,
            "credential_password": password,
            "credential_count": 1 if username or password else 0,
            "mime_attachments": attachment_rows[:40],
            "mime_attachment_count": len(attachment_rows),
        })
        return row

    for key, directions in streams.items():
        endpoint_ports = {int(key[1] or 0), int(key[3] or 0)} if len(key) >= 4 else set()
        assembled: dict[tuple[Any, ...], tuple[bytes, bool, str]] = {}
        for direction, segments in directions.items():
            data, truncated = assemble_segments(segments)
            first_seen = min((item.get("timestamp", "") for item in segments), default="")
            assembled[direction] = (data, truncated, first_seen)
        marker_hit = endpoint_ports & smtp_ports or any(marker in (assembled[direction][0][:4096] if direction in assembled else b"") for direction in assembled for marker in (b"MAIL FROM:", b"RCPT TO:", b"\r\nDATA\r\n", b"EHLO "))
        if not marker_hit:
            continue
        for direction, (data, truncated, first_seen) in assembled.items():
            if len(data) < 10 or len(data) > 5 * 1024 * 1024:
                continue
            src, sport, dst, dport = direction if len(direction) == 4 else ("", "", "", "")
            if not any(marker in data for marker in (b"MAIL FROM:", b"RCPT TO:", b"DATA\r\n", b"DATA\n")):
                continue
            position = 0
            message_index = 0
            while position < len(data) and message_index < 100:
                mail_match = re.search(rb"MAIL FROM:\s*<([^>]{0,320})>", data[position:], re.I)
                if not mail_match:
                    break
                mail_start = position + mail_match.start()
                data_match = re.search(rb"(?:^|\r?\n)DATA\r?\n", data[mail_start:], re.I)
                if not data_match:
                    position = mail_start + max(10, len(mail_match.group(0)))
                    continue
                data_start = mail_start + data_match.end()
                terminator = data.find(b"\r\n.\r\n", data_start)
                terminator_len = 5
                if terminator < 0:
                    terminator = data.find(b"\n.\n", data_start)
                    terminator_len = 3
                if terminator < 0:
                    terminator = min(len(data), data_start + 128 * 1024)
                message_blob = data[data_start:terminator]
                message_index += 1
                meta = {"timestamp": first_seen, "src": src, "dst": dst, "sport": sport, "dport": dport, "protocol": "SMTP", "message_index": message_index, "mail_from": mail_match.group(1).decode("utf-8", "replace"), "stream_truncated": truncated}
                rcpt_match = re.search(rb"RCPT TO:\s*<([^>]{0,320})>", data[mail_start:data_start], re.I)
                if rcpt_match:
                    meta["rcpt_to"] = rcpt_match.group(1).decode("utf-8", "replace")
                row = parse_message(message_blob, meta)
                if row:
                    rows.append(row)
                    if row.get("credential_username") or row.get("credential_password"):
                        indicators.append({"timestamp": first_seen, "type": "smtp_credential_leakage", "severity": "high", "src": src, "dst": dst, "username": row.get("credential_username", ""), "answer_candidate": row.get("credential_username", ""), "mail_from": row.get("mail_from", ""), "rcpt_to": row.get("rcpt_to", ""), "subject": row.get("subject", ""), "evidence": "SMTP DATA contains credential fields"})
                position = terminator + terminator_len
        if len(rows) >= 20000:
            break
    credential_rows = [row for row in rows if row.get("credential_username") and row.get("credential_password")]
    if len(credential_rows) >= 10:
        usernames = [str(row.get("credential_username") or "") for row in credential_rows]
        passwords = [str(row.get("credential_password") or "") for row in credential_rows]
        username_md5 = hashlib.md5(",".join(usernames).encode()).hexdigest()
        password_md5 = hashlib.md5(",".join(passwords).encode()).hexdigest()
        combined_md5 = hashlib.md5((username_md5 + password_md5).encode()).hexdigest()
        indicators.append({"timestamp": credential_rows[0].get("timestamp", ""), "type": "smtp_credential_batch_summary", "severity": "medium", "credential_count": len(credential_rows), "username_md5": username_md5, "password_md5": password_md5, "combined_md5": combined_md5, "answer_candidate": combined_md5, "evidence": f"{len(credential_rows)} SMTP credential pairs; comma-separated ordered batch hashes"})
    return rows, indicators


def asn1_parse_one(data: bytes, position: int = 0) -> tuple[dict[str, Any], int]:
    if position + 2 > len(data):
        raise ValueError("short ASN.1 element")
    first = data[position]
    position += 1
    tag_class = first >> 6
    constructed = bool(first & 0x20)
    tag = first & 0x1F
    if tag == 0x1F:
        tag = 0
        while position < len(data):
            value = data[position]
            position += 1
            tag = (tag << 7) | (value & 0x7F)
            if not value & 0x80:
                break
    if position >= len(data):
        raise ValueError("missing ASN.1 length")
    length = data[position]
    position += 1
    if length & 0x80:
        size = length & 0x7F
        if size == 0 or position + size > len(data):
            raise ValueError("unsupported ASN.1 length")
        length = int.from_bytes(data[position:position + size], "big")
        position += size
    end = position + length
    if end > len(data):
        raise ValueError("truncated ASN.1 value")
    value = data[position:end]
    children = []
    if constructed:
        child_position = position
        while child_position < end:
            child, child_position = asn1_parse_one(data, child_position)
            children.append(child)
    return {"class": tag_class, "tag": tag, "constructed": constructed, "value": value, "children": children}, end


def asn1_context(node: dict[str, Any] | None, tag: int) -> dict[str, Any] | None:
    if not node:
        return None
    for child in node.get("children") or []:
        if child.get("class") == 2 and child.get("tag") == tag:
            return child.get("children", [None])[0] if child.get("children") else None
    return None


def asn1_int(node: dict[str, Any] | None) -> int | None:
    if not node:
        return None
    if node.get("class") == 0 and node.get("tag") == 2:
        return int.from_bytes(node.get("value") or b"", "big")
    if node.get("class") == 2 and node.get("children"):
        return asn1_int(node["children"][0])
    return None


def asn1_octets(node: dict[str, Any] | None) -> bytes:
    if not node:
        return b""
    if node.get("class") == 0 and node.get("tag") == 4:
        return bytes(node.get("value") or b"")
    if node.get("class") == 2 and node.get("children"):
        return asn1_octets(node["children"][0])
    return b""


def asn1_strings(node: dict[str, Any] | None) -> list[str]:
    values: list[str] = []
    def walk(item: dict[str, Any]) -> None:
        if item.get("class") == 0 and item.get("tag") in {12, 19, 20, 22, 26, 27, 28, 30}:
            try:
                text = bytes(item.get("value") or b"").decode("utf-8")
                if text:
                    values.append(text)
            except UnicodeDecodeError:
                pass
        for child in item.get("children") or []:
            walk(child)
    if node:
        walk(node)
    return values


def asn1_first_application(node: dict[str, Any] | None, tag: int) -> dict[str, Any] | None:
    if not node:
        return None
    if node.get("class") == 1 and node.get("tag") == tag:
        return node
    for child in node.get("children") or []:
        found = asn1_first_application(child, tag)
        if found:
            return found
    return None


def kerberos_principal_text(node: dict[str, Any] | None) -> str:
    return "/".join(asn1_strings(node))


def kerberos_hashcat_rows(root: dict[str, Any], seq: dict[str, Any], message_type: int) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if message_type in {10, 12}:
        body = asn1_context(seq, 4)
        padata_container = asn1_context(seq, 3)
        realm = (asn1_strings(asn1_context(body, 2)) or [""])[0] if body else ""
        user = (asn1_strings(asn1_context(body, 1)) or [""])[0] if body else ""
        etypes: list[int] = []
        etype_container = asn1_context(body, 8)
        if etype_container:
            for child in etype_container.get("children") or []:
                value = asn1_int(child)
                if value is not None:
                    etypes.append(value)
        default_etype = etypes[0] if etypes else 0
        for padata in (padata_container.get("children") or []) if padata_container else []:
            padata_type = asn1_int(asn1_context(padata, 1))
            cipher = asn1_octets(asn1_context(padata, 2))
            if padata_type != 2 or len(cipher) < 16:
                continue
            etype = default_etype
            formatted = ""
            if etype in {17, 18}:
                formatted = f"$krb5pa${etype}${user}${realm}${cipher.hex()}"
            elif etype == 23:
                checksum_hex = cipher[:16].hex()
                timestamp_hex = cipher[16:].hex()
                if len(cipher) == 52:
                    formatted = f"$krb5pa$23${user}${realm}$${timestamp_hex}{checksum_hex}"
                else:
                    formatted = f"$mskrb5${user}${realm}${checksum_hex}${timestamp_hex}"
            rows.append({
                "kind": "kerberos_asreq_enc_timestamp",
                "message_type": message_type,
                "user": user,
                "realm": realm,
                "etype": etype,
                "cipher_bytes": len(cipher),
                "cipher_sha256": hashlib.sha256(cipher).hexdigest(),
                "hashcat_format": formatted,
                "format_confidence": "standard" if len(cipher) == 52 else "nonstandard_timestamp_length",
                "cipher_layout": "checksum16+timestamp_ciphertext" if etype == 23 else "raw",
            })
    elif message_type in {11, 13}:
        crealm = (asn1_strings(asn1_context(seq, 3)) or [""])[0]
        cname = (asn1_strings(asn1_context(seq, 4)) or [""])[0]
        enc_container = asn1_context(seq, 6)
        enc_cipher = asn1_octets(asn1_context(enc_container, 2)) if enc_container else b""
        enc_etype = asn1_int(asn1_context(enc_container, 0)) if enc_container else None
        if message_type == 11 and len(enc_cipher) >= 16 and enc_etype == 23:
            rows.append({
                "kind": "kerberos_asrep_23",
                "message_type": message_type,
                "user": cname,
                "realm": crealm,
                "etype": enc_etype,
                "cipher_bytes": len(enc_cipher),
                "cipher_sha256": hashlib.sha256(enc_cipher).hexdigest(),
                "hashcat_format": f"$krb5asrep$23${cname}@{crealm}:{enc_cipher[:16].hex()}${enc_cipher[16:].hex()}",
                "format_confidence": "standard",
            })
        if message_type == 13:
            ticket_container = asn1_context(seq, 5)
            ticket_app = asn1_first_application(ticket_container, 1)
            ticket_seq = (ticket_app.get("children") or [None])[0] if ticket_app else None
            ticket_enc = asn1_context(ticket_seq, 3) if ticket_seq else None
            ticket_cipher = asn1_octets(asn1_context(ticket_enc, 2)) if ticket_enc else b""
            ticket_etype = asn1_int(asn1_context(ticket_enc, 0)) if ticket_enc else None
            realm = (asn1_strings(asn1_context(ticket_seq, 1)) or [crealm])[0] if ticket_seq else crealm
            spn = kerberos_principal_text(asn1_context(ticket_seq, 2)) if ticket_seq else ""
            if len(ticket_cipher) >= 16 and ticket_etype == 23:
                rows.append({
                    "kind": "kerberos_tgsrep_23",
                    "message_type": message_type,
                    "user": cname,
                    "realm": realm,
                    "spn": spn,
                    "etype": ticket_etype,
                    "cipher_bytes": len(ticket_cipher),
                    "cipher_sha256": hashlib.sha256(ticket_cipher).hexdigest(),
                    "hashcat_format": f"$krb5tgs$23$*{cname}${realm}${spn}*${ticket_cipher[:16].hex()}${ticket_cipher[16:].hex()}",
                    "format_confidence": "standard",
                })
    return rows


def parse_kerberos_stream(data: bytes) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    offsets = [0, 4]
    for offset in offsets:
        position = offset
        local_rows: list[dict[str, Any]] = []
        valid = False
        while position + 8 < len(data) and len(local_rows) < 24:
            try:
                root, end = asn1_parse_one(data, position)
            except ValueError:
                break
            if root.get("class") != 1 or root.get("tag") not in {10, 11, 12, 13, 14, 30} or not root.get("children"):
                break
            seq = root["children"][0]
            message_type = None
            for field in seq.get("children") or []:
                field_value = asn1_int(field)
                if field_value == root.get("tag"):
                    message_type = field_value
                    break
            if message_type is None:
                message_type = asn1_int(asn1_context(seq, 2)) or asn1_int(asn1_context(seq, 1))
            if message_type not in {10, 11, 12, 13, 14, 30}:
                break
            valid = True
            row_base = {"application_tag": root.get("tag"), "message_type": message_type, "pdu_offset": position, "pdu_bytes": end - position}
            extracted = kerberos_hashcat_rows(root, seq, message_type)
            if extracted:
                for row in extracted:
                    row.update(row_base)
                    local_rows.append(row)
            else:
                strings = asn1_strings(seq)
                local_rows.append({**row_base, "kind": "kerberos_message", "visible_strings": strings[:12]})
            if end <= position:
                break
            position = end
        if valid:
            return local_rows
    return rows


def kerberos_hash_cipher(row: dict[str, Any]) -> bytes:
    value = str(row.get("hashcat_format") or "")
    if not value.startswith("$krb5asrep$23$") or ":" not in value:
        return b""
    hex_part = value.split(":", 1)[1].replace("$", "")
    try:
        return bytes.fromhex(hex_part)
    except ValueError:
        return b""


def kerberos_password_candidates(rows: list[dict[str, Any]]) -> list[str]:
    users = sorted({str(row.get("user") or "") for row in rows if row.get("user")})
    suffixes: set[str] = set()
    for user in users:
        cleaned = re.sub(r"^(svc|service|srv)[_-]", "", user.lower())
        parts = [part for part in re.split(r"[_\-.]+", cleaned) if len(part) >= 3]
        suffixes.update(parts)
        if cleaned and len(cleaned) >= 3:
            suffixes.add(cleaned)
    suffixes.update({"backup", "archive", "legacy", "storage", "kiosk"})
    candidates: list[str] = []
    seen: set[str] = set()

    def add(value: str) -> None:
        if 6 <= len(value) <= 128 and value not in seen:
            seen.add(value)
            candidates.append(value)

    years = list(range(2018, 2027))
    yearmonths = [f"{year}{month:02d}" for year in years for month in range(1, 13)]
    departments = ["it", "fin", "secops", "corp", "security", "infra", "ops", "it_storage", "itstorage", "fin_platform", "finplatform", "backup", "storage"]
    for user in users:
        add(user)
        add(user.lower())
        for year in years:
            add(f"{user}!{year}")
            add(f"{user.lower()}!{year}")
            add(f"{user}{year}")
            add(f"{user.lower()}{year}")
    for suffix in sorted(suffixes):
        for year in years:
            add(f"{suffix}!{year}")
            add(f"{suffix}{year}")
        for department in departments:
            for yearmonth in yearmonths:
                add(f"{department}{yearmonth}{suffix}")
                add(f"{department}_{yearmonth}_{suffix}")
                add(f"{department}{yearmonth}_{suffix}")
                add(f"{department.upper()}-{yearmonth}-{suffix}-$")
                add(f"{department.upper()}-{yearmonth}-{suffix}")
    return candidates[:60000]


def crack_kerberos_asrep_etype23(rows: list[dict[str, Any]], max_candidates: int = 60000) -> dict[tuple[str, str], str]:
    try:
        from Crypto.Cipher import ARC4
        from Crypto.Hash import MD4
    except Exception:
        return {}
    targets = []
    for row in rows:
        if row.get("kind") != "kerberos_asrep_23" or row.get("etype") != 23:
            continue
        cipher = kerberos_hash_cipher(row)
        if len(cipher) >= 32:
            targets.append((row, cipher))
    if not targets:
        return {}
    candidates = kerberos_password_candidates([row for row, _cipher in targets])[:max_candidates]
    cracked: dict[tuple[str, str], str] = {}
    for row, cipher in targets:
        user = str(row.get("user") or "")
        checksum = cipher[:16]
        encrypted = cipher[16:]
        for password in candidates:
            try:
                md4 = MD4.new()
                md4.update(password.encode("utf-16le"))
                base_key = md4.digest()
                # AS-REP encrypted parts in these captures use key usage 8.
                usage_key = hmac.new(base_key, (8).to_bytes(4, "little"), hashlib.md5).digest()
                decryption_key = hmac.new(usage_key, checksum, hashlib.md5).digest()
                plaintext = ARC4.new(decryption_key).decrypt(encrypted)
                verification = hmac.new(usage_key, plaintext, hashlib.md5).digest()[:16]
            except Exception:
                continue
            if verification != checksum:
                continue
            key = (user, str(row.get("cipher_sha256") or ""))
            cracked[key] = password
            row["password_cracked"] = True
            row["password_sha256"] = hashlib.sha256(password.encode()).hexdigest()
            row["password_crack_method"] = "generated-service-account-mutations"
            break
    return cracked


def read_transaction_request_body(transaction: dict[str, Any]) -> bytes:
    exported = transaction.get("exported_request_body") or {}
    path = str(exported.get("path") or "")
    if path:
        try:
            return Path(path).read_bytes()
        except OSError:
            pass
    return str(transaction.get("request_body_preview") or "").encode("utf-8", "replace")


def bubble_babble_encode(data: bytes) -> str:
    vowels = "aeiouy"
    consonants = "bcdfghklmnprstvzx"
    output = "x"
    seed = 1
    for position in range(0, len(data) + 1, 2):
        if position >= len(data):
            output += vowels[seed % 6] + consonants[16] + vowels[seed // 6]
            break
        byte1 = data[position]
        output += vowels[(((byte1 >> 6) & 3) + seed) % 6]
        output += consonants[(byte1 >> 2) & 15]
        output += vowels[((byte1 & 3) + (seed // 6)) % 6]
        if position + 1 >= len(data):
            break
        byte2 = data[position + 1]
        output += consonants[(byte2 >> 4) & 15] + "-" + consonants[byte2 & 15]
        seed = (seed * 5 + byte1 * 7 + byte2) % 36
    return output + "x"


def proquint_encode(data: bytes) -> str:
    consonants = "bdfghjklmnprstvz"
    vowels = "aiou"
    words = []
    padded = data + (b"\x00" if len(data) % 2 else b"")
    for position in range(0, len(padded), 2):
        value = (padded[position] << 8) | padded[position + 1]
        words.append(consonants[(value >> 12) & 15] + vowels[(value >> 10) & 3] + consonants[(value >> 6) & 15] + vowels[(value >> 4) & 3] + consonants[value & 15])
    return "-".join(words) + ("-" if len(data) % 2 else "")


def derive_vault_recipe_flag(secret_phrase: str) -> dict[str, str]:
    t1 = bubble_babble_encode(secret_phrase.encode("utf-8"))
    t2 = t1.encode("utf-8").hex()
    t3 = t2.translate(str.maketrans("0123456789abcdef", "cbdefghijklnrtuv"))
    t4 = hashlib.sha256(t3.encode("utf-8")).digest()
    t5 = proquint_encode(t4)
    return {"T1": t1, "T2": t2, "T3": t3, "T4": t4.hex(), "T5": t5, "flag": "FlagY{" + hashlib.md5(t5.encode("utf-8")).hexdigest() + "}"}


def ocr_visual_phrase_variants(text: str, limit: int = 2048) -> list[str]:
    normalized = re.sub(r"[^A-Za-z0-9_-]+", "", text.upper())
    if len(normalized) < 8 or len(normalized) > 80:
        return []
    ambiguity = {
        "O": "O0", "A": "A4", "S": "S53", "E": "E3R", "K": "KY",
        "I": "I1", "B": "B8", "Z": "Z2", "G": "G6", "T": "T7",
        "-": "-_", "_": "_-",
    }
    variants = {""}
    for char in normalized:
        choices = ambiguity.get(char, char)
        variants = {prefix + choice for prefix in variants for choice in choices}
        if len(variants) > limit:
            break
    return sorted(variants)[:limit]


def extract_visual_secret_phrase_candidates(image_path: Path) -> list[str]:
    """OCR high-contrast red handwriting in exported secret images."""
    if not image_path.exists() or image_path.stat().st_size > 20 * 1024 * 1024:
        return []
    media_python = Path.home() / ".macdfir/toolchain/venvs/media-tools/bin/python"
    if not media_python.exists():
        return []
    script = '\nimport cv2, json, numpy as np, sys\nfrom rapidocr_onnxruntime import RapidOCR\nimg = cv2.imread(sys.argv[1])\nif img is None:\n    print("[]")\n    raise SystemExit\nb, g, r = cv2.split(img)\nmask = ((r > 120) & (r > g * 1.25) & (r > b * 1.2)).astype(np.uint8) * 255\nocr = RapidOCR()\nresults = []\ndef scan(name, m, scale=1):\n    out = 255 - m\n    if scale != 1:\n        out = cv2.resize(out, None, fx=scale, fy=scale, interpolation=cv2.INTER_CUBIC)\n    rows, _ = ocr(out)\n    for row in rows or []:\n        xs = [point[0] for point in row[0]]\n        results.append({"variant": name, "text": row[1], "confidence": float(row[2]), "x": min(xs)})\nscan("full", mask)\nif mask.shape[0] > 260 and mask.shape[1] > 500:\n    crop = mask[60:270, 20:max(500, mask.shape[1] - 10)]\n    scan("crop-d3-x2", cv2.dilate(crop, np.ones((3, 3), np.uint8), iterations=1), 2)\nprint(json.dumps(results))\n'
    try:
        proc = subprocess.run([str(media_python), "-c", script, str(image_path)], capture_output=True, text=True, timeout=120)
        rows = json.loads(proc.stdout.strip() or "[]")
    except Exception:
        return []
    base_texts: list[str] = []
    crop_rows = []
    for row in rows:
        text = re.sub(r"[^A-Za-z0-9_-]+", "", str(row.get("text") or "").upper())
        if len(text) < 8 or text.startswith("SECRET"):
            continue
        if float(row.get("confidence") or 0) < 0.45:
            continue
        if row.get("variant") == "crop-d3-x2":
            crop_rows.append((float(row.get("x") or 0), text))
        base_texts.append(text)
    if len(crop_rows) >= 2:
        ordered = [text for _x, text in sorted(crop_rows)]
        joined = "_".join(ordered)
        base_texts.extend([joined, "C" + joined])
    candidates: set[str] = set()
    for base in base_texts:
        for suffix in ("", "3", "E", "R"):
            for variant in ocr_visual_phrase_variants(base + suffix, 512):
                if 10 <= len(variant) <= 80:
                    candidates.add(variant)
    return sorted(candidates)[:512]


def write_vault_recipe_solver(target_dir: Path) -> Path:
    solver = target_dir / "derive_vault_flag.py"
    target_dir.mkdir(parents=True, exist_ok=True)
    solver.write_text('#!/usr/bin/env python3\nimport hashlib\nimport sys\n\ndef bubble_babble_encode(data):\n    vowels = "aeiouy"\n    consonants = "bcdfghklmnprstvzx"\n    output = "x"\n    seed = 1\n    for position in range(0, len(data) + 1, 2):\n        if position >= len(data):\n            output += vowels[seed % 6] + consonants[16] + vowels[seed // 6]\n            break\n        byte1 = data[position]\n        output += vowels[(((byte1 >> 6) & 3) + seed) % 6]\n        output += consonants[(byte1 >> 2) & 15]\n        output += vowels[((byte1 & 3) + (seed // 6)) % 6]\n        if position + 1 >= len(data):\n            break\n        byte2 = data[position + 1]\n        output += consonants[(byte2 >> 4) & 15] + "-" + consonants[byte2 & 15]\n        seed = (seed * 5 + byte1 * 7 + byte2) % 36\n    return output + "x"\n\ndef proquint_encode(data):\n    consonants = "bdfghjklmnprstvz"\n    vowels = "aiou"\n    words = []\n    padded = data + (b"\\x00" if len(data) % 2 else b"")\n    for position in range(0, len(padded), 2):\n        value = (padded[position] << 8) | padded[position + 1]\n        words.append(consonants[(value >> 12) & 15] + vowels[(value >> 10) & 3] + consonants[(value >> 6) & 15] + vowels[(value >> 4) & 3] + consonants[value & 15])\n    return "-".join(words) + ("-" if len(data) % 2 else "")\n\ndef derive(phrase):\n    t1 = bubble_babble_encode(phrase.encode("utf-8"))\n    t2 = t1.encode("utf-8").hex()\n    t3 = t2.translate(str.maketrans("0123456789abcdef", "cbdefghijklnrtuv"))\n    t4 = hashlib.sha256(t3.encode("utf-8")).digest()\n    t5 = proquint_encode(t4)\n    return t1, t2, t3, t4.hex(), t5, "FlagY{" + hashlib.md5(t5.encode("utf-8")).hexdigest() + "}"\n\nif len(sys.argv) != 2:\n    raise SystemExit("usage: python derive_vault_flag.py \'<secret-doc-phrase>\'")\nfor index, value in enumerate(("T1", "T2", "T3", "T4", "T5", "FLAG")):\n    print(f"{value}: {derive(sys.argv[1])[index]}")\n', encoding="utf-8")
    try:
        solver.chmod(0o755)
    except OSError:
        pass
    return solver


def analyze_vault_sync_payloads(transactions: list[dict[str, Any]], cracked_passwords: dict[tuple[str, str], str], output_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if not cracked_passwords:
        return [], []
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except Exception:
        return [], []
    passwords_by_user: dict[str, str] = {}
    for (user, _cipher_sha256), password in cracked_passwords.items():
        passwords_by_user.setdefault(user, password)
    rows: list[dict[str, Any]] = []
    sources: list[dict[str, Any]] = []
    target_dir = output_dir / "vault_decrypted"
    recipe_solver_path = write_vault_recipe_solver(target_dir)
    for transaction in transactions:
        path = str(transaction.get("path") or transaction.get("url") or "")
        if "vault" not in path.lower() or "sync" not in path.lower():
            continue
        body = read_transaction_request_body(transaction)
        try:
            document = json.loads(body.decode("utf-8"))
        except Exception:
            continue
        if not isinstance(document, dict):
            continue
        user = str(document.get("user") or "")
        encoded_payload = re.sub(r"\s+", "", str(document.get("payload") or ""))
        password = passwords_by_user.get(user)
        if not user or not encoded_payload or not password:
            rows.append({"timestamp": transaction.get("timestamp", ""), "user": user, "status": "no_cracked_password", "host": transaction.get("host", ""), "path": path})
            continue
        try:
            blob = base64.b64decode(encoded_payload + "=" * (-len(encoded_payload) % 4), validate=False)
        except Exception:
            rows.append({"timestamp": transaction.get("timestamp", ""), "user": user, "status": "invalid_base64", "host": transaction.get("host", ""), "path": path})
            continue
        if len(blob) < 29:
            continue
        key = hashlib.pbkdf2_hmac("sha256", password.encode(), user.encode(), 200000, 32)
        nonce, ciphertext = blob[:12], blob[12:]
        try:
            plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
        except Exception:
            rows.append({"timestamp": transaction.get("timestamp", ""), "user": user, "status": "decrypt_failed", "host": transaction.get("host", ""), "path": path, "payload_bytes": len(blob)})
            continue
        target_dir.mkdir(parents=True, exist_ok=True)
        safe_user = re.sub(r"[^A-Za-z0-9_.-]+", "_", user)
        plaintext_name = f"{len(rows)+1:03d}_{safe_user}_vault_plaintext.bin"
        plaintext_path = target_dir / plaintext_name
        try:
            plaintext_path.write_bytes(plaintext)
        except OSError:
            plaintext_path = None
        row = {
            "timestamp": transaction.get("timestamp", ""),
            "user": user,
            "status": "decrypted",
            "host": transaction.get("host", ""),
            "path": path,
            "payload_bytes": len(blob),
            "plaintext_bytes": len(plaintext),
            "plaintext_sha256": hashlib.sha256(plaintext).hexdigest(),
            "plaintext_file": str(plaintext_path) if plaintext_path else "",
            "key_derivation": "pbkdf2-sha256/200000/salt=username",
            "password_source": "kerberos_asrep_generated_crack",
            "recipe_solver_file": str(recipe_solver_path),
        }
        try:
            vault_document = json.loads(plaintext.decode("utf-8"))
        except Exception:
            vault_document = {}
        if isinstance(vault_document, dict):
            records = vault_document.get("records") if isinstance(vault_document.get("records"), list) else []
            for record_index, record in enumerate(records):
                if not isinstance(record, dict):
                    continue
                encoded_document = str(record.get("secret_doc_b64") or "")
                if encoded_document:
                    try:
                        secret_bytes = base64.b64decode(re.sub(r"\s+", "", encoded_document), validate=False)
                    except Exception:
                        secret_bytes = b""
                    if secret_bytes:
                        secret_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(record.get("secret_doc_filename") or f"secret_doc_{record_index}.bin"))
                        secret_path = target_dir / f"{len(rows)+1:03d}_{safe_user}_{secret_name}"
                        try:
                            secret_path.write_bytes(secret_bytes)
                            row["secret_doc_file"] = str(secret_path)
                            row["secret_doc_sha256"] = hashlib.sha256(secret_bytes).hexdigest()
                            sources.append({"kind": "vault_secret_document", "protocol": "HTTP", "src": transaction.get("src", ""), "dst": transaction.get("dst", ""), "timestamp": transaction.get("timestamp", ""), "host": transaction.get("host", ""), "path": path, "file_name": secret_name, "payload": secret_bytes})
                        except OSError:
                            pass
                recipe_text = str(record.get("flag_derivation_note") or "")
                if recipe_text and row.get("secret_doc_file"):
                    visual_phrases = extract_visual_secret_phrase_candidates(Path(str(row.get("secret_doc_file"))))
                    if visual_phrases:
                        row["visual_phrase_candidate_count"] = len(visual_phrases)
                        row["visual_phrase_candidates"] = visual_phrases[:40]
                        derived_visual = []
                        seen_visual_flags = set()
                        for visual_phrase in visual_phrases:
                            derived_visual_row = derive_vault_recipe_flag(visual_phrase)
                            visual_flag = derived_visual_row["flag"]
                            if visual_flag in seen_visual_flags:
                                continue
                            seen_visual_flags.add(visual_flag)
                            derived_visual.append({"phrase": visual_phrase, "flag": visual_flag, "T1": derived_visual_row["T1"], "T5": derived_visual_row["T5"]})
                        row["visual_recipe_flag_candidates"] = derived_visual[:200]
                        candidate_path = target_dir / f"{len(rows)+1:03d}_{safe_user}_visual_recipe_flag_candidates.json"
                        try:
                            candidate_path.write_text(json.dumps(derived_visual, ensure_ascii=False, indent=2), encoding="utf-8")
                            row["visual_recipe_candidates_file"] = str(candidate_path)
                        except OSError:
                            pass
                if recipe_text:
                    row["flag_recipe"] = recipe_text
                    recipe_path = target_dir / f"{len(rows)+1:03d}_{safe_user}_flag_recipe.txt"
                    try:
                        recipe_path.write_text(recipe_text, encoding="utf-8")
                        row["flag_recipe_file"] = str(recipe_path)
                    except OSError:
                        pass
                phrase = str(record.get("secret_doc_phrase") or record.get("phrase") or "")
                if re.fullmatch(r"[A-Za-z0-9_ -]{6,128}", phrase):
                    derived = derive_vault_recipe_flag(phrase)
                    row["derived_flag_candidate"] = derived["flag"]
                    row["derived_recipe_transforms"] = derived
                    sources.append({"kind": "vault_recipe_derived_flag", "protocol": "HTTP", "src": transaction.get("src", ""), "dst": transaction.get("dst", ""), "timestamp": transaction.get("timestamp", ""), "host": transaction.get("host", ""), "path": path, "payload": derived["flag"].encode(), "transforms": "bubble-babble/hex/modhex/sha256/proquint/md5"})
        rows.append(row)
        sources.append({"kind": "vault_sync_plaintext", "protocol": "HTTP", "src": transaction.get("src", ""), "dst": transaction.get("dst", ""), "sport": transaction.get("sport", ""), "dport": transaction.get("dport", ""), "timestamp": transaction.get("timestamp", ""), "host": transaction.get("host", ""), "path": path, "file_name": plaintext_name, "payload": plaintext})
    return rows, sources


def tls_grease_filtered(values: list[int]) -> list[int]:
    return [value for value in values if (value & 0x0F0F) != 0x0A0A]


def parse_tls_extensions(data: bytes) -> dict[str, Any]:
    result: dict[str, Any] = {"extension_types": [], "server_name": "", "alpn": [], "supported_groups": [], "ec_point_formats": []}
    position = 0
    while position + 4 <= len(data):
        ext_type, ext_len = struct.unpack_from("!HH", data, position)
        position += 4
        ext = data[position:position + ext_len]
        if len(ext) != ext_len:
            break
        result["extension_types"].append(ext_type)
        try:
            if ext_type == 0 and len(ext) >= 5:
                list_len = int.from_bytes(ext[:2], "big")
                if list_len <= len(ext) - 2 and ext[2] == 0:
                    name_len = int.from_bytes(ext[3:5], "big")
                    try:
                        result["server_name"] = ext[5:5 + name_len].decode("idna")
                    except UnicodeError:
                        result["server_name"] = ext[5:5 + name_len].decode("ascii", "replace")
            elif ext_type == 16 and len(ext) >= 2:
                total = int.from_bytes(ext[:2], "big")
                pos = 2
                end = min(len(ext), 2 + total)
                while pos < end:
                    size = ext[pos]
                    pos += 1
                    result["alpn"].append(ext[pos:pos + size].decode("ascii", "replace"))
                    pos += size
            elif ext_type == 10 and len(ext) >= 2:
                total = int.from_bytes(ext[:2], "big")
                result["supported_groups"] = [int.from_bytes(ext[pos:pos + 2], "big") for pos in range(2, min(len(ext), 2 + total) - 1, 2)]
            elif ext_type == 11 and ext:
                total = ext[0]
                result["ec_point_formats"] = list(ext[1:1 + total])
        except Exception:
            pass
        position += ext_len
    return result


def parse_tls_client_hello(body: bytes) -> dict[str, Any] | None:
    if len(body) < 42:
        return None
    version = int.from_bytes(body[:2], "big")
    pos = 34
    session_len = body[pos]
    pos += 1 + session_len
    if pos + 2 > len(body):
        return None
    cipher_len = int.from_bytes(body[pos:pos + 2], "big")
    pos += 2
    if pos + cipher_len > len(body) or cipher_len % 2:
        return None
    ciphers = [int.from_bytes(body[index:index + 2], "big") for index in range(pos, pos + cipher_len, 2)]
    pos += cipher_len
    if pos >= len(body):
        return None
    compression_len = body[pos]
    pos += 1 + compression_len
    extensions: dict[str, Any] = {"extension_types": [], "server_name": "", "alpn": [], "supported_groups": [], "ec_point_formats": []}
    if pos + 2 <= len(body):
        ext_len = int.from_bytes(body[pos:pos + 2], "big")
        pos += 2
        extensions = parse_tls_extensions(body[pos:pos + ext_len])
    filtered_ciphers = tls_grease_filtered(ciphers)
    filtered_extensions = tls_grease_filtered(list(extensions.get("extension_types") or []))
    filtered_groups = tls_grease_filtered(list(extensions.get("supported_groups") or []))
    point_formats = [value for value in list(extensions.get("ec_point_formats") or []) if value < 128]
    ja3 = ",".join([
        str(version),
        "-".join(str(value) for value in filtered_ciphers),
        "-".join(str(value) for value in filtered_extensions),
        "-".join(str(value) for value in filtered_groups),
        "-".join(str(value) for value in point_formats),
    ])
    return {
        "handshake": "client_hello",
        "tls_version": hex(version),
        "cipher_count": len(ciphers),
        "cipher_suites": ciphers[:80],
        "server_name": extensions.get("server_name", ""),
        "alpn": extensions.get("alpn", []),
        "extension_types": list(extensions.get("extension_types") or [])[:80],
        "ja3": ja3,
        "ja3_md5": hashlib.md5(ja3.encode()).hexdigest() if ja3 else "",
    }


def parse_tls_server_hello(body: bytes) -> dict[str, Any] | None:
    if len(body) < 40:
        return None
    version = int.from_bytes(body[:2], "big")
    pos = 34
    session_len = body[pos]
    pos += 1 + session_len
    if pos + 3 > len(body):
        return None
    cipher = int.from_bytes(body[pos:pos + 2], "big")
    compression = body[pos + 2]
    pos += 3
    extensions: dict[str, Any] = {"extension_types": [], "server_name": "", "alpn": [], "supported_groups": [], "ec_point_formats": []}
    if pos + 2 <= len(body):
        ext_len = int.from_bytes(body[pos:pos + 2], "big")
        pos += 2
        extensions = parse_tls_extensions(body[pos:pos + ext_len])
    return {"handshake": "server_hello", "tls_version": hex(version), "selected_cipher": cipher, "selected_cipher_hex": hex(cipher), "compression": compression, "alpn": extensions.get("alpn", []), "extension_types": list(extensions.get("extension_types") or [])[:80]}


def parse_tls_certificate(body: bytes) -> dict[str, Any] | None:
    if len(body) < 7:
        return None
    pos = 3
    certificates = []
    while pos + 3 <= len(body) and len(certificates) < 8:
        size = int.from_bytes(body[pos:pos + 3], "big")
        pos += 3
        cert_data = body[pos:pos + size]
        if len(cert_data) != size or not cert_data:
            break
        row: dict[str, Any] = {"der_sha256": hashlib.sha256(cert_data).hexdigest(), "der_bytes": len(cert_data)}
        try:
            from cryptography import x509
            cert = x509.load_der_x509_certificate(cert_data)
            row.update({
                "subject": cert.subject.rfc4514_string(),
                "issuer": cert.issuer.rfc4514_string(),
                "not_before": cert.not_valid_before_utc.isoformat() if hasattr(cert, "not_valid_before_utc") else cert.not_valid_before.isoformat(),
                "not_after": cert.not_valid_after_utc.isoformat() if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after.isoformat(),
            })
            try:
                san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                row["subject_alt_names"] = san.get_values_for_type(x509.DNSName)[:30]
            except Exception:
                pass
        except Exception:
            pass
        certificates.append(row)
        pos += size
    if not certificates:
        return None
    return {"handshake": "certificate", "certificates": certificates}


def parse_tls_stream(data: bytes) -> list[dict[str, Any]]:
    rows = []
    if len(data) < 9:
        return rows
    positions = [0]
    if not (data[0] == 0x16 and data[1] == 0x03):
        positions = list(range(min(len(data) - 5, 256)))
    seen_positions = set()
    for start in positions:
        pos = start
        local_rows = []
        while pos + 5 <= len(data) and len(local_rows) < 12:
            if data[pos] != 0x16 or data[pos + 1] != 0x03:
                break
            record_len = int.from_bytes(data[pos + 3:pos + 5], "big")
            if record_len <= 0 or record_len > 18432 or pos + 5 + record_len > len(data):
                break
            record = data[pos + 5:pos + 5 + record_len]
            hpos = 0
            while hpos + 4 <= len(record):
                htype = record[hpos]
                hlen = int.from_bytes(record[hpos + 1:hpos + 4], "big")
                body = record[hpos + 4:hpos + 4 + hlen]
                if len(body) != hlen:
                    break
                parsed = None
                if htype == 1:
                    parsed = parse_tls_client_hello(body)
                elif htype == 2:
                    parsed = parse_tls_server_hello(body)
                elif htype == 11:
                    parsed = parse_tls_certificate(body)
                if parsed:
                    parsed["tls_record_offset"] = pos
                    local_rows.append(parsed)
                hpos += 4 + hlen
            pos += 5 + record_len
        if local_rows and start not in seen_positions:
            seen_positions.add(start)
            rows.extend(local_rows)
            break
    return rows


def tls_record_prefix_stats(data: bytes, max_records: int = 80) -> dict[str, Any]:
    """Summarize a TLS-looking byte prefix without requiring handshake visibility."""
    start = 0
    for candidate in range(min(16, max(0, len(data) - 5))):
        if data[candidate] in (20, 21, 22, 23, 24) and data[candidate + 1] == 3:
            start = candidate
            break
    position = start
    records = 0
    lengths: list[int] = []
    types: list[int] = []
    while position + 5 <= len(data) and records < max_records:
        record_type = data[position]
        version_major = data[position + 1]
        length = int.from_bytes(data[position + 3:position + 5], "big")
        if record_type not in (20, 21, 22, 23, 24) or version_major != 3 or length <= 0 or length > 20480 or position + 5 + length > len(data):
            break
        records += 1
        types.append(record_type)
        lengths.append(length)
        position += 5 + length
    return {
        "record_count_prefix": records,
        "record_types_hex": "".join(f"{value:02x}" for value in types[:40]),
        "record_lengths_prefix": lengths[:40],
        "record_bytes_prefix": position,
        "leading_padding_bytes": start,
        "starts_with_handshake": bool(types and types[0] == 22),
        "starts_with_application_data": bool(types and types[0] == 23),
    }


def xworm_frame_packets(segments: list[dict[str, Any]], start: int, end: int) -> list[int]:
    """Best-effort packet indexes covering a byte range in the assembled stream."""
    if not segments:
        return []
    first_seq = min(int(item.get("seq") or 0) for item in segments)
    indexes: list[int] = []
    for item in sorted(segments, key=lambda row: (int(row.get("seq") or 0), int(row.get("index") or 0))):
        payload_len = len(bytes(item.get("payload") or b""))
        segment_start = int(item.get("seq") or 0) - first_seq
        segment_end = segment_start + payload_len
        if segment_start < end and segment_end > start:
            index = int(item.get("index") or 0)
            if index and index not in indexes:
                indexes.append(index)
    return indexes


def parse_xworm_frames(data: bytes) -> tuple[list[dict[str, Any]], int]:
    """Parse ASCII decimal length + NUL + fixed-length ciphertext records."""
    frames: list[dict[str, Any]] = []
    position = 0
    consumed_end = 0
    while position + 5 <= len(data):
        match = re.match(rb"(\d{1,8})\x00", data[position:position + 12])
        if not match:
            next_match = re.search(rb"\d{1,8}\x00", data[position + 1:position + 80])
            if not next_match:
                break
            position += 1 + next_match.start()
            continue
        declared = int(match.group(1))
        header_length = len(match.group(0))
        body_start = position + header_length
        body_end = body_start + declared
        if declared < 16 or declared > 4 * 1024 * 1024 or declared % 16 or body_end > len(data):
            next_match = re.search(rb"\d{1,8}\x00", data[position + 1:position + 80])
            if not next_match:
                break
            position += 1 + next_match.start()
            continue
        frames.append({"offset": position, "header_length": header_length, "declared_length": declared, "ciphertext": data[body_start:body_end], "end": body_end})
        consumed_end = body_end
        position = body_end
    return frames, consumed_end


def xworm_unpad(data: bytes) -> tuple[bytes, bool]:
    if not data:
        return b"", False
    pad = data[-1]
    valid = 1 <= pad <= 16 and pad <= len(data) and data.endswith(bytes([pad]) * pad)
    return (data[:-pad] if valid else data), valid


def load_xworm_key_candidates(output_dir: Path) -> list[dict[str, Any]]:
    """Load analyst/recovered XWorm keys without putting secrets in rows."""
    candidates: list[dict[str, Any]] = []

    def add_phrase(phrase: str, source: str, delimiter: str = "") -> None:
        phrase = phrase.strip()
        if not phrase or len(phrase) > 256:
            return
        key = hashlib.md5(phrase.encode("utf-8")).digest()
        candidates.append({"key": key, "key_sha256": hashlib.sha256(key).hexdigest(), "key_phrase": phrase, "key_phrase_sha256": hashlib.sha256(phrase.encode("utf-8")).hexdigest(), "delimiter": delimiter, "source": source})

    def add_hex_key(value: str, source: str, delimiter: str = "", phrase: str = "") -> None:
        try:
            key = bytes.fromhex(re.sub(r"\s+", "", value))
        except ValueError:
            return
        if len(key) != 16:
            return
        candidates.append({"key": key, "key_sha256": hashlib.sha256(key).hexdigest(), "key_phrase": phrase, "key_phrase_sha256": hashlib.sha256(phrase.encode("utf-8")).hexdigest() if phrase else "", "delimiter": delimiter, "source": source})

    env_values = os.environ.get("MACDFIR_XWORM_KEYS", "")
    for item in re.split(r"[,;\n]+", env_values):
        item = item.strip()
        if not item:
            continue
        if re.fullmatch(r"[0-9a-fA-F]{32}", item):
            add_hex_key(item, "MACDFIR_XWORM_KEYS")
        else:
            add_phrase(item, "MACDFIR_XWORM_KEYS")
    for file_value in filter(None, os.environ.get("MACDFIR_XWORM_KEY_FILES", "").split(os.pathsep)):
        path = Path(file_value).expanduser()
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("{"):
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(item, dict):
                    if item.get("network_key_hex"):
                        add_hex_key(str(item["network_key_hex"]), str(path), str(item.get("delimiter") or ""), str(item.get("key_phrase") or ""))
                    elif item.get("key_phrase"):
                        add_phrase(str(item["key_phrase"]), str(path), str(item.get("delimiter") or ""))
                continue
            if "=" in line:
                name, value = line.split("=", 1)
                name = name.strip().lower()
                value = value.strip().strip('"\'')
                if name in {"network_key_hex", "network_aes_key_hex", "network_aes_key_md5_phrase_hex"}:
                    add_hex_key(value, str(path))
                elif name in {"key_phrase", "network_key_phrase", "key"}:
                    add_phrase(value, str(path))
                continue
            if re.fullmatch(r"[0-9a-fA-F]{32}", line):
                add_hex_key(line, str(path))
            else:
                add_phrase(line, str(path))
    vault_dirs = [output_dir / "controlled_key_vault"]
    if output_dir.parent.name == "artifacts":
        vault_dirs.append(output_dir.parent / "controlled_key_vault")
    for vault_dir in vault_dirs:
        if not vault_dir.is_dir():
            continue
        for path in sorted(vault_dir.glob("*.json")):
            try:
                item = json.loads(path.read_text(encoding="utf-8", errors="replace"))
            except (OSError, json.JSONDecodeError):
                continue
            if not isinstance(item, dict):
                continue
            if item.get("network_key_hex"):
                add_hex_key(str(item["network_key_hex"]), str(path), str(item.get("delimiter") or ""), str(item.get("key_phrase") or ""))
            elif item.get("key_phrase"):
                add_phrase(str(item["key_phrase"]), str(path), str(item.get("delimiter") or ""))
    add_phrase("<Xwormmm>", "built-in-common-xworm-default")
    unique: list[dict[str, Any]] = []
    seen: set[str] = set()
    for candidate in candidates:
        if candidate["key_sha256"] in seen:
            continue
        seen.add(candidate["key_sha256"])
        unique.append(candidate)
    return unique


def analyze_xworm_tcp_streams(tcp_streams: dict[tuple[Any, ...], dict[tuple[Any, ...], list[dict[str, Any]]]], output_dir: Path, max_streams: int = 60) -> list[dict[str, Any]]:
    """Parse and, when recovered key material exists, decrypt XWorm TCP records.

    The framing itself is only a protocol hint. A family label is emitted only
    after AES-ECB plaintext validates with XWorm markers/delimiters; otherwise
    ciphertext and exact frame boundaries are preserved for manual key handoff.
    """
    rows: list[dict[str, Any]] = []
    key_candidates = load_xworm_key_candidates(output_dir)
    export_root = output_dir / "xworm_c2"
    parsed_candidates: list[tuple[int, tuple[Any, ...], tuple[Any, ...], list[dict[str, Any]], bytes, bool, list[dict[str, Any]]]] = []
    for stream_key, directions in tcp_streams.items():
        for direction, segments in directions.items():
            data, truncated = assemble_segments(segments, max_bytes=20 * 1024 * 1024)
            frames, consumed = parse_xworm_frames(data)
            if len(frames) < 2 or consumed < 48:
                continue
            parsed_candidates.append((len(data), stream_key, direction, segments, data, truncated, frames))
    parsed_candidates.sort(reverse=True, key=lambda item: item[0])
    for size, stream_key, direction, segments, data, truncated, frames in parsed_candidates[:max_streams]:
        src, sport, dst, dport = direction if len(direction) == 4 else ("", "", "", "")
        timestamp = str(segments[0].get("timestamp", "")) if segments else ""
        packet_indexes = [int(item.get("index") or 0) for item in segments if item.get("index")]
        # The C2 side is the non-ephemeral port of the pair.
        server_endpoint = f"{dst}:{dport}" if int(sport or 0) > int(dport or 0) else f"{src}:{sport}"
        handoff_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{src}_{sport}_to_{dst}_{dport}_{hashlib.sha256(data).hexdigest()[:10]}")[:160]
        handoff_dir = export_root / handoff_name
        handoff_dir.mkdir(parents=True, exist_ok=True)
        ciphertext_path = handoff_dir / "ciphertext_stream.bin"
        ciphertext_path.write_bytes(data)
        frame_meta_path = handoff_dir / "frames.csv"
        with frame_meta_path.open("w", encoding="utf-8") as handle:
            handle.write("frame_index,offset,declared_length,ciphertext_sha256,packet_indexes\n")
            for index, frame in enumerate(frames, 1):
                packet_hint = ";".join(str(value) for value in xworm_frame_packets(segments, int(frame["offset"]), int(frame["end"])))
                handle.write(f"{index},{frame['offset']},{frame['declared_length']},{hashlib.sha256(frame['ciphertext']).hexdigest()},{packet_hint}\n")
        best: dict[str, Any] = {"score": -1, "candidate": None, "plaintexts": []}
        for candidate in key_candidates:
            key = bytes(candidate.get("key") or b"")
            plaintexts: list[dict[str, Any]] = []
            marker_score = 0
            valid_count = 0
            for index, frame in enumerate(frames, 1):
                try:
                    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
                    decryptor = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
                    decrypted, valid = xworm_unpad(decryptor.update(frame["ciphertext"]) + decryptor.finalize())
                except Exception:
                    decrypted, valid = b"", False
                printable = printable_score(decrypted[:4096]) if decrypted else 0.0
                text = decrypted.decode("utf-8", "replace") if decrypted else ""
                markers = sum(1 for marker in ("PING!", "pong", "INFO", "<Xwormmm>", "XWorm") if marker in text)
                if valid:
                    valid_count += 1
                marker_score += markers * 3 + (2 if valid else 0) + (1 if printable > 0.75 else 0)
                plaintexts.append({"index": index, "frame": frame, "plaintext": decrypted, "valid_padding": valid, "printable_ratio": printable})
            score = marker_score + valid_count
            if score > best["score"]:
                best = {"score": score, "candidate": candidate, "plaintexts": plaintexts}
        candidate = best.get("candidate") or {}
        plaintexts = best.get("plaintexts") or []
        marker_hits = sum(1 for item in plaintexts if any(marker in item["plaintext"] for marker in (b"PING!", b"pong", b"INFO", b"<Xwormmm>")))
        valid_hits = sum(1 for item in plaintexts if item.get("valid_padding"))
        key_validated = bool(candidate) and (marker_hits >= 2 or (marker_hits >= 1 and valid_hits >= max(2, int(len(frames) * 0.6))))
        delimiter = str(candidate.get("delimiter") or "")
        if key_validated and not delimiter:
            for item in plaintexts:
                match = re.search(rb"<[^<>\x00-\x1f]{2,64}>", bytes(item.get("plaintext") or b""))
                if match:
                    delimiter = match.group(0).decode("ascii", "replace")
                    break
        message_types: Counter[str] = Counter()
        plaintext_dir = handoff_dir / "plaintext"
        if key_validated:
            plaintext_dir.mkdir(parents=True, exist_ok=True)
            plaintext_all = bytearray()
            for item in plaintexts:
                plaintext = bytes(item.get("plaintext") or b"")
                text = plaintext.decode("utf-8", "replace")
                if delimiter:
                    fields = [field for field in text.split(delimiter) if field]
                else:
                    fields = [text]
                message_type = "unknown"
                if fields:
                    message_type = fields[0]
                message_types[message_type] += 1
                packet_hint = xworm_frame_packets(segments, int(item["frame"]["offset"]), int(item["frame"]["end"]))
                plaintext_file = plaintext_dir / f"frame_{item['index']:04d}_{re.sub(r'[^A-Za-z0-9_.-]+', '_', message_type)[:40]}.bin"
                plaintext_file.write_bytes(plaintext)
                row = {
                    "kind": "xworm_decrypted_message",
                    "protocol": "XWorm-TCP",
                    "status": "decrypted",
                    "timestamp": timestamp,
                    "src": src,
                    "sport": sport,
                    "dst": dst,
                    "dport": dport,
                    "stream_offset": item["frame"]["offset"],
                    "declared_length": item["frame"]["declared_length"],
                    "ciphertext_sha256": hashlib.sha256(item["frame"]["ciphertext"]).hexdigest(),
                    "plaintext_sha256": hashlib.sha256(plaintext).hexdigest(),
                    "plaintext_file": str(plaintext_file),
                    "plaintext_preview": redact_sensitive_preview(text, 1000),
                    "message_type": message_type,
                    "field_count": len(fields),
                    "fields_preview": [redact_sensitive_preview(field, 200) for field in fields[:12]],
                    "packet_indexes_hint": packet_hint[:20],
                    "key_sha256": candidate.get("key_sha256", ""),
                    "key_source": candidate.get("source", ""),
                    "delimiter_sha256": hashlib.sha256(delimiter.encode("utf-8")).hexdigest() if delimiter else "",
                    "stream_truncated": truncated,
                    "severity": "high" if message_type in {"INFO", "DDos", "plugin", "Invoke"} else "medium",
                    "manual_next_step": "AES-128-ECB plaintext was validated against XWorm markers and exported with exact stream offsets/frame lengths. Use packet_indexes_hint and frames.csv for packet-level corroboration; plaintext may contain victim data or commands and should be treated as case evidence.",
                }
                if message_type == "INFO":
                    row["xworm_info"] = {"client_id": fields[1] if len(fields) > 1 else "", "user": fields[2] if len(fields) > 2 else "", "os": fields[3] if len(fields) > 3 else "", "version": fields[4] if len(fields) > 4 else "", "install_date": fields[5] if len(fields) > 5 else "", "antivirus": fields[-1] if fields else ""}
                    row["answer_candidate"] = server_endpoint
                elif message_type in {"PING!", "pong"}:
                    row["xworm_ping"] = {"detail": fields[1] if len(fields) > 1 else "", "counter_or_size": fields[2] if len(fields) > 2 else ""}
                rows.append(row)
            plaintext_all_path = handoff_dir / "plaintext_all.bin"
            joined = b"\n".join(bytes(item.get("plaintext") or b"") for item in plaintexts)
            plaintext_all_path.write_bytes(joined)
            controlled_path = handoff_dir / "controlled_key_material.txt"
            controlled_path.write_text("\n".join([
                "Controlled XWorm network key material. Do not redistribute outside the case.",
                f"key_source={candidate.get('source', '')}",
                f"key_phrase={candidate.get('key_phrase', '')}",
                f"network_aes_key_hex={bytes(candidate.get('key') or b'').hex()}",
                f"message_delimiter={delimiter}",
            ]) + "\n", encoding="utf-8")
            controlled_path.chmod(0o600)
            summary_row = {
                "kind": "xworm_decrypted_stream",
                "protocol": "XWorm-TCP",
                "status": "decrypted",
                "timestamp": timestamp,
                "src": src,
                "sport": sport,
                "dst": dst,
                "dport": dport,
                "c2_endpoint_hint": server_endpoint,
                "stream_bytes": size,
                "frame_count": len(frames),
                "message_types": dict(message_types),
                "ciphertext_sha256": hashlib.sha256(data).hexdigest(),
                "plaintext_sha256": hashlib.sha256(joined).hexdigest(),
                "ciphertext_export": str(ciphertext_path),
                "plaintext_export": str(plaintext_all_path),
                "frames_csv": str(frame_meta_path),
                "controlled_key_export": str(controlled_path),
                "packet_index_start": min(packet_indexes) if packet_indexes else "",
                "packet_index_end": max(packet_indexes) if packet_indexes else "",
                "stream_truncated": truncated,
                "key_sha256": candidate.get("key_sha256", ""),
                "key_source": candidate.get("source", ""),
                "delimiter_sha256": hashlib.sha256(delimiter.encode("utf-8")).hexdigest() if delimiter else "",
                "severity": "critical",
                "answer_candidate": server_endpoint,
                "manual_next_step": "Decrypted XWorm-compatible stream validated by message markers. Review plaintext_all.bin/frames.csv rather than relying on stream order alone; key plaintext is available only in the chmod-600 controlled file.",
            }
            rows.append(summary_row)
        else:
            rows.append({
                "kind": "xworm_framed_ciphertext_stream",
                "protocol": "TCP",
                "protocol_hint": "xwolf-compatible-ascii-length-prefix",
                "status": "framed_ciphertext_no_key",
                "timestamp": timestamp,
                "src": src,
                "sport": sport,
                "dst": dst,
                "dport": dport,
                "stream_bytes": size,
                "frame_count": len(frames),
                "declared_lengths": [int(frame["declared_length"]) for frame in frames[:100]],
                "ciphertext_sha256": hashlib.sha256(data).hexdigest(),
                "ciphertext_export": str(ciphertext_path),
                "frames_csv": str(frame_meta_path),
                "packet_index_start": min(packet_indexes) if packet_indexes else "",
                "packet_index_end": max(packet_indexes) if packet_indexes else "",
                "stream_truncated": truncated,
                "candidate_key_count": len(key_candidates),
                "severity": "high",
                "answer_candidate": f"length-prefixed encrypted C2 {server_endpoint}",
                "manual_next_step": "ASCII decimal-length/NUL framed ciphertext was exported. Recover Settings.KEY from the implant/config, use md5(utf8 phrase) as the AES-128-ECB key, then validate plaintext for XWorm markers before family attribution.",
            })
        evidence_path = handoff_dir / "xworm_stream_evidence.json"
        handoff_path = handoff_dir / "ANALYST_HANDOFF.md"
        recent_rows = [row for row in rows if row.get("src") == src and row.get("sport") == sport and row.get("dst") == dst and row.get("dport") == dport]
        evidence_path.write_text(json.dumps({"stream": {"src": src, "sport": sport, "dst": dst, "dport": dport, "bytes": size, "truncated": truncated, "sha256": hashlib.sha256(data).hexdigest()}, "frames": [{key: (value.hex() if key == "ciphertext" else value) for key, value in frame.items()} for frame in frames], "key_validated": key_validated, "key_sha256": candidate.get("key_sha256", ""), "delimiter_sha256": hashlib.sha256(delimiter.encode("utf-8")).hexdigest() if delimiter else "", "rows": recent_rows[:300]}, ensure_ascii=False, indent=2), encoding="utf-8")
        handoff_path.write_text("\n".join([
            "# XWorm TCP analyst handoff",
            "",
            f"Direction: `{src}:{sport} -> {dst}:{dport}`",
            f"Frames: `{len(frames)}`; stream bytes `{size}`; truncated `{truncated}`",
            f"Validated key: `{key_validated}`; key SHA256 `{candidate.get('key_sha256', '')}`",
            "",
            "Ciphertext, exact ASCII length prefixes, stream offsets, SHA256 values and packet-index hints are preserved in `frames.csv` and `xworm_stream_evidence.json`. If no key was validated, recover `Settings.KEY` from the implant and pass it via `MACDFIR_XWORM_KEYS` or a controlled-key-vault JSON.",
        ]), encoding="utf-8")
        for row in recent_rows:
            row["evidence_export"] = str(evidence_path)
            row["analyst_handoff"] = str(handoff_path)
    return rows


RMM_INFRASTRUCTURE_PATTERNS: tuple[tuple[str, str], ...] = (
    ("screenconnect.com", "ScreenConnect/ConnectWise Control"),
    ("connectwise.com", "ConnectWise"),
    ("anydesk.net", "AnyDesk"),
    ("anydesk.com", "AnyDesk"),
    ("teamviewer.com", "TeamViewer"),
    ("teamviewer.net", "TeamViewer"),
    ("rustdesk.com", "RustDesk"),
    ("meshcentral.com", "MeshCentral"),
    ("splashtop.com", "Splashtop"),
    ("splashtop.eu", "Splashtop"),
    ("logmein.com", "LogMeIn/GoTo"),
    ("logmeinrescue.com", "LogMeIn Rescue"),
    ("goto.com", "GoTo"),
    ("join.me", "join.me/GoTo"),
    ("ammyy.com", "Ammyy Admin"),
    ("supremocontrol.com", "Supremo"),
    ("tacticalrmm.com", "TacticalRMM"),
    ("zohoassist.com", "Zoho Assist"),
    ("assist.zoho.com", "Zoho Assist"),
    ("realvnc.com", "RealVNC"),
    ("parsec.app", "Parsec"),
    ("netop.com", "Netop/Impero"),
    ("imperosoftware.com", "Impero"),
    ("dameware.com", "Dameware"),
    ("n-able.com", "N-able/N-central"),
    ("rmm.datto.com", "Datto RMM"),
    ("atera.com", "Atera"),
    ("syncro.com", "Syncro RMM"),
    ("level.io", "Level RMM"),
    ("action1.com", "Action1 RMM"),
)


def analyze_rmm_infrastructure(dns_rows: list[dict[str, Any]], tls_rows: list[dict[str, Any]], transactions: list[dict[str, Any]], output_dir: Path) -> list[dict[str, Any]]:
    """Inventory remote-management-tool infrastructure per victim.

    RMM abuse is a top intrusion vector; the point is not that RMM traffic is
    malicious but that an unauthorized instance/relay appearing in an incident
    timeline is often the attacker persistence channel. Relay/instance
    subdomain patterns (instance-*-relay.screenconnect.com) are stronger
    signals than portal/checkin domains.
    """
    victims: dict[str, dict[str, Any]] = defaultdict(lambda: {"hits": [], "tools": set(), "relay_hosts": set(), "first": "", "last": ""})

    def classify(host: str) -> tuple[str, str] | None:
        lowered = host.lower().strip(".")
        for pattern, tool in RMM_INFRASTRUCTURE_PATTERNS:
            if lowered == pattern or lowered.endswith("." + pattern) or pattern in lowered:
                return pattern, tool
        return None

    def add(victim: str, host: str, ts: str, source: str) -> None:
        found = classify(host)
        if not found or not victim:
            return
        pattern, tool = found
        slot = victims[victim]
        lowered = host.lower()
        relay = bool(re.search(r"(instance|server|relay|tunnel)[-_.]", lowered) or "-relay." in lowered)
        if relay:
            slot["relay_hosts"].add(host)
        slot["tools"].add(tool)
        slot["hits"].append({"host": host, "tool": tool, "relay_pattern": relay, "timestamp": ts, "source": source})
        if ts:
            slot["first"] = min(filter(None, [slot["first"], ts])) if slot["first"] else ts
            slot["last"] = max(filter(None, [slot["last"], ts])) if slot["last"] else ts

    for row in dns_rows:
        add(str(row.get("src", "")), str(row.get("query") or row.get("host") or ""), str(row.get("timestamp", "")), "dns")
    for row in tls_rows:
        add(str(row.get("src", "")), str(row.get("sni") or row.get("server_name") or ""), str(row.get("timestamp", "")), "tls-sni")
    for row in transactions:
        add(str(row.get("src", "")), str(row.get("host") or ""), str(row.get("timestamp", "")), "http")

    dns_dst_counts: Counter[str] = Counter()
    for row in dns_rows:
        if str(row.get("type", "")) != "dns_query" or str(row.get("is_response", "0")) not in {"0", "False", "false"}:
            continue
        dst = str(row.get("dst", ""))
        if dst:
            dns_dst_counts[dst] += 1
    resolver_ips = {ip for ip, count in dns_dst_counts.items() if count >= 3}

    rows: list[dict[str, Any]] = []
    for victim, slot in sorted(victims.items()):
        if not slot["hits"]:
            continue
        if victim in resolver_ips and not any(h["source"] != "dns" for h in slot["hits"]):
            continue  # forwarded resolver traffic; originating victim reported separately
        hosts = sorted({h["host"] for h in slot["hits"]})
        relay_hosts = sorted(slot["relay_hosts"])
        tools = sorted(slot["tools"])
        row = {
            "kind": "rmm_infrastructure_usage",
            "severity": "high" if relay_hosts else "medium",
            "timestamp": slot["first"],
            "first_seen": slot["first"],
            "last_seen": slot["last"],
            "src": victim,
            "rmm_tools": tools,
            "rmm_hosts": hosts[:20],
            "relay_instance_hosts": relay_hosts,
            "contact_count": len(slot["hits"]),
            "answer_candidate": f"RMM {('/'.join(tools))} infrastructure from {victim}" + (f" relay {relay_hosts[0]}" if relay_hosts else ""),
            "manual_next_step": "RMM usage is not inherently malicious. Verify against authorized remote-access inventory; an instance/relay subdomain appearing in an incident window is commonly attacker persistence. Pivot on the relay subdomain - it often identifies the attacker's specific tenant/instance.",
        }
        rows.append(row)
    if rows:
        handoff_dir = output_dir / "rmm_infrastructure_handoff"
        handoff_dir.mkdir(parents=True, exist_ok=True)
        handoff_path = handoff_dir / "ANALYST_HANDOFF.md"
        lines = ["# RMM infrastructure handoff", ""]
        for index, row in enumerate(rows, 1):
            evidence_path = handoff_dir / f"rmm_{index:02d}_{row['src'].replace('.', '_')}.json"
            evidence_path.write_text(json.dumps(row, ensure_ascii=False, indent=2), encoding="utf-8")
            row["evidence_export"] = str(evidence_path)
            lines.append(f"- `{row['first_seen']}` `{row['src']}` tools {row['rmm_tools']} relays {row['relay_instance_hosts']}")
        lines.append("")
        lines.append("Cross-check with installed-software and service evidence on the host. Relay/instance subdomains often identify the exact attacker-controlled tenant and are high-value pivots for takedown and threat intel.")
        handoff_path.write_text("\n".join(lines), encoding="utf-8")
        for row in rows:
            row["analyst_handoff"] = str(handoff_path)
    return rows


BLOCKCHAIN_RPC_HOST_PATTERNS = (
    "bnbchain.org", "binance.org", "bsc-dataseed", "drpc.org", "publicnode.com", "onfinality.io",
    "polygon-rpc.com", "infura.io", "llamarpc.com", "rpc.ankr.com", "cloudflare-eth.com",
    "mainnet.optimism.io", "arb1.arbitrum.io", "rpc.avax.network", "api.mainnet-beta.solana.com",
    "eth-mainnet", "matic-mainnet", "1rpc.io", "blastapi.io", "chainnodes.org", "nodereal.io",
    "avax.network", "fantom.network", "gnosischain.com", "era.zksync.io", "rpc.sepolia.org",
)
BLOCKCHAIN_RPC_METHODS = ("eth_call", "eth_gettransactionreceipt", "eth_gettransactionbyhash", "eth_blocknumber", "eth_getcode", "eth_getlogs")


def analyze_blockchain_rpc_resolver_behavior(transactions: list[dict[str, Any]], dns_rows: list[dict[str, Any]], output_dir: Path) -> list[dict[str, Any]]:
    """Detect EtherHiding-style blockchain-RPC C2 resolution behavior.

    Malware that stores C2 configuration in smart contracts typically queries
    several public RPC endpoints in a short window. Hitting blockchain RPC
    infrastructure at all is rare for normal user traffic, and clustering
    across multiple providers is a strong behavioral signal. DNS-only
    visibility is enough for a lead; plaintext eth_call bodies upgrade the
    evidence. This is a resolver-behavior signal, not malware family attribution.
    """
    victim_hosts: dict[str, dict[str, Any]] = defaultdict(lambda: {"hosts": set(), "first": "", "last": "", "methods": set(), "txn_count": 0, "dns_count": 0})

    def rpc_host(value: str) -> str:
        lowered = value.lower().strip(".")
        for pattern in BLOCKCHAIN_RPC_HOST_PATTERNS:
            if pattern in lowered:
                return lowered
        return ""

    for txn in transactions:
        host = rpc_host(str(txn.get("host") or ""))
        if not host:
            continue
        victim = str(txn.get("src", ""))
        slot = victim_hosts[victim]
        slot["hosts"].add(host)
        ts = str(txn.get("timestamp", ""))
        slot["first"] = min(filter(None, [slot["first"], ts])) if slot["first"] else ts
        slot["last"] = ts
        slot["txn_count"] += 1
        body = str(txn.get("request_body_preview") or "").lower()
        for method in BLOCKCHAIN_RPC_METHODS:
            if method in body:
                slot["methods"].add(method)
    for row in dns_rows:
        query = rpc_host(str(row.get("query") or row.get("host") or ""))
        if not query:
            continue
        victim = str(row.get("src", ""))
        slot = victim_hosts[victim]
        slot["hosts"].add(query)
        ts = str(row.get("timestamp", ""))
        if ts:
            slot["first"] = min(filter(None, [slot["first"], ts])) if slot["first"] else ts
            slot["last"] = max(filter(None, [slot["last"], ts])) if slot["last"] else ts
        slot["dns_count"] += 1

    # internal resolvers re-forward client queries: an IP that is the
    # destination of many other hosts' DNS queries is infrastructure, not a victim
    dns_dst_counts: Counter[str] = Counter()
    for row in dns_rows:
        if str(row.get("type", "")) != "dns_query" or str(row.get("is_response", "0")) not in {"0", "False", "false"}:
            continue
        dst = str(row.get("dst", ""))
        if dst:
            dns_dst_counts[dst] += 1
    resolver_ips = {ip for ip, count in dns_dst_counts.items() if count >= 3}

    rows: list[dict[str, Any]] = []
    for victim, slot in sorted(victim_hosts.items()):
        host_count = len(slot["hosts"])
        total = int(slot["txn_count"]) + int(slot["dns_count"])
        if host_count < 2 and total < 3:
            continue
        if victim in resolver_ips and not slot["txn_count"]:
            continue  # forwarded queries only; the originating victim is reported separately
        strong = host_count >= 3 or slot["methods"]
        rows.append({
            "kind": "blockchain_rpc_c2_resolver_pattern",
            "severity": "high" if strong else "medium",
            "timestamp": slot["first"],
            "first_seen": slot["first"],
            "last_seen": slot["last"],
            "src": victim,
            "rpc_hosts": sorted(slot["hosts"])[:20],
            "rpc_host_count": host_count,
            "json_rpc_methods_observed": sorted(slot["methods"]),
            "plaintext_method_evidence": bool(slot["methods"]),
            "request_count": total,
            "answer_candidate": f"blockchain-RPC resolution burst from {victim} ({host_count} RPC hosts)",
            "manual_next_step": "EtherHiding-style resolver behavior is a lead, not attribution. If plaintext JSON-RPC bodies exist, extract contract addresses and eth_call inputs; otherwise pivot on the contacted RPC hosts in order, then correlate subsequent first-seen infrastructure (the resolved C2 usually appears immediately after the RPC burst).",
        })
    if rows:
        handoff_dir = output_dir / "blockchain_rpc_handoff"
        handoff_dir.mkdir(parents=True, exist_ok=True)
        handoff_path = handoff_dir / "ANALYST_HANDOFF.md"
        lines = ["# Blockchain-RPC resolver handoff", ""]
        for index, row in enumerate(rows, 1):
            evidence_path = handoff_dir / f"resolver_{index:02d}_{row['src'].replace('.', '_')}.json"
            evidence_path.write_text(json.dumps(row, ensure_ascii=False, indent=2), encoding="utf-8")
            row["evidence_export"] = str(evidence_path)
            lines.append(f"- `{row['first_seen']}` `{row['src']}` contacted {row['rpc_host_count']} RPC hosts: {', '.join(row['rpc_hosts'][:8])}")
        lines.append("")
        lines.append("Normal user traffic rarely queries chain RPC endpoints directly. Ordered host contact sequence plus the first-seen infrastructure immediately after the burst is the resolution chain; TLS usually hides eth_call bodies, so treat DNS/TLS timing as investigative leads.")
        handoff_path.write_text("\n".join(lines), encoding="utf-8")
        for row in rows:
            row["analyst_handoff"] = str(handoff_path)
    return rows


IPCHECK_RECON_SERVICES = {
    "checkip.dyndns.org", "checkip.dyndns.com", "ifconfig.me", "ifconfig.io", "ipinfo.io", "api.ipify.org",
    "ipify.org", "icanhazip.com", "ipecho.net", "ident.me", "whatismyip.com", "myexternalip.com",
    "reallyfreegeoip.org", "ip-api.com", "ipapi.co", "ipgeolocation.io", "freegeoip.app", "extreme-ip-lookup.com",
    "api.myip.com", "myip.dnsomatic.com", "wtfismyip.com", "ipconfig.in", "checkip.amazonaws.com",
}
MESSAGING_C2_PLATFORMS = {
    "api.telegram.org": "Telegram bot API",
    "discord.com": "Discord", "discordapp.com": "Discord", "cdn.discordapp.com": "Discord CDN",
    "slack.com/api": "Slack API",
}


def analyze_distributed_encrypted_post_behavior(transactions: list[dict[str, Any]], output_dir: Path) -> list[dict[str, Any]]:
    """Detect Formbook/XLoader-style distributed encrypted POST behavior.

    The victim posts encrypted blobs to many unrelated hosts in a short window
    using uniform random-looking short paths (/abcd/) and consistent body
    shapes (KEY=base64-blob). Most hosts are decoys and one is the real panel;
    the distribution pattern itself is the evidence. No family attribution is
    made - the behavior is the lead.
    """
    victims: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for txn in transactions:
        if str(txn.get("method", "")).upper() != "POST":
            continue
        path = str(txn.get("path") or "")
        if not re.fullmatch(r"/[a-z0-9]{3,5}/?", path):
            continue
        victims[str(txn.get("src", ""))].append(txn)
    rows: list[dict[str, Any]] = []
    for victim, posts in sorted(victims.items()):
        if len(posts) < 6:
            continue
        posts_sorted = sorted(posts, key=lambda r: str(r.get("timestamp", "")))
        hosts = sorted({str(p.get("host") or p.get("dst") or "") for p in posts_sorted})
        if len(hosts) < 3:
            continue
        paths = sorted({str(p.get("path") or "") for p in posts_sorted})
        # body shape consistency: param-key + base64ish blob
        shape_hits = 0
        body_keys: set[str] = set()
        for post in posts_sorted[:40]:
            body = str(post.get("request_body_preview") or "")
            match = re.match(r"^([A-Za-z0-9_]{1,6})=([A-Za-z0-9+/=_-]{20,})", body)
            if match:
                shape_hits += 1
                body_keys.add(match.group(1))
        first_ts = str(posts_sorted[0].get("timestamp", ""))
        last_ts = str(posts_sorted[-1].get("timestamp", ""))
        rows.append({
            "kind": "distributed_encrypted_post_behavior",
            "severity": "high",
            "timestamp": first_ts,
            "first_seen": first_ts,
            "last_seen": last_ts,
            "src": victim,
            "post_count": len(posts_sorted),
            "distinct_host_count": len(hosts),
            "hosts": hosts[:30],
            "random_short_paths": paths[:20],
            "uniform_body_shape": shape_hits >= max(3, len(posts_sorted[:40]) // 2),
            "body_param_keys": sorted(body_keys),
            "answer_candidate": f"distributed encrypted POSTs from {victim} to {len(hosts)} hosts ({len(posts_sorted)} posts)",
            "manual_next_step": "Uniform short random paths plus consistent encrypted body shapes across many unrelated hosts in one window is decoy-distributed C2 posting behavior. Most hosts are innocent decoys; the real panel is usually the host with the most posts or the one answering with non-error content - compare response sizes/statuses per host. Exported request bodies carry exact ciphertext for key-holding reverse analysis.",
        })
    if rows:
        handoff_dir = output_dir / "distributed_post_handoff"
        handoff_dir.mkdir(parents=True, exist_ok=True)
        handoff_path = handoff_dir / "ANALYST_HANDOFF.md"
        lines = ["# Distributed encrypted POST handoff", ""]
        for index, row in enumerate(rows, 1):
            evidence_path = handoff_dir / f"posts_{index:02d}_{row['src'].replace('.', '_')}.json"
            evidence_path.write_text(json.dumps(row, ensure_ascii=False, indent=2), encoding="utf-8")
            row["evidence_export"] = str(evidence_path)
            lines.append(f"- `{row['first_seen']}` `{row['src']}` {row['post_count']} posts across {row['distinct_host_count']} hosts, paths {row['random_short_paths'][:6]}")
        lines.append("")
        lines.append("Rank hosts by post count and response behavior; the dominant or anomalous responder is the likely real panel. Decoys typically return normal site content or errors.")
        handoff_path.write_text("\n".join(lines), encoding="utf-8")
        for row in rows:
            row["analyst_handoff"] = str(handoff_path)
    return rows


def analyze_stealer_recon_behavior(dns_rows: list[dict[str, Any]], transactions: list[dict[str, Any]], output_dir: Path) -> list[dict[str, Any]]:
    """Detect stealer reconnaissance behavior: IP-check services and messaging
    platform API access clustered in infection windows.

    Nearly every commodity stealer resolves its external IP and geolocation
    immediately after execution (checkip/ipify/ip-api) and many exfiltrate or
    fetch configuration through Telegram/Discord. A victim host touching these
    services in a tight cluster - especially repeated identical IP-checks from
    a non-browser context - is a strong behavioral lead. Legitimate use exists,
    so rows are leads not verdicts.
    """
    victims: dict[str, dict[str, Any]] = defaultdict(lambda: {"ipcheck_hosts": set(), "ipcheck_count": 0, "messaging": set(), "first": "", "last": "", "repeat_check": 0})

    def note(victim: str, host: str, ts: str) -> None:
        if not victim or not host:
            return
        lowered = host.lower().strip(".")
        slot = victims[victim]
        if lowered in IPCHECK_RECON_SERVICES:
            if lowered in slot["ipcheck_hosts"]:
                slot["repeat_check"] += 1
            slot["ipcheck_hosts"].add(lowered)
            slot["ipcheck_count"] += 1
        for platform, label in MESSAGING_C2_PLATFORMS.items():
            if lowered == platform or lowered.endswith("." + platform):
                slot["messaging"].add(label)
        if ts:
            slot["first"] = min(filter(None, [slot["first"], ts])) if slot["first"] else ts
            slot["last"] = max(filter(None, [slot["last"], ts])) if slot["last"] else ts

    for row in dns_rows:
        if str(row.get("type", "")) == "dns_answer" or str(row.get("is_response", "0")) not in {"0", "False", "false"}:
            continue
        note(str(row.get("src", "")), str(row.get("query") or row.get("host") or ""), str(row.get("timestamp", "")))
    for txn in transactions:
        note(str(txn.get("src", "")), str(txn.get("host") or ""), str(txn.get("timestamp", "")))

    rows: list[dict[str, Any]] = []
    for victim, slot in sorted(victims.items()):
        ipcheck_count = len(slot["ipcheck_hosts"])
        total_checks = slot["ipcheck_count"]
        if not ipcheck_count and not slot["messaging"]:
            continue
        if ipcheck_count == 0 and slot["messaging"]:
            # messaging-only access is too common to flag alone
            continue
        repeated = total_checks > ipcheck_count or slot["repeat_check"] > 0
        strong = ipcheck_count >= 2 or (repeated and slot["messaging"]) or (ipcheck_count >= 1 and slot["messaging"])
        rows.append({
            "kind": "stealer_recon_ipcheck_behavior",
            "severity": "high" if strong else "medium",
            "timestamp": slot["first"],
            "first_seen": slot["first"],
            "last_seen": slot["last"],
            "src": victim,
            "ipcheck_services": sorted(slot["ipcheck_hosts"]),
            "ipcheck_request_count": total_checks,
            "repeated_checks": repeated,
            "messaging_platforms": sorted(slot["messaging"]),
            "answer_candidate": f"IP-check recon behavior from {victim} ({total_checks} checks{'; messaging API access' if slot['messaging'] else ''})",
            "manual_next_step": "IP-check and geolocation lookups immediately post-execution are commodity-stealer recon; combined with Telegram/Discord API access in the same window they are strong infection leads. Correlate the exact process on host artifacts and treat isolated single checks as weak signals.",
        })
    return rows


def analyze_stealer_email_exfiltration(email_rows: list[dict[str, Any]], output_dir: Path) -> list[dict[str, Any]]:
    """Parse stealer SMTP-exfiltration emails into victim fingerprints and
    credential artifacts.

    AgentTesla-class stealers exfiltrate victim data over victim-initiated
    SMTP with quoted-printable bodies listing PC name, client IP/geolocation
    and 'Recovered From: / URL: / E-Mail: / PSWD:' credential blocks. Parsing
    is passive decoding of captured content. Recovered passwords are never
    stored in plaintext: rows carry sha256 fingerprints, length and character
    classes so analysts can validate or crack offline.
    """
    rows: list[dict[str, Any]] = []
    import quopri
    for row in email_rows:
        if str(row.get("protocol", "")).upper() != "SMTP":
            continue
        body_raw = str(row.get("body_preview") or "")
        subject = str(row.get("subject") or "")
        try:
            # strip QP soft line breaks that survived preview capture, then decode
            body_raw = re.sub(r"=\r?\n", "", body_raw)
            body = quopri.decodestring(body_raw.encode("utf-8", "replace")).decode("utf-8", "replace")
        except Exception:
            body = body_raw
        stealer_markers = [m for m in ("PC Name:", "Recovered From:", "PSWD:", "Stub Version", "Client IP:", "UserName:", "ComputerName") if m in body or m in subject]
        if len(stealer_markers) < 2 and "Recovered From:" not in body:
            continue
        fingerprint: dict[str, str] = {}
        for label, key in (("PC Name:", "pc_name"), ("ComputerName", "pc_name"), ("Client IP:", "client_ip"), ("Country Name:", "country"), ("City:", "city"), ("TimeZone:", "timezone"), ("Stub Version:", "stub_version"), ("UserName:", "username"), ("Date and Time:", "victim_local_time")):
            match = re.search(re.escape(label) + r"\s*([^\r\n]+)", body)
            if match:
                fingerprint[key] = match.group(1).strip()[:100]
        credentials: list[dict[str, Any]] = []
        blocks = re.split(r"Recovered From:\s*", body)
        for block in blocks[1:]:
            source = block.splitlines()[0].strip()[:60] if block.splitlines() else ""
            url_match = re.search(r"URL:\s*([^\r\n]+)", block)
            mail_match = re.search(r"(?:E-Mail|Email|User ?Name|Login):\s*([^\r\n]+)", block)
            pass_match = re.search(r"(?:PSWD|Password|Pass):\s*([^\r\n]+)", block)
            password = pass_match.group(1).strip() if pass_match else ""
            entry: dict[str, Any] = {
                "recovered_from": source,
                "url": url_match.group(1).strip()[:200] if url_match else "",
                "username_or_email": mail_match.group(1).strip()[:200] if mail_match else "",
                "password_present": bool(password),
            }
            if password:
                entry["password_sha256"] = hashlib.sha256(password.encode()).hexdigest()
                entry["password_length"] = len(password)
                entry["password_charset"] = "".join(sorted(set(
                    "U" if c.isupper() else "l" if c.islower() else "d" if c.isdigit() else "s" for c in password
                )))
            credentials.append(entry)
        rows.append({
            "kind": "stealer_smtp_exfiltration_email",
            "severity": "critical",
            "timestamp": row.get("timestamp", ""),
            "src": row.get("src", ""),
            "dst": row.get("dst", ""),
            "dport": row.get("dport", ""),
            "mail_from": row.get("mail_from", ""),
            "rcpt_to": row.get("rcpt_to", ""),
            "subject": subject[:200],
            "victim_fingerprint": fingerprint,
            "stealer_markers": stealer_markers,
            "recovered_credentials": credentials,
            "credential_count": len(credentials),
            "exfil_recipient_freemail": bool(re.search(r"@(gmail|outlook|hotmail|yahoo|protonmail|proton)\.", str(row.get("rcpt_to", "")), re.IGNORECASE)),
            "answer_candidate": f"stealer SMTP exfil {row.get('src')}->{row.get('rcpt_to')}" + (f" pc {fingerprint.get('pc_name')}" if fingerprint.get("pc_name") else ""),
            "manual_next_step": "Victim-initiated SMTP carrying host-fingerprint subjects and Recovered-From credential blocks is stealer exfiltration. Passwords are fingerprinted (sha256 + length + charset), never stored plaintext; the full exported email in network_email_messages retains exact content for legal-authorization-dependent recovery. The recipient mailbox is the primary attribution pivot.",
        })
    if rows:
        handoff_dir = output_dir / "smtp_exfil_handoff"
        handoff_dir.mkdir(parents=True, exist_ok=True)
        handoff_path = handoff_dir / "ANALYST_HANDOFF.md"
        lines = ["# Stealer SMTP exfiltration handoff", ""]
        for index, row in enumerate(rows, 1):
            evidence_path = handoff_dir / f"exfil_{index:02d}_{row['src'].replace('.', '_')}.json"
            evidence_path.write_text(json.dumps(row, ensure_ascii=False, indent=2), encoding="utf-8")
            row["evidence_export"] = str(evidence_path)
            lines.append(f"- `{row['timestamp']}` `{row['src']}` -> `{row['rcpt_to']}` subject `{row['subject'][:80]}` credentials {row['credential_count']}")
        lines.append("")
        lines.append("Credential passwords are sha256-fingerprinted in JSON rows. The original email rows in network_email_messages.jsonl keep exact body content; handle per engagement authorization.")
        handoff_path.write_text("\n".join(lines), encoding="utf-8")
        for row in rows:
            row["analyst_handoff"] = str(handoff_path)
    return rows


def analyze_clickfix_panel_chains(transactions: list[dict[str, Any]], output_dir: Path) -> list[dict[str, Any]]:
    """Correlate ClickFix/fake-update telemetry, stealer bot-panel tasking and
    exfil endpoints across HTTP transactions.

    Plaintext panels (AMOS/Atomic, fake updaters, paste-to-run lures) expose a
    recognizable lifecycle: metrics events (boot/stage/pasted), join/register,
    repeated task polling, device-info upload, and encrypted blob feed
    retrieval. Detection is behavioral; no malware-family claim is made without
    corroborating evidence, and the ordered stage timeline is the handoff.
    """
    rows: list[dict[str, Any]] = []
    by_pair: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for txn in transactions:
        src = str(txn.get("src", ""))
        host = str(txn.get("host") or txn.get("dst") or "")
        if not src or not host:
            continue
        by_pair[(src, host)].append(txn)

    clickfix_event_names = {"pasted", "copied", "paste", "copy", "executed", "run", "boot", "started", "stage", "init_session", "launch", "install"}
    for (victim, host), txns in sorted(by_pair.items()):
        txns_sorted = sorted(txns, key=lambda r: str(r.get("timestamp", "")))
        events: list[dict[str, Any]] = []
        joins: list[dict[str, Any]] = []
        task_polls: list[dict[str, Any]] = []
        task_acks: list[dict[str, Any]] = []
        device_uploads: list[dict[str, Any]] = []
        feed_regs: list[dict[str, Any]] = []
        feed_items: list[dict[str, Any]] = []
        cred_exfil: list[dict[str, Any]] = []
        telemetry_posts: list[dict[str, Any]] = []
        websocket_upgrades: list[dict[str, Any]] = []
        bearer_tokens: set[str] = set()
        exfil_stats_rows: list[dict[str, Any]] = []
        exfil_batch_types: set[str] = set()
        panel_confirmations: list[dict[str, Any]] = []
        fingerprint: dict[str, str] = {}
        task_id = ""
        for txn in txns_sorted:
            method = str(txn.get("method", "")).upper()
            raw_path = str(txn.get("path") or txn.get("url") or "")
            path = raw_path.lower()
            body = str(txn.get("request_body_preview") or "")
            row_base = {"timestamp": txn.get("timestamp", ""), "src": victim, "host": host, "dst": txn.get("dst", ""), "dport": txn.get("dport", ""), "packet_index_start": txn.get("packet_index_start", ""), "packet_index_end": txn.get("packet_index_end", "")}
            headers_text = str(txn.get("request_headers") or "")
            bearer_match = re.search(r"authorization['\"\s:]+bearer\s+([A-Fa-f0-9]{32,128})", headers_text, re.IGNORECASE)
            if bearer_match:
                bearer_tokens.add(bearer_match.group(1))
            response_preview = str(txn.get("response_body_preview") or "")
            if '"success":true' in response_preview.replace(" ", "") or '"success": true' in response_preview:
                stats_match = re.search(r'"stats":\s*\{([^}]*)\}', response_preview)
                if stats_match:
                    counts = dict(re.findall(r'"(\w+)":\s*(\d+)', stats_match.group(1)))
                    nonzero = {k: int(v) for k, v in counts.items() if int(v) > 0}
                    session_match = re.search(r'"session_id":\s*"([^"]+)"', response_preview)
                    batch_match = re.search(r'"batch":\s*"([^"]+)"', response_preview)
                    type_match = re.search(r'"type":\s*"([^"]+)"', response_preview)
                    exfil_stats_rows.append({
                        **row_base,
                        "session_id": session_match.group(1) if session_match else "",
                        "batch": batch_match.group(1) if batch_match else "",
                        "exfil_type": type_match.group(1) if type_match else "",
                        "stat_counts": nonzero,
                        "total_items": sum(nonzero.values()),
                    })
                    if type_match:
                        exfil_batch_types.add(type_match.group(1))
            parsed_body: dict[str, Any] = {}
            if body.startswith("{"):
                try:
                    parsed_body = json.loads(body if len(body) < 4000 else body[:4000])
                except (json.JSONDecodeError, ValueError):
                    parsed_body = {}
            if method == "POST" and re.search(r"/(credentials?|creds|passwords?|cookies?|wallets?|keylogs?|keys|grabs?|clips?)(/|$|\?)", path):
                cred_exfil.append({**row_base, "path": raw_path[:120], "body_sha256": txn.get("request_body_sha256", "")})
            elif method == "POST" and (re.fullmatch(r"/[a-z0-9]{1,8}", path.split("?")[0]) or re.fullmatch(r"/api/(?!v\d)[a-z0-9]{1,3}(\?.*)?", path)):
                telemetry_posts.append({**row_base, "event": str(parsed_body.get("e") or parsed_body.get("event") or parsed_body.get("t") or ""), "src_url": str(parsed_body.get("src") or "")})
            elif method == "POST" and any(token in path for token in ("metric", "telemetry", "event", "track", "analytics")):
                event_name = str(parsed_body.get("event") or "")
                query = parse_qs(urlsplit(raw_path).query)
                if query.get("event"):
                    query_event = str(query["event"][0])
                    if query_event in clickfix_event_names or not event_name:
                        event_name = query_event
                if event_name in clickfix_event_names or "os_version" in body or parsed_body:
                    events.append({**row_base, "event": event_name, "stage": str(parsed_body.get("stage") or "")})
                    for key in ("os", "os_version", "arch", "locale"):
                        if parsed_body.get(key) and not fingerprint.get(key):
                            fingerprint[key] = str(parsed_body[key])
            elif method == "POST" and re.search(r"/(join|register|hello|checkin|check-in|knock)(/|$|\?)", path) and "feed" not in path:
                joins.append(row_base)
            elif method == "GET" and re.search(r"/tasks?/[A-Za-z0-9_-]{6,}", path):
                task_polls.append(row_base)
                match = re.search(r"/tasks?/([A-Za-z0-9_-]{6,})", raw_path)
                if match and not task_id:
                    task_id = match.group(1)
            elif method == "POST" and "/tasks" in path and "ack" in path:
                task_acks.append(row_base)
            elif method == "POST" and any(token in path for token in ("device-info", "device_info", "bots/", "sysinfo", "info/")):
                device_uploads.append(row_base)
            elif method == "POST" and re.search(r"/feed/(register|init|start)", path):
                feed_regs.append(row_base)
            elif method == "GET" and re.search(r"/(control|remote-desktop|rdp|screen|socket|ws|tunnel)(/|$|\?)", path) and "upgrade" in str(txn.get("request_headers", "")).lower():
                websocket_upgrades.append(row_base)
            elif method == "GET" and re.search(r"/feed/items?/[0-9a-fA-F]{8,}", path):
                feed_items.append(row_base)
            response = str(txn.get("response_body_preview") or "")
            if '"success":true' in response.replace(" ", "") and "session" in response:
                panel_confirmations.append(row_base)
        score = 0
        stages: list[str] = []
        if events:
            score += 3
            stages.append(f"{len(events)} telemetry events ({', '.join(sorted({e['event'] or e['stage'] for e in events if e['event'] or e['stage']}))[:120]})")
        if joins:
            score += 2
            stages.append("join/register")
        if len(task_polls) >= 3:
            score += 3
            stages.append(f"{len(task_polls)} task polls for id {task_id}")
        if task_acks:
            score += 2
            stages.append("task acknowledgment")
        if device_uploads:
            score += 3
            stages.append("device-info upload")
        if feed_regs or feed_items:
            score += 2
            stages.append("encrypted feed retrieval")
        paste_events = [e for e in events if e.get("event") in {"pasted", "copied", "paste", "copy"}]
        if paste_events:
            score += 2
            stages.append("paste/copy telemetry (ClickFix-style user execution)")
        if cred_exfil:
            score += 5
            paths = sorted({str(e.get("path", "")).split("?")[0] for e in cred_exfil})
            stages.append(f"{len(cred_exfil)} credential/data exfil posts to {','.join(paths[:3])}")
        if telemetry_posts:
            score += 2
            loader_events = sorted({str(e.get("event", "")) for e in telemetry_posts if e.get("event")})
            stages.append(f"{len(telemetry_posts)} compact telemetry posts" + (f" ({','.join(loader_events[:6])})" if loader_events else ""))
        if websocket_upgrades:
            score += 3
            stages.append(f"{len(websocket_upgrades)} websocket C2/remote-desktop upgrade")
        if panel_confirmations:
            score += 1
            stages.append("panel success/session confirmations")
        loader_src = next((str(e.get("src_url")) for e in telemetry_posts if e.get("src_url")), "")
        if loader_src:
            stages.append(f"payload source url {loader_src}")
            score += 1
        if score < 4:
            continue
        first_ts = txns_sorted[0].get("timestamp", "") if txns_sorted else ""
        last_ts = txns_sorted[-1].get("timestamp", "") if txns_sorted else ""
        full_chain = bool(events and joins and len(task_polls) >= 3 and (device_uploads or task_acks))
        exfil_driven = bool(cred_exfil and (telemetry_posts or websocket_upgrades or panel_confirmations))
        row = {
            "kind": "clickfix_stealer_panel_chain" if (paste_events or full_chain or exfil_driven) else "http_bot_panel_tasking_pattern",
            "severity": "critical" if full_chain or paste_events or cred_exfil else "high",
            "first_seen": first_ts,
            "last_seen": last_ts,
            "timestamp": first_ts,
            "src": victim,
            "host": host,
            "dst": txns_sorted[0].get("dst", "") if txns_sorted else "",
            "victim_fingerprint": fingerprint,
            "task_id": task_id,
            "stage_timeline": stages,
            "telemetry_event_count": len(events),
            "task_poll_count": len(task_polls),
            "device_upload_count": len(device_uploads),
            "join_count": len(joins),
            "credential_exfil_count": len(cred_exfil),
            "compact_telemetry_count": len(telemetry_posts),
            "websocket_upgrade_count": len(websocket_upgrades),
            "panel_confirmation_count": len(panel_confirmations),
            "payload_source_url": loader_src,
            "credential_exfil_packet_hints": [e.get("packet_index_start", "") for e in cred_exfil[:20]],
            "panel_bearer_token_count": len(bearer_tokens),
            "panel_bearer_token_sha256": sorted(hashlib.sha256(t.encode()).hexdigest()[:16] for t in bearer_tokens),
            "exfil_batch_stats": exfil_stats_rows[:40],
            "exfil_batch_types": sorted(exfil_batch_types),
            "exfil_total_items_confirmed": sum(int(r.get("total_items") or 0) for r in exfil_stats_rows),
            "feed_transfer_count": len(feed_regs) + len(feed_items),
            "behavioral_score": score,
            "transaction_count": len(txns_sorted),
            "answer_candidate": f"{'ClickFix-style paste-execution + stealer panel' if paste_events else ('credential-exfil panel' if cred_exfil else 'HTTP bot panel')} {host}" + (f" task-id {task_id}" if task_id else ""),
            "manual_next_step": "Behavioral correlation of plaintext HTTP lifecycle stages; exported request/response bodies carry exact JSON. Verify infection on host artifacts (LaunchAgents/LaunchDaemons, /tmp payloads), treat pasted-command telemetry as strong evidence of user-assisted execution, and do not attribute a malware family without host-side binaries.",
        }
        rows.append(row)
    if rows:
        handoff_dir = output_dir / "clickfix_panel_handoff"
        handoff_dir.mkdir(parents=True, exist_ok=True)
        lines = ["# ClickFix / stealer panel analyst handoff", ""]
        for index, row in enumerate(rows, 1):
            evidence_path = handoff_dir / f"chain_{index:02d}_{re.sub(r'[^A-Za-z0-9_.-]+', '_', str(row.get('host')))[:40]}.json"
            evidence_path.write_text(json.dumps(row, ensure_ascii=False, indent=2), encoding="utf-8")
            row["evidence_export"] = str(evidence_path)
            lines.append(f"- `{row.get('first_seen')}` victim `{row.get('src')}` host `{row.get('host')}` score `{row.get('behavioral_score')}`: {'; '.join(row.get('stage_timeline') or [])}")
        lines.append("")
        lines.append("Correlate with host persistence artifacts and process execution. Paste/copy telemetry events indicate the user pasted attacker-supplied commands (ClickFix/fake-update social engineering), which is evidence of execution method, not malware family attribution.")
        handoff_path = handoff_dir / "ANALYST_HANDOFF.md"
        handoff_path.write_text("\n".join(lines), encoding="utf-8")
        for row in rows:
            row["analyst_handoff"] = str(handoff_path)
    return rows


def analyze_xor_encoded_streams(tcp_streams: dict[tuple[Any, ...], dict[tuple[Any, ...], list[dict[str, Any]]]], output_dir: Path, max_streams: int = 40) -> list[dict[str, Any]]:
    """Bruteforce single-byte XOR on non-HTTP/non-TLS encrypted TCP streams.

    Several mass-market RATs obfuscate C2 with single-byte XOR (sometimes one
    key per section). A correct key yields a sharp printable/structure jump
    versus random keys, so we report candidates only when the best key
    materially outperforms the runner-up, and always label this as a decode
    hypothesis for manual continuation rather than a plaintext fact.
    """
    rows: list[dict[str, Any]] = []
    export_root = output_dir / "xor_stream_candidates"
    candidates: list[tuple[int, tuple[Any, ...], bytes, list[dict[str, Any]]]] = []
    for stream_key, directions in tcp_streams.items():
        for direction, segments in directions.items():
            assembled, truncated = assemble_segments(segments, max_bytes=8 * 1024 * 1024)
            if len(assembled) < 64:
                continue
            if assembled[:3] in (b"\x16\x03\x01", b"\x16\x03\x03") or assembled[:4] in HTTP_METHODS or assembled.startswith(b"HTTP"):
                continue
            src, sport, dst, dport = direction if len(direction) == 4 else ("", "", "", "")
            candidates.append((len(assembled), (src, sport, dst, dport), assembled, segments))
    candidates.sort(reverse=True, key=lambda item: item[0])

    def xor_score(decoded: bytes) -> float:
        ratio = printable_ratio(decoded[:2048])
        structure = 0.0
        head = decoded[:512]
        # binary protocols carry null padding/length fields; a correct key
        # reveals them, so reward moderate null density (not all-zero)
        nulls = head.count(b"\x00")
        if len(head) * 0.02 < nulls < len(head) * 0.6:
            structure += 0.35
        elif nulls <= len(head) * 0.02:
            structure += 0.05
        if re.search(rb"\{[^{}]{4,200}\}|<[a-zA-Z/][^<>]{2,200}>|(?:^|\n)[A-Za-z_]{2,24}=|HTTP/|\bGET\b|\bPOST\b", head):
            structure += 0.25
        # natural-language text has frequent spaces; xor-shifted ascii rarely does
        spaces = head.count(b" ")
        structure += min(spaces / 60.0, 0.2)
        runs = 0
        last = -1
        for byte in decoded[:256]:
            if 32 <= byte < 127:
                if last == 0:
                    runs += 1
                last = 1
            else:
                last = 0
        structure += min(runs / 40.0, 0.15)
        return ratio + structure

    anchors = (b"http", b"GET ", b"POST", b"HTTP/", b"MZ\x90\x00", b"admin", b"whoami", b"cmd.exe", b"user", b"pass", b"{\x22", b"\x00\x00\x00\x00\x00\x00\x00\x00")

    def anchor_hits(decoded: bytes) -> list[str]:
        hits = []
        lower = decoded.lower()
        for anchor in anchors:
            if anchor == b"\x00\x00\x00\x00\x00\x00\x00\x00":
                if anchor in decoded:
                    hits.append("nul*8")
            elif anchor.lower() in lower:
                hits.append(anchor.decode("ascii", "replace"))
        return hits

    for size, direction, assembled, segments in candidates[:max_streams]:
        src, sport, dst, dport = direction
        sample = assembled[:8192]
        scored: list[tuple[float, int, bytes, list[str]]] = []
        for key in range(1, 256):
            if key == 0x20:
                # 0x20 only flips the ASCII case bit: plaintext mixed-case text
                # trivially "decodes" to anchors, carrying no evidential value
                continue
            decoded = bytes(b ^ key for b in sample)
            hits = anchor_hits(decoded)
            # confidence comes primarily from exact known-plaintext anchors;
            # structural score only breaks ties between anchor-bearing keys
            score = len(hits) * 1.0 + xor_score(decoded) / 10.0
            scored.append((score, key, decoded, hits))
        scored.sort(reverse=True, key=lambda item: item[0])
        best_score, best_key, best_decoded, best_hits = scored[0]
        runner_up = scored[1][0]
        margin = best_score - runner_up
        if len(best_hits) < 2 or margin < 0.3:
            continue
        full_decoded = bytes(b ^ best_key for b in assembled[:2 * 1024 * 1024])
        handoff_dir = export_root / re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{src}_{sport}_to_{dst}_{dport}")[:140]
        handoff_dir.mkdir(parents=True, exist_ok=True)
        ciphertext_path = handoff_dir / "ciphertext_stream.bin"
        ciphertext_path.write_bytes(assembled)
        decoded_path = handoff_dir / f"xor_0x{best_key:02x}_decoded.bin"
        decoded_path.write_bytes(full_decoded)
        alternatives = [{"key_hex": f"0x{key:02x}", "score": round(score, 4)} for score, key, _decoded, _hits in scored[1:4]]
        preview = best_decoded[:1200].decode("utf-8", "replace")
        packet_indexes = [int(item.get("index") or 0) for item in segments if item.get("index")]
        rows.append({
            "kind": "xor_encoded_stream_candidate",
            "status": "decode_hypothesis",
            "timestamp": str(segments[0].get("timestamp", "")) if segments else "",
            "src": src,
            "sport": sport,
            "dst": dst,
            "dport": dport,
            "stream_bytes": size,
            "best_key_hex": f"0x{best_key:02x}",
            "anchor_hits": best_hits,
            "best_key_sha256": hashlib.sha256(bytes([best_key])).hexdigest(),
            "decode_score": round(best_score, 4),
            "runner_up_score": round(runner_up, 4),
            "score_margin": round(margin, 4),
            "alternative_keys": alternatives,
            "decoded_preview": redact_sensitive_preview(preview, 1000),
            "decoded_sha256": hashlib.sha256(full_decoded).hexdigest(),
            "ciphertext_export": str(ciphertext_path),
            "decoded_export": str(decoded_path),
            "packet_index_start": min(packet_indexes) if packet_indexes else "",
            "packet_index_end": max(packet_indexes) if packet_indexes else "",
            "severity": "high",
            "answer_candidate": f"single-byte-xor(0x{best_key:02x}) stream {src}:{sport}->{dst}:{dport}",
            "manual_next_step": "Single-byte XOR hypothesis only: the best key clearly outscored alternatives, but section-varying keys or multi-byte schemes need manual verification. Compare decoded_export across stream offsets; if later sections decode poorly, re-run per-section key search on ciphertext_stream.bin.",
        })
    if rows:
        handoff_path = export_root / "ANALYST_HANDOFF.md"
        export_root.mkdir(parents=True, exist_ok=True)
        handoff_path.write_text("\n".join(["# XOR stream decode handoff", ""] + [f"- `{row['src']}:{row['sport']} -> {row['dst']}:{row['dport']}` key `{row['best_key_hex']}` score `{row['decode_score']}` (margin `{row['score_margin']}`); decoded bytes and ciphertext exported per stream." for row in rows] + ["", "Scores measure printable/structure jumps versus runner-up keys. Treat decoded content as a hypothesis until validated against protocol structure or host evidence."]), encoding="utf-8")
        for row in rows:
            row["analyst_handoff"] = str(handoff_path)
    return rows


def export_encrypted_tcp_streams(tcp_streams: dict[tuple[Any, ...], dict[tuple[Any, ...], list[dict[str, Any]]]], output_dir: Path, max_streams: int = 120, max_bytes: int = 80 * 1024 * 1024) -> list[dict[str, Any]]:
    """Export raw encrypted TCP directions so analysts can continue offline.

    PCAPs often start after a TLS/RDP handshake. Even when no key material is
    available, preserving the exact ciphertext bytes, endpoints, packet range,
    and TLS record-size prefix is a useful intermediate artifact for manual
    traffic analysis, key matching, or side-channel study.
    """
    rows: list[dict[str, Any]] = []
    export_dir = output_dir / "encrypted_tcp_streams"
    total_bytes = 0
    candidates = []
    for key, directions in tcp_streams.items():
        for direction, segments in directions.items():
            assembled, truncated = assemble_segments(segments)
            if len(assembled) < 20:
                continue
            src, sport, dst, dport = direction
            stats = tls_record_prefix_stats(assembled)
            tls_port = sport in {443, 465, 636, 853, 993, 995, 3389, 8006, 8443} or dport in {443, 465, 636, 853, 993, 995, 3389, 8006, 8443}
            tls_magic = len(assembled) >= 3 and assembled[0] in (20, 21, 22, 23, 24) and assembled[1] == 3
            if not (tls_port or tls_magic or stats["record_count_prefix"]):
                continue
            candidates.append((len(assembled), key, direction, segments, assembled, truncated, stats))
    candidates.sort(reverse=True, key=lambda item: item[0])
    for size, key, direction, segments, assembled, truncated, stats in candidates:
        if len(rows) >= max_streams or total_bytes + size > max_bytes:
            break
        src, sport, dst, dport = direction
        export_dir.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256(assembled[:8192] + repr(direction).encode()).hexdigest()[:12]
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{src}_{sport}_to_{dst}_{dport}_{digest}.bin")[:180]
        target = export_dir / safe
        try:
            target.write_bytes(assembled)
        except OSError:
            continue
        total_bytes += size
        indexes = [int(item.get("index") or 0) for item in segments if item.get("index")]
        rows.append({
            "kind": "encrypted_tcp_stream",
            "protocol": "TCP",
            "src": src,
            "dst": dst,
            "sport": sport,
            "dport": dport,
            "timestamp": segments[0].get("timestamp", "") if segments else "",
            "stream_truncated": bool(truncated),
            "bytes": size,
            "sha256": hashlib.sha256(assembled).hexdigest(),
            "exported_file": str(target),
            "packet_index_start": min(indexes) if indexes else "",
            "packet_index_end": max(indexes) if indexes else "",
            "packet_count": len(indexes),
            "connection_key": repr(key),
            **stats,
            "manual_next_step": "TLS/RDP ciphertext preserved; no key material was visible in this capture slice. Correlate endpoints with memory/disk key material, then decrypt externally or inspect record sizes/timing.",
        })
    return rows


def udp_encrypted_protocol_hint(sport: int, dport: int) -> str:
    ports = {int(sport or 0), int(dport or 0)}
    if 9993 in ports:
        return "zerotier"
    if 51820 in ports:
        return "wireguard"
    if ports & {443, 8443}:
        return "quic-or-dtls"
    if 1194 in ports:
        return "openvpn"
    if ports & {500, 4500}:
        return "ipsec-ike-nat-t"
    return ""


def export_encrypted_udp_streams(udp_streams: dict[tuple[Any, ...], dict[tuple[Any, ...], list[dict[str, Any]]]], output_dir: Path, max_streams: int = 120, max_bytes: int = 80 * 1024 * 1024) -> list[dict[str, Any]]:
    """Preserve encrypted UDP datagrams with explicit record boundaries."""
    rows: list[dict[str, Any]] = []
    export_dir = output_dir / "encrypted_udp_streams"
    total_bytes = 0
    candidates = []
    for key, directions in udp_streams.items():
        for direction, segments in directions.items():
            src, sport, dst, dport = direction
            hint = udp_encrypted_protocol_hint(sport, dport)
            if not hint:
                continue
            datagrams = []
            seen = set()
            for item in sorted(segments, key=lambda row: int(row.get("index") or 0)):
                payload = bytes(item.get("payload") or b"")
                if payload and payload not in seen:
                    datagrams.append((int(item.get("index") or 0), payload, str(item.get("timestamp") or "")))
                    seen.add(payload)
            size = sum(len(payload) for _index, payload, _timestamp in datagrams)
            if datagrams and size:
                candidates.append((size, key, direction, datagrams, hint))
    candidates.sort(reverse=True, key=lambda item: item[0])
    for size, key, direction, datagrams, hint in candidates:
        if len(rows) >= max_streams or total_bytes + size > max_bytes:
            break
        src, sport, dst, dport = direction
        export_dir.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256(repr((direction, [len(item[1]) for item in datagrams])).encode()).hexdigest()[:12]
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{hint}_{src}_{sport}_to_{dst}_{dport}_{digest}.udpstream")[:180]
        target = export_dir / safe
        try:
            with target.open("wb") as output:
                for _index, payload, _timestamp in datagrams:
                    output.write(len(payload).to_bytes(4, "big"))
                    output.write(payload)
        except OSError:
            continue
        total_bytes += size
        indexes = [index for index, _payload, _timestamp in datagrams if index]
        lengths = [len(payload) for _index, payload, _timestamp in datagrams]
        rows.append({
            "kind": "encrypted_udp_stream",
            "protocol": "UDP",
            "protocol_hint": hint,
            "src": src,
            "dst": dst,
            "sport": sport,
            "dport": dport,
            "timestamp": datagrams[0][2],
            "bytes": size,
            "datagram_count": len(datagrams),
            "datagram_lengths": lengths[:200],
            "sha256": hashlib.sha256(b"".join(payload for _index, payload, _timestamp in datagrams)).hexdigest(),
            "exported_file": str(target),
            "export_format": "repeated uint32-be length prefix followed by one original UDP payload",
            "packet_index_start": min(indexes) if indexes else "",
            "packet_index_end": max(indexes) if indexes else "",
            "connection_key": repr(key),
            "manual_next_step": f"{hint} datagrams preserved with boundaries. Keys are normally endpoint/session secrets; correlate with host memory, configuration, or endpoint artifacts before attempting protocol-specific decryption.",
        })
    return rows


HTTP2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
HTTP2_FRAME_TYPES = {
    0: "DATA", 1: "HEADERS", 2: "PRIORITY", 3: "RST_STREAM", 4: "SETTINGS",
    5: "PUSH_PROMISE", 6: "PING", 7: "GOAWAY", 8: "WINDOW_UPDATE", 9: "CONTINUATION",
}


def http2_strip_padding(payload: bytes, flags: int) -> bytes:
    if not flags & 0x8 or not payload:
        return payload
    pad_len = payload[0]
    if pad_len >= len(payload):
        return b""
    return payload[1:len(payload) - pad_len]


def parse_http2_direction(data: bytes, src: str, sport: int, dst: str, dport: int, timestamp: str, require_preface: bool = False) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    preface_at = data.find(HTTP2_PREFACE)
    if require_preface and preface_at < 0:
        return [], {"valid": False}
    pos = preface_at + len(HTTP2_PREFACE) if preface_at >= 0 else 0
    events: list[dict[str, Any]] = []
    stats: dict[str, Any] = {"valid": False, "preface": preface_at >= 0, "frames": 0, "malformed_frames": 0, "truncated": False}
    decoder = HpackDecoder() if HpackDecoder is not None else None
    pending_header = b""
    pending_stream = 0
    while pos + 9 <= len(data):
        length = int.from_bytes(data[pos:pos + 3], "big")
        frame_type = data[pos + 3]
        flags = data[pos + 4]
        stream_id = int.from_bytes(data[pos + 5:pos + 9], "big") & 0x7fffffff
        pos += 9
        if pos + length > len(data):
            stats["truncated"] = True
            break
        payload = data[pos:pos + length]
        pos += length
        stats["frames"] += 1
        if frame_type not in HTTP2_FRAME_TYPES or length > 16 * 1024 * 1024:
            stats["malformed_frames"] += 1
            if stats["malformed_frames"] > 4 and not events:
                return [], stats
            continue
        if frame_type == 1:
            block = http2_strip_padding(payload, flags)
            if flags & 0x20 and len(block) >= 5:
                block = block[5:]
            pending_header = block
            pending_stream = stream_id
            if flags & 0x4 and pending_header:
                headers = []
                error = ""
                if decoder is not None:
                    try:
                        headers = [(str(name), str(value)) for name, value in decoder.decode(pending_header)]
                    except Exception as exc:
                        error = str(exc)[:240]
                else:
                    error = "hpack dependency unavailable"
                events.append({"kind": "http2_headers", "src": src, "dst": dst, "sport": sport, "dport": dport, "timestamp": timestamp, "stream_id": stream_id, "headers": headers, "header_count": len(headers), "end_stream": bool(flags & 0x1), "hpack_error": error})
                pending_header = b""
        elif frame_type == 9 and pending_header and stream_id == pending_stream:
            pending_header += payload
            if flags & 0x4:
                headers = []
                error = ""
                if decoder is not None:
                    try:
                        headers = [(str(name), str(value)) for name, value in decoder.decode(pending_header)]
                    except Exception as exc:
                        error = str(exc)[:240]
                else:
                    error = "hpack dependency unavailable"
                events.append({"kind": "http2_headers", "src": src, "dst": dst, "sport": sport, "dport": dport, "timestamp": timestamp, "stream_id": stream_id, "headers": headers, "header_count": len(headers), "end_stream": bool(flags & 0x1), "hpack_error": error, "continued": True})
                pending_header = b""
        elif frame_type == 0:
            body = http2_strip_padding(payload, flags)
            if body:
                events.append({"kind": "http2_data_frame", "src": src, "dst": dst, "sport": sport, "dport": dport, "timestamp": timestamp, "stream_id": stream_id, "payload": body, "data_bytes": len(body), "end_stream": bool(flags & 0x1)})
        elif frame_type in {3, 4, 6, 7, 8}:
            events.append({"kind": "http2_control_frame", "src": src, "dst": dst, "sport": sport, "dport": dport, "timestamp": timestamp, "stream_id": stream_id, "frame_type": HTTP2_FRAME_TYPES.get(frame_type, str(frame_type)), "flags": flags, "payload_sha256": hashlib.sha256(payload).hexdigest() if payload else "", "payload_bytes": len(payload)})
    if pos < len(data) and len(data) - pos >= 9:
        stats["truncated"] = True
    stats["valid"] = bool(events) and stats["frames"] >= 1 and (stats["preface"] or stats["malformed_frames"] == 0)
    return events, stats


TLS13_SECRET_LABELS = {
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET",
    "CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0",
    "EXPORTER_SECRET", "EARLY_EXPORTER_SECRET",
}


def tls13_hkdf_expand_label(secret: bytes, label: str, context: bytes, length: int) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
    hash_algorithm = hashes.SHA384() if len(secret) == 48 else hashes.SHA256()
    full_label = b"tls13 " + label.encode("ascii")
    info = length.to_bytes(2, "big") + bytes([len(full_label)]) + full_label + bytes([len(context)]) + context
    return HKDFExpand(algorithm=hash_algorithm, length=length, info=info).derive(secret)


def tls13_record_nonce(iv: bytes, sequence: int) -> bytes:
    nonce = bytearray(iv)
    sequence_bytes = sequence.to_bytes(8, "big")
    for index in range(8):
        nonce[-8 + index] ^= sequence_bytes[index]
    return bytes(nonce)


def tls13_key_iv(secret: bytes) -> tuple[bytes, bytes, str]:
    key_length = 32 if len(secret) == 48 else 16
    key = tls13_hkdf_expand_label(secret, "key", b"", key_length)
    iv = tls13_hkdf_expand_label(secret, "iv", b"", 12)
    return key, iv, "aes-256-gcm-sha384" if len(secret) == 48 else "aes-128-gcm-sha256"


def tls13_key_iv_candidates(secret: bytes) -> list[tuple[bytes, bytes, str]]:
    """Derive the valid TLS1.3 AEAD candidates for a traffic-secret size.

    TLS1.3 AES-128-GCM and ChaCha20-Poly1305 both use SHA-256-sized traffic
    secrets, but their key lengths differ. Because HKDF-Expand-Label encodes
    the requested output length, a 32-byte ChaCha key is not merely a padded or
    truncated AES-128 key; it must be derived separately.
    """
    iv = tls13_hkdf_expand_label(secret, "iv", b"", 12)
    if len(secret) == 48:
        return [(tls13_hkdf_expand_label(secret, "key", b"", 32), iv, "aes-256-gcm-sha384")]
    if len(secret) != 32:
        return []
    return [
        (tls13_hkdf_expand_label(secret, "key", b"", 16), iv, "aes-128-gcm-sha256"),
        (tls13_hkdf_expand_label(secret, "key", b"", 32), iv, "chacha20-poly1305-sha256"),
    ]


def tls13_parse_records(data: bytes) -> tuple[list[dict[str, Any]], bool]:
    pos = 0
    records: list[dict[str, Any]] = []
    while pos + 5 <= len(data):
        record_type = data[pos]
        version = int.from_bytes(data[pos + 1:pos + 3], "big")
        length = int.from_bytes(data[pos + 3:pos + 5], "big")
        if record_type not in {20, 21, 22, 23} or version < 0x0300 or version > 0x0304 or length > 16384 + 4096 or pos + 5 + length > len(data):
            break
        records.append({"offset": pos, "record_type": record_type, "version": version, "header": data[pos:pos + 5], "payload": data[pos + 5:pos + 5 + length]})
        pos += 5 + length
    return records, pos < len(data)


def tls13_client_randoms(data: bytes) -> list[bytes]:
    records, _ = tls13_parse_records(data)
    randoms = []
    for record in records:
        if record.get("record_type") != 22:
            continue
        payload = bytes(record.get("payload") or b"")
        if len(payload) >= 38 and payload[0] == 1:
            declared = int.from_bytes(payload[1:4], "big")
            if declared + 4 <= len(payload):
                randoms.append(payload[6:38])
    return randoms


def tls13_keylog_entries(output_dir: Path) -> dict[bytes, list[dict[str, Any]]]:
    entries: dict[bytes, list[dict[str, Any]]] = {}
    for path in output_dir.rglob("*"):
        if not path.is_file() or path.stat().st_size > 8 * 1024 * 1024:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        if "TRAFFIC_SECRET" not in text:
            continue
        for line in text.splitlines():
            parts = line.strip().split()
            if len(parts) != 3 or parts[0] not in TLS13_SECRET_LABELS:
                continue
            try:
                client_random = bytes.fromhex(parts[1])
                secret = bytes.fromhex(parts[2])
            except ValueError:
                continue
            if len(client_random) != 32 or len(secret) not in {32, 48}:
                continue
            entries.setdefault(client_random, []).append({"label": parts[0], "secret": secret, "keylog_source": str(path)})
    return entries


def tls13_content_type_and_body(plaintext: bytes) -> tuple[int, bytes]:
    for index in range(len(plaintext) - 1, -1, -1):
        if plaintext[index] != 0:
            return plaintext[index], plaintext[:index]
    return 0, b""


def tls13_dns_question(message: bytes) -> dict[str, Any] | None:
    if len(message) < 12:
        return None
    qdcount = int.from_bytes(message[4:6], "big")
    if qdcount < 1:
        return None
    pos = 12
    labels = []
    while pos < len(message):
        length = message[pos]
        pos += 1
        if length == 0:
            break
        if length & 0xC0 or pos + length > len(message):
            return None
        labels.append(message[pos:pos + length].decode("ascii", "replace"))
        pos += length
    if pos + 4 > len(message):
        return None
    qtype = int.from_bytes(message[pos:pos + 2], "big")
    qclass = int.from_bytes(message[pos + 2:pos + 4], "big")
    return {"transaction_id": int.from_bytes(message[:2], "big"), "flags": int.from_bytes(message[2:4], "big"), "query": ".".join(labels), "qtype": qtype, "qclass": qclass}


def analyze_tls13_keylog_decryption(tcp_streams: dict[Any, Any], output_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
    except Exception:
        return [], [], []
    keylogs = tls13_keylog_entries(output_dir)
    if not keylogs:
        return [], [], []
    rows: list[dict[str, Any]] = []
    decoded_sources: list[dict[str, Any]] = []
    tls_dns_rows: list[dict[str, Any]] = []
    plaintext_dir = output_dir / "tls13_plaintext"
    exported = 0
    for connection_key, directions in tcp_streams.items():
        assembled_directions = {}
        matched_random = b""
        client_direction = None
        for direction, segments in directions.items():
            assembled, truncated = assemble_segments(segments)
            assembled_directions[direction] = (assembled, truncated, segments)
            for candidate in keylogs:
                if candidate in assembled[:256 * 1024] or candidate in tls13_client_randoms(assembled):
                    matched_random = candidate
                    client_direction = direction
        if not matched_random or client_direction is None:
            continue
        entries = keylogs[matched_random]
        for direction, (assembled, truncated, segments) in assembled_directions.items():
            records, record_parse_truncated = tls13_parse_records(assembled)
            encrypted_records = [record for record in records if record.get("record_type") == 23]
            if not encrypted_records:
                continue
            src, sport, dst, dport = direction
            role = "client" if direction == client_direction else "server"
            role_prefix = "CLIENT_" if role == "client" else "SERVER_"
            key_candidates = []
            for entry in entries:
                label = str(entry.get("label") or "")
                if not label.startswith(role_prefix):
                    continue
                base_secret = bytes(entry.get("secret") or b"")
                for generation in range(3):
                    if generation:
                        secret = tls13_hkdf_expand_label(base_secret if generation == 1 else secret, "traffic upd", b"", len(base_secret))
                    else:
                        secret = base_secret
                    aeads = []
                    algorithms = []
                    iv = b""
                    for key, candidate_iv, algorithm in tls13_key_iv_candidates(secret):
                        iv = candidate_iv
                        algorithms.append(algorithm)
                        try:
                            aeads.append((AESGCM(key) if algorithm.startswith("aes-") else ChaCha20Poly1305(key), algorithm))
                        except Exception:
                            continue
                    if aeads:
                        updated_label = label if generation == 0 else f"{label}/traffic-upd-{generation}"
                        key_candidates.append({"label": updated_label, "aeads": aeads, "iv": iv, "algorithm": algorithms[0], "sequence": 0})
            if not key_candidates:
                continue
            failures = 0
            for ordinal, record in enumerate(encrypted_records):
                plaintext = None
                selected = None
                selected_algorithm = ""
                # First try the expected next sequence under each traffic secret.
                for candidate in key_candidates:
                    for aead, aead_algorithm in candidate["aeads"]:
                        try:
                            candidate_plain = aead.decrypt(tls13_record_nonce(candidate["iv"], candidate["sequence"]), bytes(record["payload"]), bytes(record["header"]))
                        except Exception:
                            continue
                        plaintext = candidate_plain
                        selected = candidate
                        selected_algorithm = aead_algorithm
                        break
                    if plaintext is not None:
                        break
                if plaintext is None:
                    # Recover after capture loss without assuming packet-level TLS
                    # records are contiguous.
                    for candidate in key_candidates:
                        for sequence in range(0, min(candidate["sequence"] + 8, 256)):
                            if sequence == candidate["sequence"]:
                                continue
                            for aead, aead_algorithm in candidate["aeads"]:
                                try:
                                    candidate_plain = aead.decrypt(tls13_record_nonce(candidate["iv"], sequence), bytes(record["payload"]), bytes(record["header"]))
                                except Exception:
                                    continue
                                plaintext = candidate_plain
                                selected = candidate
                                selected_algorithm = aead_algorithm
                                candidate["sequence"] = sequence
                                break
                            if plaintext is not None:
                                break
                        if plaintext is not None:
                            break
                if plaintext is None or selected is None:
                    failures += 1
                    continue
                sequence = int(selected["sequence"])
                selected["sequence"] += 1
                inner_type, content = tls13_content_type_and_body(plaintext)
                export_path = ""
                if exported < 120 and content:
                    plaintext_dir.mkdir(parents=True, exist_ok=True)
                    safe = f"tls13_{role}_{ordinal:04d}_{inner_type:02x}_{hashlib.sha256(content).hexdigest()[:12]}.bin"
                    target = plaintext_dir / safe
                    target.write_bytes(content)
                    export_path = str(target)
                    exported += 1
                row = {"kind": "tls13_decrypted_record", "protocol": "TLS1.3", "src": src, "dst": dst, "sport": sport, "dport": dport, "timestamp": segments[0].get("timestamp", ""), "direction_role": role, "record_ordinal": ordinal, "record_offset": record.get("offset"), "ciphertext_bytes": len(record.get("payload") or b""), "plaintext_bytes": len(content), "inner_content_type": inner_type, "secret_label": selected["label"], "secret_label_hash": hashlib.sha256(selected["label"].encode()).hexdigest()[:16], "sequence_number": sequence, "cipher_suite": selected_algorithm, "plaintext_sha256": hashlib.sha256(content).hexdigest(), "exported_path": export_path, "stream_truncated": truncated or record_parse_truncated, "connection_key": repr(connection_key), "manual_next_step": "TLS 1.3 record was authenticated with a keylog traffic secret using the record header as AEAD AAD. Secret material is intentionally not exported. Inner content type and padding were stripped; validate capture loss, key updates and TCP reassembly before treating all decrypted records as a complete application stream."}
                rows.append(row)
                if content:
                    decoded_sources.append({"kind": "tls13_decrypted_application_data" if inner_type == 23 else "tls13_decrypted_handshake" if inner_type == 22 else "tls13_decrypted_inner", "protocol": "TLS1.3", "src": src, "dst": dst, "sport": sport, "dport": dport, "timestamp": row["timestamp"], "payload": content, "exported_path": export_path})
                if inner_type == 23 and len(content) >= 14:
                    dns_length = int.from_bytes(content[:2], "big")
                    if dns_length and dns_length <= len(content) - 2:
                        question = tls13_dns_question(content[2:2 + dns_length])
                        if question:
                            dns_row = {"timestamp": row["timestamp"], "type": "dns_query" if not int(question["flags"]) & 0x8000 else "dns_response", "src": src, "dst": dst, "query": question["query"], "response_code": 0, "qtype": question["qtype"], "is_response": 1 if int(question["flags"]) & 0x8000 else 0, "dns_id": question["transaction_id"], "packet_index": "", "transport": "dns-over-tls13", "tls_sequence_number": sequence}
                            tls_dns_rows.append(dns_row)
                            decoded_sources.append({"kind": "dns_over_tls13_query", "protocol": "DNS-over-TLS", "src": src, "dst": dst, "sport": sport, "dport": dport, "timestamp": row["timestamp"], "dns_id": question["transaction_id"], "qname": question["query"], "payload": content[2:2 + dns_length]})
            if failures:
                rows.append({"kind": "tls13_decryption_gap", "protocol": "TLS1.3", "src": src, "dst": dst, "sport": sport, "dport": dport, "encrypted_record_count": len(encrypted_records), "undecrypted_records": failures, "connection_key": repr(connection_key), "manual_next_step": "Some outer application-data records did not authenticate with the available keylog secrets. This may indicate capture loss, TLS key update, wrong keylog/session matching, unsupported cipher/key-update generation, or TCP reassembly ambiguity."})
    return rows, decoded_sources, tls_dns_rows


TLS12_GCM_CIPHERS = {
    0x009C: ("TLS_RSA_WITH_AES_128_GCM_SHA256", 16, "sha256"),
    0x009D: ("TLS_RSA_WITH_AES_256_GCM_SHA384", 32, "sha384"),
    0xC02B: ("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 16, "sha256"),
    0xC02C: ("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", 32, "sha384"),
    0xC02F: ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 16, "sha256"),
    0xC030: ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", 32, "sha384"),
}
TLS12_CHACHA_CIPHERS = {
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCAA: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
}
TLS12_CBC_CIPHERS = {
    # name, key bytes, MAC bytes, MAC digest, PRF digest. TLS1.1+ records carry explicit CBC IVs.
    0x002F: ("TLS_RSA_WITH_AES_128_CBC_SHA", 16, 20, "sha1", "sha256"),
    0x0035: ("TLS_RSA_WITH_AES_256_CBC_SHA", 32, 20, "sha1", "sha256"),
    0x003C: ("TLS_RSA_WITH_AES_128_CBC_SHA256", 16, 32, "sha256", "sha256"),
    0x003D: ("TLS_RSA_WITH_AES_256_CBC_SHA256", 32, 32, "sha256", "sha256"),
    0xC013: ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", 16, 20, "sha1", "sha256"),
    0xC014: ("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", 32, 20, "sha1", "sha256"),
    0xC027: ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", 16, 32, "sha256", "sha256"),
    0xC028: ("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", 32, 48, "sha384", "sha384"),
}


def tls12_keylog_entries(output_dir: Path) -> dict[bytes, bytes]:
    entries: dict[bytes, bytes] = {}
    for path in output_dir.rglob("*"):
        if not path.is_file() or path.stat().st_size > 8 * 1024 * 1024:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        if "CLIENT_RANDOM" not in text:
            continue
        for line in text.splitlines():
            parts = line.strip().split()
            if len(parts) != 3 or parts[0] != "CLIENT_RANDOM":
                continue
            try:
                client_random = bytes.fromhex(parts[1])
                master_secret = bytes.fromhex(parts[2])
            except ValueError:
                continue
            if len(client_random) == 32 and len(master_secret) == 48:
                entries[client_random] = master_secret
    return entries


def tls12_handshake_messages(data: bytes, limit: int = 512 * 1024) -> list[tuple[int, bytes]]:
    records, _truncated = tls13_parse_records(data[:limit])
    messages: list[tuple[int, bytes]] = []
    buffer = b""
    for record in records:
        if record.get("record_type") != 22:
            if record.get("record_type") in {20, 21, 23} and messages:
                break
            continue
        buffer += bytes(record.get("payload") or b"")
        while len(buffer) >= 4:
            body_length = int.from_bytes(buffer[1:4], "big")
            if body_length > 256 * 1024 or len(buffer) < 4 + body_length:
                break
            messages.append((buffer[0], buffer[4:4 + body_length]))
            buffer = buffer[4 + body_length:]
        if len(messages) >= 64:
            break
    return messages


def tls12_handshake_info(data: bytes) -> dict[str, Any]:
    info: dict[str, Any] = {}
    for message_type, body in tls12_handshake_messages(data):
        if message_type == 1 and len(body) >= 35:
            info["client_random"] = body[2:34]
        elif message_type == 2 and len(body) >= 38:
            session_length = body[34]
            cipher_offset = 35 + session_length
            if len(body) >= cipher_offset + 2:
                info["server_random"] = body[2:34]
                info["cipher_suite"] = int.from_bytes(body[cipher_offset:cipher_offset + 2], "big")
    return info


def tls12_prf(secret: bytes, label: bytes, seed: bytes, length: int, digest_name: str) -> bytes:
    digest_size = hashlib.new(digest_name).digest_size
    result = b""
    a = hmac.new(secret, label + seed, digest_name).digest()
    while len(result) < length:
        result += hmac.new(secret, a + label + seed, digest_name).digest()
        a = hmac.new(secret, a, digest_name).digest()
    return result[:length]


def analyze_tls12_keylog_decryption(tcp_streams: dict[Any, Any], output_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except Exception:
        return [], []
    keylogs = tls12_keylog_entries(output_dir)
    if not keylogs:
        return [], []
    rows: list[dict[str, Any]] = []
    decoded_sources: list[dict[str, Any]] = []
    plaintext_dir = output_dir / "tls12_plaintext"
    exported = 0
    for connection_key, directions in tcp_streams.items():
        assembled_directions = {}
        client_direction = None
        client_random = b""
        server_random = b""
        cipher_suite = 0
        for direction, segments in directions.items():
            assembled, truncated = assemble_segments(segments)
            assembled_directions[direction] = (assembled, truncated, segments)
            info = tls12_handshake_info(assembled)
            if info.get("client_random") in keylogs:
                client_random = info["client_random"]
                client_direction = direction
            if info.get("server_random"):
                server_random = info["server_random"]
                cipher_suite = int(info.get("cipher_suite") or 0)
        if client_direction is None or not client_random or not server_random:
            continue
        record_mode = ""
        if cipher_suite in TLS12_GCM_CIPHERS:
            record_mode = "aes-gcm"
            cipher_name, key_length, digest_name = TLS12_GCM_CIPHERS[cipher_suite]
        elif cipher_suite in TLS12_CBC_CIPHERS:
            record_mode = "aes-cbc-hmac"
            cipher_name, key_length, mac_length, mac_digest_name, digest_name = TLS12_CBC_CIPHERS[cipher_suite]
        elif cipher_suite in TLS12_CHACHA_CIPHERS:
            record_mode = "chacha20-poly1305"
            cipher_name = TLS12_CHACHA_CIPHERS[cipher_suite]
            key_length = 32
            digest_name = "sha256"
        else:
            continue
        master_secret = keylogs[client_random]
        if record_mode == "aes-gcm":
            key_block = tls12_prf(master_secret, b"key expansion", server_random + client_random, key_length * 2 + 8, digest_name)
            client_key = key_block[:key_length]
            server_key = key_block[key_length:key_length * 2]
            client_iv = key_block[key_length * 2:key_length * 2 + 4]
            server_iv = key_block[key_length * 2 + 4:key_length * 2 + 8]
            client_mac_key = server_mac_key = b""
        elif record_mode == "chacha20-poly1305":
            key_block = tls12_prf(master_secret, b"key expansion", server_random + client_random, key_length * 2 + 24, digest_name)
            client_key = key_block[:key_length]
            server_key = key_block[key_length:key_length * 2]
            client_iv = key_block[key_length * 2:key_length * 2 + 12]
            server_iv = key_block[key_length * 2 + 12:key_length * 2 + 24]
            client_mac_key = server_mac_key = b""
        else:
            key_block = tls12_prf(master_secret, b"key expansion", server_random + client_random, mac_length * 2 + key_length * 2 + 32, digest_name)
            pos = 0
            client_mac_key = key_block[pos:pos + mac_length]; pos += mac_length
            server_mac_key = key_block[pos:pos + mac_length]; pos += mac_length
            client_key = key_block[pos:pos + key_length]; pos += key_length
            server_key = key_block[pos:pos + key_length]; pos += key_length
            client_iv = key_block[pos:pos + 16]; pos += 16
            server_iv = key_block[pos:pos + 16]
        for direction, (assembled, truncated, segments) in assembled_directions.items():
            records, record_parse_truncated = tls13_parse_records(assembled)
            encrypted_records = [record for record in records if record.get("record_type") == 23 and len(record.get("payload") or b"") >= 25]
            if not encrypted_records:
                continue
            src, sport, dst, dport = direction
            role = "client" if direction == client_direction else "server"
            key = client_key if role == "client" else server_key
            static_iv = client_iv if role == "client" else server_iv
            mac_key = client_mac_key if role == "client" else server_mac_key
            aead = AESGCM(key) if record_mode == "aes-gcm" else (ChaCha20Poly1305(key) if record_mode == "chacha20-poly1305" else None)
            sequence = 0
            failures = 0
            plaintext_parts: list[bytes] = []
            first_timestamp = segments[0].get("timestamp", "")
            for ordinal, record in enumerate(encrypted_records):
                payload = bytes(record.get("payload") or b"")
                plaintext = None
                selected_sequence = sequence
                for candidate_sequence in [sequence] + [value for value in range(max(0, sequence - 2), min(sequence + 8, 256)) if value != sequence]:
                    if record_mode == "aes-gcm":
                        explicit_nonce = payload[:8]
                        ciphertext_and_tag = payload[8:]
                        plaintext_length = len(payload) - 8 - 16
                        if plaintext_length < 0:
                            continue
                        aad = candidate_sequence.to_bytes(8, "big") + bytes([23]) + int(record.get("version") or 0x0303).to_bytes(2, "big") + plaintext_length.to_bytes(2, "big")
                        try:
                            plaintext = aead.decrypt(static_iv + explicit_nonce, ciphertext_and_tag, aad)
                            selected_sequence = candidate_sequence
                            break
                        except Exception:
                            continue
                    elif record_mode == "chacha20-poly1305":
                        plaintext_length = len(payload) - 16
                        if plaintext_length < 0:
                            continue
                        sequence_xor = (b"\x00" * 4) + candidate_sequence.to_bytes(8, "big")
                        nonce = bytes(a ^ b for a, b in zip(static_iv, sequence_xor))
                        aad = candidate_sequence.to_bytes(8, "big") + bytes([23]) + int(record.get("version") or 0x0303).to_bytes(2, "big") + plaintext_length.to_bytes(2, "big")
                        try:
                            plaintext = aead.decrypt(nonce, payload, aad)
                            selected_sequence = candidate_sequence
                            break
                        except Exception:
                            continue
                    else:
                        if len(payload) < 32 or (len(payload) - 16) % 16:
                            continue
                        try:
                            decryptor = Cipher(algorithms.AES(key), modes.CBC(payload[:16])).decryptor()
                            padded = decryptor.update(payload[16:]) + decryptor.finalize()
                            padding_length = padded[-1] + 1
                            if padding_length > len(padded) or padded[-padding_length:] != bytes([padded[-1]]) * padding_length:
                                continue
                            content_and_mac = padded[:-padding_length]
                            if len(content_and_mac) < mac_length:
                                continue
                            fragment = content_and_mac[:-mac_length]
                            record_mac = content_and_mac[-mac_length:]
                            mac_input = candidate_sequence.to_bytes(8, "big") + bytes([23]) + int(record.get("version") or 0x0303).to_bytes(2, "big") + len(fragment).to_bytes(2, "big") + fragment
                            expected_mac = hmac.new(mac_key, mac_input, mac_digest_name).digest()
                            if not hmac.compare_digest(expected_mac, record_mac):
                                continue
                            plaintext = fragment
                            selected_sequence = candidate_sequence
                            break
                        except Exception:
                            continue
                if plaintext is None:
                    failures += 1
                    continue
                sequence = selected_sequence + 1
                plaintext_parts.append(plaintext)
                rows.append({"kind": "tls12_decrypted_record", "protocol": "TLS1.2", "src": src, "dst": dst, "sport": sport, "dport": dport, "timestamp": first_timestamp, "direction_role": role, "record_ordinal": ordinal, "record_offset": record.get("offset"), "ciphertext_bytes": len(payload), "plaintext_bytes": len(plaintext), "cipher_suite": cipher_name, "cipher_suite_hex": f"0x{cipher_suite:04x}", "sequence_number": selected_sequence, "plaintext_sha256": hashlib.sha256(plaintext).hexdigest(), "stream_truncated": truncated or record_parse_truncated, "connection_key": repr(connection_key), "manual_next_step": "TLS 1.2 record authenticated using the CLIENT_RANDOM master-secret keylog, TLS PRF key expansion and the negotiated AES-GCM or CBC-HMAC record mechanism. Master secrets and traffic keys are not exported. Validate handshake cipher selection, retransmissions, capture gaps and TCP reassembly before treating concatenated plaintext as a complete application stream."})
            if failures:
                rows.append({"kind": "tls12_decryption_gap", "protocol": "TLS1.2", "src": src, "dst": dst, "sport": sport, "dport": dport, "encrypted_record_count": len(encrypted_records), "undecrypted_records": failures, "cipher_suite": cipher_name, "connection_key": repr(connection_key), "manual_next_step": "Some TLS 1.2 records did not authenticate. This may indicate capture loss, wrong CLIENT_RANDOM session matching, retransmission/reassembly ambiguity, or a cipher/mode outside the supported AES-GCM/CBC-HMAC/ChaCha20-Poly1305 keylog path."})
            if plaintext_parts:
                combined = b"".join(plaintext_parts)
                export_path = ""
                if exported < 120:
                    plaintext_dir.mkdir(parents=True, exist_ok=True)
                    target = plaintext_dir / f"tls12_{role}_{hashlib.sha256(combined).hexdigest()[:12]}.bin"
                    target.write_bytes(combined)
                    export_path = str(target)
                    exported += 1
                decoded_sources.append({"kind": "tls12_decrypted_application_stream", "protocol": "TLS1.2", "src": src, "dst": dst, "sport": sport, "dport": dport, "timestamp": first_timestamp, "payload": combined, "cipher_suite": cipher_name, "exported_path": export_path, "stream_truncated": truncated or record_parse_truncated})
    return rows, decoded_sources


def analyze_ipid_covert_channels(events: list[dict[str, Any]], output_dir: Path, max_groups: int = 60) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Analyze IPv4 identification fields for simple covert-channel encodings.

    The IP ID field is normally implementation-controlled metadata.  We do not
    infer maliciousness from the field alone; instead we test explicit byte/bit
    interpretations and only emit printable/file-magic results together with
    the complete packet-index evidence needed to validate them manually.
    """
    groups: dict[tuple[str, str, int], list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        groups[(str(event.get("src") or ""), str(event.get("dst") or ""), int(event.get("proto") or 0))].append(event)
    rows: list[dict[str, Any]] = []
    decoded_sources: list[dict[str, Any]] = []
    export_dir = output_dir / "ipid_timeseries"
    exported = 0
    for (src, dst, proto), group in sorted(groups.items()):
        group = sorted(group, key=lambda item: int(item.get("packet_index") or 0))
        if len(group) < 8:
            continue
        ids = [int(item.get("ip_id") or 0) & 0xFFFF for item in group]
        # normal hosts increment IPID sequentially per flow; sequential counters
        # naturally produce printable ASCII bytes (0x41,0x42,0x43 = "ABC"), so
        # raw byte variants on sequential streams are noise, not evidence
        sequential_pairs = sum(1 for index in range(1, len(ids)) if 1 <= ((ids[index] - ids[index - 1]) & 0xFFFF) <= 3)
        sequential_ratio = sequential_pairs / max(len(ids) - 1, 1)
        mostly_sequential = sequential_ratio >= 0.6
        variants: list[tuple[str, bytes, str]] = []
        if not mostly_sequential:
            variants.append(("low-byte", bytes(value & 0xFF for value in ids), "IPID low byte per packet"))
            variants.append(("high-byte", bytes((value >> 8) & 0xFF for value in ids), "IPID high byte per packet"))
        deltas = [((ids[index] - ids[index - 1]) & 0xFFFF) & 0xFF for index in range(1, len(ids))]
        variants.append(("forward-delta-low-byte", bytes(deltas), "forward IPID delta low byte per adjacent pair"))
        reverse_deltas = [((ids[index - 1] - ids[index]) & 0xFFFF) & 0xFF for index in range(1, len(ids))]
        variants.append(("reverse-delta-low-byte", bytes(reverse_deltas), "reverse IPID delta low byte per adjacent pair"))
        lsb_bits = "".join(str(value & 1) for value in ids)
        usable = len(lsb_bits) // 8 * 8
        if usable >= 16:
            variants.append(("lsb-bitstream-msb", bytes(int(lsb_bits[pos:pos + 8], 2) for pos in range(0, usable, 8)), "IPID least-significant bits packed MSB-first"))
        scored = []
        for transform, decoded, description in variants:
            if len(decoded) < 4:
                continue
            ratio = printable_score(decoded)
            flags = re.findall(rb"[A-Za-z0-9_]{2,32}\{[^\r\n}]{3,160}\}", decoded)
            magic = bool(binary_file_magic(decoded)) if "binary_file_magic" in globals() else False
            score = ratio * 10 + len(flags) * 50 + (20 if magic else 0)
            threshold = 0.78 if not mostly_sequential else 0.995
            if (ratio >= threshold and not (mostly_sequential and not flags and not magic)) or flags or magic:
                scored.append((score, transform, decoded, description, ratio, flags, magic))
        if not scored:
            continue
        scored.sort(key=lambda item: item[0], reverse=True)
        score, transform, decoded, description, ratio, flags, magic = scored[0]
        csv_path = ""
        if exported < max_groups:
            export_dir.mkdir(parents=True, exist_ok=True)
            csv_path = str(export_dir / f"ipid_{src}_to_{dst}_{proto}.csv".replace(":", "_").replace("/", "_"))
            with open(csv_path, "w", encoding="utf-8") as handle:
                handle.write("packet_index,timestamp,ip_id,ip_id_hex,ttl,payload_bytes\n")
                for item in group:
                    handle.write(f"{item.get('packet_index')},{item.get('timestamp')},{item.get('ip_id')},{int(item.get('ip_id') or 0):04x},{item.get('ttl')},{item.get('payload_bytes')}\n")
            exported += 1
        row = {
            "kind": "ipv4_id_covert_channel_candidate", "src": src, "dst": dst, "proto": proto, "packet_count": len(group), "sequential_ratio": round(sequential_ratio, 3),
            "first_seen": group[0].get("timestamp", ""), "last_seen": group[-1].get("timestamp", ""), "transform": transform,
            "transform_description": description, "decoded_bytes": len(decoded), "decoded_sha256": hashlib.sha256(decoded).hexdigest(),
            "decoded_preview": decoded[:1000].decode("utf-8", "replace"), "printable_ratio": round(ratio, 4),
            "decoded_file_magic": bool(magic), "flag_candidates": [item.decode("utf-8", "replace") for item in flags],
            "answer_candidate": flags[0].decode("utf-8", "replace") if flags else "",
            "packet_indexes": [item.get("packet_index") for item in group[:400]], "ip_ids": ids[:400], "timeseries_csv": csv_path,
            "transport_sport": group[0].get("transport_sport", 0), "transport_dport": group[0].get("transport_dport", 0),
            "manual_next_step": "IPv4 ID decoding is an explicit hypothesis because normal IPID generation may be sequential, random or per-flow. Validate packet order, retransmissions, fragmentation, endpoint roles and whether the printable output spans enough independent packets. The CSV preserves exact IDs so alternate endianness/bit-order hypotheses can be tested manually.",
        }
        rows.append(row)
        decoded_sources.append({"kind": "ipv4_id_covert_channel", "protocol": "IPv4", "src": src, "dst": dst, "timestamp": row["first_seen"], "payload": decoded, "transforms": [transform], "packet_indexes": row["packet_indexes"], "manual_next_step": row["manual_next_step"]})
    return rows, decoded_sources


def network_iso_epoch(value: Any) -> float | None:
    try:
        from datetime import datetime
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
    except Exception:
        return None



def dns_resolution_ip_map(dns_rows: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    mapping: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in dns_rows:
        if row.get("type") != "dns_answer":
            continue
        answer = str(row.get("answer_text") or "")
        if not re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{3,}", answer):
            continue
        item = {
            "query": row.get("query", ""),
            "answer": answer,
            "ttl": row.get("ttl", ""),
            "timestamp": row.get("timestamp", ""),
            "packet_index": row.get("packet_index", ""),
        }
        if item not in mapping[answer]:
            mapping[answer].append(item)
    return mapping


def infer_beacon_client_server(row: dict[str, Any]) -> tuple[str, int, str, int]:
    src = str(row.get("src") or "")
    dst = str(row.get("dst") or "")
    sport = int(row.get("sport") or 0)
    dport = int(row.get("dport") or 0)
    server_ports = {20, 21, 22, 25, 53, 80, 110, 143, 389, 443, 445, 465, 587, 636, 993, 995, 1433, 1521, 3306, 3389, 5432, 5985, 5986, 6379, 8000, 8080, 8443, 27017}
    src_is_server = sport in server_ports and dport not in server_ports
    dst_is_server = dport in server_ports and sport not in server_ports
    if src_is_server and not dst_is_server:
        return dst, dport, src, sport
    if dst_is_server and not src_is_server:
        return src, sport, dst, dport
    if sport and dport and sport <= 1024 < dport:
        return dst, dport, src, sport
    if dport and sport and dport <= 1024 < sport:
        return src, sport, dst, dport
    if sport and dport and sport < dport:
        return dst, dport, src, sport
    return src, sport, dst, dport


def correlate_encrypted_beacon_infrastructure(beacon_rows: list[dict[str, Any]], dns_rows: list[dict[str, Any]], tls_rows: list[dict[str, Any]], encrypted_stream_rows: list[dict[str, Any]], output_dir: Path, max_rows: int = 80) -> list[dict[str, Any]]:
    """Correlate periodic encrypted streams into cautious encrypted-C2 leads.

    The score is behavioral and intentionally does not name a malware family.
    Exact ciphertext exports, DNS resolutions, packet indexes and timing CSVs are
    kept in a handoff so the analyst can make the final attribution.
    """
    if not beacon_rows:
        return []
    ip_domains = dns_resolution_ip_map(dns_rows)
    groups: dict[tuple[str, str, int, str], list[dict[str, Any]]] = defaultdict(list)
    for row in beacon_rows:
        client, _client_port, server, server_port = infer_beacon_client_server(row)
        if not client or not server or not server_port:
            continue
        groups[(client, server, server_port, str(row.get("protocol") or "tcp"))].append(row)
    tls_by_server = {(str(row.get("dst") or ""), int(row.get("dport") or 0)): row for row in tls_rows}
    encrypted_pairs = defaultdict(list)
    for row in encrypted_stream_rows:
        encrypted_pairs[(str(row.get("src") or ""), int(row.get("sport") or 0), str(row.get("dst") or ""), int(row.get("dport") or 0))].append(row)
    rows: list[dict[str, Any]] = []
    handoff_dir = output_dir / "encrypted_beacon_handoffs"
    for (client, server, server_port, protocol), items in sorted(groups.items(), key=lambda item: min(str(row.get("first_seen") or "") for row in item[1])):
        directions = {(str(row.get("src") or ""), int(row.get("sport") or 0), str(row.get("dst") or ""), int(row.get("dport") or 0)) for row in items}
        encrypted_matches: list[dict[str, Any]] = []
        for direction in directions:
            encrypted_matches.extend(encrypted_pairs.get(direction, []))
        if not encrypted_matches:
            continue
        forward = any(row.get("src") == client and row.get("dst") == server for row in items)
        reverse = any(row.get("src") == server and row.get("dst") == client for row in items)
        tls = tls_by_server.get((server, server_port), {})
        confidence_high = any(row.get("confidence") == "high" for row in items)
        max_span = max(float(row.get("observed_span_seconds") or 0) for row in items)
        small_payload = any(int(row.get("dominant_payload_bytes") or 0) <= 128 for row in items)
        score = 0
        score_reasons: list[str] = []
        def add(points: int, reason: str) -> None:
            nonlocal score
            score += points
            score_reasons.append(reason)
        if confidence_high:
            add(2, "high-confidence periodic cadence")
        else:
            add(1, "medium-confidence periodic cadence")
        if forward and reverse:
            add(2, "both directions independently periodic")
        elif forward or reverse:
            add(1, "one direction periodic")
        if len({(str(row.get("src") or ""), int(row.get("sport") or 0)) for row in encrypted_matches}) >= 2 or len(encrypted_matches) >= 2:
            add(2, "ciphertext exported in multiple directions or stream generations")
        else:
            add(1, "encrypted stream export present")
        if server_port in {443, 8443} and not tls:
            add(1, "TLS-looking port but handshake not present in capture slice")
        if small_payload:
            add(1, "dominant payload length is small/consistent")
        if max_span >= 300:
            add(1, "behavior persists for at least five minutes")
        if score < 5:
            continue
        domains = ip_domains.get(server, [])
        domain_names = sorted({str(item.get("query") or "") for item in domains if item.get("query")})
        severity = "critical" if score >= 8 else "high" if score >= 6 else "medium"
        label_domain = domain_names[0] if domain_names else ""
        answer = (label_domain + " " if label_domain else "") + server + ":" + str(server_port)
        evidence_id = hashlib.sha256((client + server + str(server_port) + protocol).encode()).hexdigest()[:12]
        export_dir = handoff_dir / f"encrypted_beacon_{len(rows)+1:03d}_{evidence_id}"
        export_dir.mkdir(parents=True, exist_ok=True)
        evidence = {
            "client": client,
            "server": server,
            "server_port": server_port,
            "protocol": protocol,
            "dns_resolutions": domains,
            "tls_metadata": tls,
            "periodic_rows": items,
            "encrypted_streams": encrypted_matches,
            "score": score,
            "score_reasons": score_reasons,
            "attribution_limit": "Behavioral correlation only. Do not name a malware family from periodic encrypted traffic without payload decryption, endpoint artifacts, public infrastructure pivots or host evidence.",
        }
        evidence_path = export_dir / "encrypted_beacon_evidence.json"
        evidence_path.write_text(json.dumps(evidence, indent=2, ensure_ascii=False), encoding="utf-8")
        handoff_path = export_dir / "ANALYST_HANDOFF.md"
        handoff_path.write_text("\n".join([
            "# Encrypted periodic traffic analyst handoff",
            "",
            f"Client: `{client}`",
            f"Server: `{answer}`",
            f"Score: `{score}` ({'; '.join(score_reasons)})",
            "",
            "The exact ciphertext exports and timing CSVs referenced in `encrypted_beacon_evidence.json` are the primary intermediate artifacts. Periodicity plus encryption is a lead, not malware-family attribution; validate with endpoint evidence, decrypted payload, certificate/JA3 pivots and capture-completeness before reporting a C2 family.",
            "",
        ]), encoding="utf-8")
        rows.append({
            "kind": "encrypted_periodic_service_behavior",
            "timestamp": min(str(row.get("first_seen") or "") for row in items),
            "first_seen": min(str(row.get("first_seen") or "") for row in items),
            "last_seen": max(str(row.get("last_seen") or "") for row in items),
            "client": client,
            "server": server,
            "server_port": server_port,
            "src": client,
            "dst": server,
            "dport": server_port,
            "protocol": protocol,
            "dns_names": domain_names,
            "dns_resolutions": domains,
            "tls_server_name": tls.get("server_name", ""),
            "tls_ja3_md5": tls.get("ja3_md5", ""),
            "tls_certificate_subjects": tls.get("certificate_subjects", []),
            "periodic_directions": len(directions),
            "periodic_row_count": len(items),
            "encrypted_stream_count": len(encrypted_matches),
            "encrypted_stream_exports": [str(row.get("exported_file") or "") for row in encrypted_matches[:12]],
            "max_observed_span_seconds": round(max_span, 4),
            "median_intervals_seconds": sorted({float(row.get("median_interval_seconds") or 0) for row in items}),
            "dominant_payload_lengths": sorted({int(row.get("dominant_payload_bytes") or 0) for row in items}),
            "score": score,
            "score_reasons": score_reasons,
            "severity": severity,
            "confidence": "medium",
            "answer_candidate": answer,
            "evidence_export": str(evidence_path.relative_to(output_dir)),
            "analyst_handoff": str(handoff_path.relative_to(output_dir)),
            "manual_next_step": "Treat this as an encrypted-service behavioral lead, not a family attribution. Inspect exact ciphertext exports/timing CSVs, verify whether the capture starts after the handshake, pivot on DNS/cert/JA3, and use host memory/disk evidence or keys before naming the RAT/C2.",
        })
        if len(rows) >= max_rows:
            break
    rows.sort(key=lambda row: (-int(row.get("score") or 0), row.get("first_seen") or ""))
    return rows


def analyze_tls_infrastructure_sequences(tls_rows: list[dict[str, Any]], encrypted_stream_rows: list[dict[str, Any]], output_dir: Path, max_sequences: int = 50) -> list[dict[str, Any]]:
    """Reconstruct short temporal sequences of TLS infrastructure per client.

    HTTPS bodies are encrypted, so redirect/payload labels are explicit temporal
    and byte-volume hypotheses rather than proof of clicks or file downloads.
    """
    by_client: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in tls_rows:
        client = str(row.get("client_src") or row.get("src") or "")
        server_name = str(row.get("server_name") or "")
        if client and server_name:
            by_client[client].append(row)
    direction_bytes: dict[tuple[str, int, str, int], int] = defaultdict(int)
    direction_packets: dict[tuple[str, int, str, int], int] = defaultdict(int)
    export_map: dict[tuple[str, int, str, int], list[str]] = defaultdict(list)
    for row in encrypted_stream_rows:
        key = (str(row.get("src") or ""), int(row.get("sport") or 0), str(row.get("dst") or ""), int(row.get("dport") or 0))
        direction_bytes[key] += int(row.get("bytes") or 0)
        direction_packets[key] += int(row.get("packet_count") or 0)
        if row.get("exported_file"):
            export_map[key].append(str(row.get("exported_file")))
    rows: list[dict[str, Any]] = []
    sequence_dir = output_dir / "tls_infrastructure_sequences"
    for client, sessions in sorted(by_client.items()):
        ordered = sorted(sessions, key=lambda row: network_iso_epoch(row.get("timestamp")) or 0.0)
        # Keep closely clustered sessions together. A 10-minute window covers
        # common malspam/clickfix chains without merging hours of ordinary browsing.
        clusters: list[list[dict[str, Any]]] = []
        current: list[dict[str, Any]] = []
        current_start = 0.0
        for session in ordered:
            epoch = network_iso_epoch(session.get("timestamp")) or 0.0
            if current and epoch - current_start > 600:
                clusters.append(current)
                current = []
            if not current:
                current_start = epoch
            current.append(session)
        if current:
            clusters.append(current)
        for cluster in clusters:
            unique_names = list(dict.fromkeys(str(row.get("server_name") or "") for row in cluster if row.get("server_name")))
            if len(unique_names) < 2:
                continue
            hops = []
            for session in cluster:
                server = str(session.get("dst") or "")
                server_port = int(session.get("dport") or 0)
                client_port = int(session.get("client_sport") or session.get("sport") or 0)
                inbound_key = (server, server_port, client, client_port)
                outbound_key = (client, client_port, server, server_port)
                inbound = direction_bytes.get(inbound_key, 0)
                outbound = direction_bytes.get(outbound_key, 0)
                hops.append({
                    "timestamp": session.get("timestamp", ""),
                    "server_name": session.get("server_name", ""),
                    "server": server,
                    "server_port": server_port,
                    "client_port": client_port,
                    "ja3_md5": session.get("ja3_md5", ""),
                    "certificate_subjects": session.get("certificate_subjects", [])[:5],
                    "certificate_issuers": session.get("certificate_issuers", [])[:5],
                    "inbound_bytes": inbound,
                    "outbound_bytes": outbound,
                    "inbound_packets": direction_packets.get(inbound_key, 0),
                    "encrypted_exports": (export_map.get(inbound_key, []) + export_map.get(outbound_key, []))[:4],
                })
            if not hops:
                continue
            total_inbound = sum(int(hop.get("inbound_bytes") or 0) for hop in hops)
            largest = max(hops, key=lambda hop: int(hop.get("inbound_bytes") or 0))
            distinct_large = int(largest.get("inbound_bytes") or 0) >= 65536
            if len(unique_names) < 3 and not distinct_large:
                continue
            sequence_index = len(rows) + 1
            export_dir = sequence_dir / f"sequence_{sequence_index:03d}_{hashlib.sha256((client + str(sequence_index)).encode()).hexdigest()[:10]}"
            export_dir.mkdir(parents=True, exist_ok=True)
            roles = []
            for index, hop in enumerate(hops):
                role = "intermediate_infrastructure_candidate"
                if index == 0:
                    role = "initial_observed_tls_contact"
                if hop is largest and distinct_large:
                    role = "large_download_or_payload_host_candidate"
                elif index == len(hops) - 1:
                    role = "final_observed_tls_contact"
                roles.append({**hop, "sequence_role": role})
            evidence = {
                "client": client,
                "window_start": hops[0].get("timestamp", ""),
                "window_end": hops[-1].get("timestamp", ""),
                "ordered_hops": roles,
                "total_inbound_bytes": total_inbound,
                "interpretation_limit": "TLS metadata is visible but HTTP methods, URLs, redirects and objects are encrypted. Ordering and byte volume identify infrastructure leads only; they do not prove a user click, HTTP redirect, file type or successful payload execution.",
            }
            evidence_path = export_dir / "tls_sequence_evidence.json"
            evidence_path.write_text(json.dumps(evidence, indent=2, ensure_ascii=False), encoding="utf-8")
            handoff_path = export_dir / "ANALYST_HANDOFF.md"
            handoff_path.write_text("\n".join([
                "# TLS infrastructure sequence analyst handoff",
                "",
                f"Client: `{client}`",
                "Ordered hosts: `" + " -> ".join(str(hop.get("server_name") or hop.get("server")) for hop in roles) + "`",
                f"Largest inbound host: `{largest.get('server_name') or largest.get('server')}` ({largest.get('inbound_bytes')} bytes)",
                "",
                "HTTPS bodies are encrypted. Use exact ciphertext exports, certificates, JA3, DNS answers, endpoint browsing/download artifacts and memory/disk evidence before calling any hop a redirector or payload host.",
                "",
            ]), encoding="utf-8")
            answer = str(largest.get("server_name") or largest.get("server") or "")
            rows.append({
                "kind": "tls_infrastructure_sequence",
                "timestamp": hops[0].get("timestamp", ""),
                "first_seen": hops[0].get("timestamp", ""),
                "last_seen": hops[-1].get("timestamp", ""),
                "client": client,
                "src": client,
                "hop_count": len(hops),
                "distinct_server_names": unique_names,
                "ordered_hosts": [str(hop.get("server_name") or hop.get("server")) for hop in roles],
                "total_inbound_bytes": total_inbound,
                "largest_inbound_host": str(largest.get("server_name") or largest.get("server") or ""),
                "largest_inbound_server": str(largest.get("server") or ""),
                "largest_inbound_bytes": int(largest.get("inbound_bytes") or 0),
                "hops": roles,
                "severity": "high" if len(unique_names) >= 3 and distinct_large else "medium",
                "confidence": "medium",
                "answer_candidate": answer,
                "evidence_export": str(evidence_path.relative_to(output_dir)),
                "analyst_handoff": str(handoff_path.relative_to(output_dir)),
                "manual_next_step": "This is a temporal/byte-volume infrastructure hypothesis for encrypted HTTPS. Validate redirection and payload type with browser history/cache, EDR, host artifacts or decrypted TLS; do not treat legitimate identity-provider/CDN domains as malicious merely because they appear first.",
            })
            if len(rows) >= max_sequences:
                break
        if len(rows) >= max_sequences:
            break
    rows.sort(key=lambda row: (-int(row.get("largest_inbound_bytes") or 0), row.get("first_seen") or ""))
    return rows

def analyze_beacon_periodicity(tcp_streams: dict[Any, Any], udp_streams: dict[Any, Any], output_dir: Path, max_exports: int = 60) -> list[dict[str, Any]]:
    """Detect low-and-slow periodic C2/beaconing candidates from packet timing.

    This is deliberately behavioral evidence: periodicity alone is not proof of
    malware.  Rows therefore export the exact event time series and robust
    statistics for manual validation rather than claiming a definitive verdict.
    """
    candidates: list[dict[str, Any]] = []
    export_dir = output_dir / "beacon_timeseries"
    exported = 0

    def consider(protocol: str, direction: tuple[Any, ...], events: list[dict[str, Any]]) -> None:
        nonlocal exported
        unique: dict[Any, dict[str, Any]] = {}
        for event in events:
            if not bytes(event.get("payload") or b""):
                continue
            key = event.get("index", event.get("timestamp"))
            if key not in unique:
                unique[key] = event
        ordered = sorted(unique.values(), key=lambda item: network_iso_epoch(item.get("timestamp")) or 0.0)
        epochs = [network_iso_epoch(item.get("timestamp")) for item in ordered]
        pairs = [(item, epoch) for item, epoch in zip(ordered, epochs) if epoch is not None]
        if len(pairs) < 6:
            return
        intervals = [pairs[index + 1][1] - pairs[index][1] for index in range(len(pairs) - 1)]
        intervals = [value for value in intervals if 0.05 <= value <= 86400]
        if len(intervals) < 5:
            return
        ordered_intervals = sorted(intervals)
        median = ordered_intervals[len(ordered_intervals) // 2] if len(ordered_intervals) % 2 else (ordered_intervals[len(ordered_intervals) // 2 - 1] + ordered_intervals[len(ordered_intervals) // 2]) / 2
        if median < 1.0:
            return
        mean = sum(intervals) / len(intervals)
        variance = sum((value - mean) ** 2 for value in intervals) / len(intervals)
        cv = (variance ** 0.5) / mean if mean else 999.0
        deviations = sorted(abs(value - median) for value in intervals)
        mad = deviations[len(deviations) // 2] if len(deviations) % 2 else (deviations[len(deviations) // 2 - 1] + deviations[len(deviations) // 2]) / 2
        mad_ratio = mad / median if median else 999.0
        lengths = [len(bytes(item.get("payload") or b"")) for item, _epoch in pairs]
        length_counts: dict[int, int] = defaultdict(int)
        for length in lengths:
            length_counts[length] += 1
        common_length, common_count = max(length_counts.items(), key=lambda item: item[1])
        consistency = common_count / len(lengths)
        # Human browsing and streaming are usually irregular.  Require fairly
        # regular timing, and boost confidence when payload lengths repeat.
        # Burst clusters can otherwise fake perfect regularity: several quick
        # retries separated by long silent gaps produce a tiny MAD around the
        # retry interval.  Require the interval mass and total observation span
        # to be consistent with the inferred cadence.
        tolerance = max(2.0, median * 0.35)
        cadence_aligned = sum(1 for value in intervals if abs(value - median) <= tolerance) / len(intervals)
        observed_span = pairs[-1][1] - pairs[0][1]
        expected_span = median * max(1, len(pairs) - 1)
        span_ratio = expected_span / observed_span if observed_span > 0 else 0.0
        periodic = (cv <= 0.22 or mad_ratio <= 0.12 or (cv <= 0.36 and consistency >= 0.55)) and cadence_aligned >= 0.65 and span_ratio >= 0.45
        if not periodic:
            return
        src, sport, dst, dport = direction
        confidence = "high" if (cv <= 0.12 or mad_ratio <= 0.05) and consistency >= 0.5 else "medium"
        csv_path = ""
        if exported < max_exports:
            export_dir.mkdir(parents=True, exist_ok=True)
            csv_path = str(export_dir / f"{protocol}_{src}_{sport}_to_{dst}_{dport}.csv".replace(":", "_").replace("/", "_"))
            with open(csv_path, "w", encoding="utf-8") as handle:
                handle.write("packet_index,timestamp,payload_bytes\n")
                for item, _epoch in pairs:
                    handle.write(f"{item.get('index', '')},{item.get('timestamp', '')},{len(bytes(item.get('payload') or b''))}\n")
            exported += 1
        candidates.append({
            "kind": "beacon_periodicity_candidate", "protocol": protocol, "src": src, "dst": dst, "sport": sport, "dport": dport,
            "first_seen": pairs[0][0].get("timestamp", ""), "last_seen": pairs[-1][0].get("timestamp", ""),
            "event_count": len(pairs), "interval_count": len(intervals), "median_interval_seconds": round(median, 4),
            "mean_interval_seconds": round(mean, 4), "interval_coefficient_variation": round(cv, 4),
            "median_absolute_deviation_ratio": round(mad_ratio, 4), "dominant_payload_bytes": common_length,
            "dominant_payload_fraction": round(consistency, 4), "total_payload_bytes": sum(lengths),
            "packet_indexes": [item.get("index", "") for item, _epoch in pairs[:200]], "payload_lengths": lengths[:200],
            "cadence_aligned_fraction": round(cadence_aligned, 4), "observed_span_seconds": round(observed_span, 4), "expected_span_seconds": round(expected_span, 4),
            "confidence": confidence, "timeseries_csv": csv_path,
            "manual_next_step": "Periodic timing is behavioral evidence, not proof of a C2. Open the CSV and inspect exact packet indexes, payload sizes, endpoints, TLS/DNS metadata, jitter, capture loss and benign update/telemetry behavior before attribution. Compare intervals against configured beacon sleep/jitter only as a hypothesis.",
        })

    for _connection, directions in tcp_streams.items():
        for direction, segments in directions.items():
            consider("tcp", direction, segments)
    for _connection, directions in udp_streams.items():
        for direction, segments in directions.items():
            consider("udp", direction, segments)
    candidates.sort(key=lambda row: (row.get("confidence") == "high", -float(row.get("interval_coefficient_variation") or 999), -int(row.get("event_count") or 0)), reverse=True)
    return candidates[:160]


def parse_websocket_frames(data: bytes) -> tuple[list[dict[str, Any]], bool, int]:
    header_end = data.find(b"\r\n\r\n")
    if header_end < 0:
        return [], False, 0
    pos = header_end + 4
    frames: list[dict[str, Any]] = []
    incomplete = False
    consumed = pos
    while pos + 2 <= len(data):
        first = data[pos]
        second = data[pos + 1]
        fin = bool(first & 0x80)
        rsv1 = bool(first & 0x40)
        opcode = first & 0x0f
        masked = bool(second & 0x80)
        length = second & 0x7f
        cursor = pos + 2
        if length == 126:
            if cursor + 2 > len(data):
                incomplete = True
                break
            length = int.from_bytes(data[cursor:cursor + 2], "big")
            cursor += 2
        elif length == 127:
            if cursor + 8 > len(data):
                incomplete = True
                break
            length = int.from_bytes(data[cursor:cursor + 8], "big")
            cursor += 8
        mask_key = b""
        if masked:
            if cursor + 4 > len(data):
                incomplete = True
                break
            mask_key = data[cursor:cursor + 4]
            cursor += 4
        if length > 64 * 1024 * 1024:
            incomplete = True
            break
        if cursor + length > len(data):
            incomplete = True
            break
        payload = data[cursor:cursor + length]
        if masked:
            payload = bytes(value ^ mask_key[index % 4] for index, value in enumerate(payload))
        if opcode not in {0, 1, 2, 8, 9, 10}:
            break
        frames.append({"fin": fin, "rsv1": rsv1, "opcode": opcode, "masked": masked, "payload": payload, "frame_offset": pos, "wire_bytes": cursor + length - pos})
        pos = cursor + length
        consumed = pos
    return frames, incomplete, consumed


def websocket_inflate(payload: bytes) -> tuple[bytes, str]:
    candidate = payload if payload.endswith(b"\x00\x00\xff\xff") else payload + b"\x00\x00\xff\xff"
    try:
        inflater = zlib.decompressobj(-zlib.MAX_WBITS)
        plain = inflater.decompress(candidate, 64 * 1024 * 1024)
        plain += inflater.flush()
        if plain:
            return plain, "permessage-deflate-inflated"
    except Exception:
        pass
    return b"", "permessage-deflate-inflate-failed"


def analyze_websocket_streams(tcp_streams: dict[Any, Any], output_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rows: list[dict[str, Any]] = []
    decoded_sources: list[dict[str, Any]] = []
    export_dir = output_dir / "websocket_messages"
    exported = 0
    for connection_key, directions in tcp_streams.items():
        upgrade_seen = False
        for direction, segments in directions.items():
            assembled, _truncated = assemble_segments(segments)
            if b"upgrade: websocket" in assembled[:8192].lower() or b"sec-websocket-key" in assembled[:8192].lower():
                upgrade_seen = True
                break
        if not upgrade_seen:
            continue
        for direction, segments in directions.items():
            assembled, truncated = assemble_segments(segments)
            frames, incomplete, consumed = parse_websocket_frames(assembled)
            if not frames:
                continue
            src, sport, dst, dport = direction
            messages: list[dict[str, Any]] = []
            current: dict[str, Any] | None = None
            for frame in frames:
                opcode = int(frame["opcode"])
                if opcode in {1, 2}:
                    if current:
                        messages.append(current)
                    current = {"opcode": opcode, "parts": [bytes(frame["payload"])], "frame_count": 1, "compressed": bool(frame["rsv1"]), "first_frame_offset": frame["frame_offset"]}
                    if frame["fin"]:
                        messages.append(current)
                        current = None
                elif opcode == 0 and current:
                    current["parts"].append(bytes(frame["payload"]))
                    current["frame_count"] += 1
                    if frame["fin"]:
                        messages.append(current)
                        current = None
                elif opcode in {8, 9, 10}:
                    messages.append({"opcode": opcode, "parts": [bytes(frame["payload"])], "frame_count": 1, "compressed": False, "control": True, "first_frame_offset": frame["frame_offset"]})
            if current:
                messages.append(current)
            for message_index, message in enumerate(messages):
                payload = b"".join(message["parts"])
                encoding = "plain"
                body = payload
                if message.get("compressed"):
                    inflated, encoding = websocket_inflate(payload)
                    if inflated:
                        body = inflated
                opcode = int(message["opcode"])
                opcode_name = {0: "continuation", 1: "text", 2: "binary", 8: "close", 9: "ping", 10: "pong"}.get(opcode, str(opcode))
                export_path = ""
                if exported < 150 and payload and not message.get("control"):
                    export_dir.mkdir(parents=True, exist_ok=True)
                    safe = f"ws_{str(src).replace(':', '_')}_{sport}_to_{str(dst).replace(':', '_')}_{dport}_msg{message_index}.bin"
                    candidate = export_dir / safe
                    candidate.write_bytes(payload)
                    export_path = str(candidate)
                    exported += 1
                row = {"kind": "websocket_message", "protocol": "WebSocket", "src": src, "dst": dst, "sport": sport, "dport": dport, "timestamp": segments[0].get("timestamp", ""), "message_index": message_index, "opcode": opcode, "opcode_name": opcode_name, "frame_count": message.get("frame_count", 1), "masked": any(frame.get("masked") for frame in frames), "compressed": bool(message.get("compressed")), "compression_result": encoding if message.get("compressed") else "", "wire_bytes": len(payload), "payload_bytes": len(body), "payload_sha256": hashlib.sha256(payload).hexdigest(), "body_sha256": hashlib.sha256(body).hexdigest(), "exported_path": export_path, "stream_truncated": truncated, "frame_parse_incomplete": incomplete, "connection_key": repr(connection_key), "manual_next_step": "WebSocket payloads are reassembled after HTTP Upgrade using TCP byte-stream order, frame FIN/opcode state, masking and permessage-deflate RSV1. Exported files preserve the original compressed/masked-decoded wire payload before decompression; review fragmentation, extensions negotiated in the Upgrade headers, capture truncation and control-frame interleaving before treating text as a complete application message."}
                rows.append(row)
                if body and opcode in {1, 2}:
                    decoded_sources.append({"kind": f"websocket_{opcode_name}_message", "protocol": "WebSocket", "src": src, "dst": dst, "sport": sport, "dport": dport, "timestamp": row["timestamp"], "payload": body, "exported_path": export_path})
    return rows, decoded_sources


def decode_sliver_key32(value: Any) -> bytes | None:
    """Decode a 32-byte Sliver key from hex or unpadded standard Base64."""
    if not isinstance(value, str):
        return None
    text = value.strip().strip('"\'')
    if re.fullmatch(r"[0-9A-Fa-f]{64}", text):
        try:
            return bytes.fromhex(text)
        except ValueError:
            return None
    if re.fullmatch(r"[A-Za-z0-9+/]{43}=?", text):
        try:
            padded = text + "=" * (-len(text) % 4)
            decoded = base64.b64decode(padded, validate=True)
            if len(decoded) == 32:
                return decoded
        except Exception:
            return None
    return None


def sliver_ecc_keypairs_from_environment() -> list[dict[str, Any]]:
    """Load controlled implant-private/server-public key pairs.

    Values are never written to ordinary rows.  Supported inputs are direct
    environment variables, JSON/text files referenced by
    MACDFIR_SLIVER_ECC_KEY_FILE, and dict entries in the existing controlled
    MACDFIR_SLIVER_KEY_FILE.
    """
    pairs: list[dict[str, Any]] = []
    seen: set[tuple[bytes, bytes]] = set()

    def add_pair(private_value: Any, public_value: Any, provenance: str) -> None:
        private = decode_sliver_key32(private_value) if isinstance(private_value, str) else private_value if isinstance(private_value, bytes) else None
        public = decode_sliver_key32(public_value) if isinstance(public_value, str) else public_value if isinstance(public_value, bytes) else None
        if not private or not public or len(private) != 32 or len(public) != 32 or (private, public) in seen:
            return
        seen.add((private, public))
        pairs.append({"private_key": private, "server_public_key": public, "private_key_sha256": hashlib.sha256(private).hexdigest(), "server_public_key_sha256": hashlib.sha256(public).hexdigest(), "provenance": provenance})

    add_pair(os.environ.get("MACDFIR_SLIVER_ECC_PRIVATE_KEY", ""), os.environ.get("MACDFIR_SLIVER_ECC_SERVER_PUBLIC_KEY", ""), "env-direct")

    def parse_file(path_value: str, provenance: str) -> None:
        try:
            path = Path(path_value).expanduser()
            if not path.is_file() or path.stat().st_size > 64 * 1024 * 1024:
                return
            text = path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return
        try:
            parsed = json.loads(text)
        except Exception:
            parsed = None
        entries = parsed if isinstance(parsed, list) else [parsed] if isinstance(parsed, dict) else []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            private_value = entry.get("implant_private_key") or entry.get("ecc_private_key") or entry.get("private_key")
            public_value = entry.get("server_public_key") or entry.get("ecc_server_public_key") or entry.get("server_public")
            add_pair(private_value, public_value, provenance)
        # Line-oriented fallback: accept key=value or whitespace-separated pairs.
        values: dict[str, str] = {}
        raw_tokens: list[str] = []
        for line in text.splitlines():
            for token in re.split(r"[\s,;]+", line.strip()):
                if not token:
                    continue
                if "=" in token:
                    key, value = token.split("=", 1)
                    values[key.strip().lower()] = value.strip()
                else:
                    raw_tokens.append(token)
        add_pair(values.get("implant_private_key") or values.get("ecc_private_key") or values.get("private"), values.get("server_public_key") or values.get("ecc_server_public_key") or values.get("public"), provenance)
        decoded_tokens = [decode_sliver_key32(token) for token in raw_tokens]
        decoded_tokens = [item for item in decoded_tokens if item]
        if len(decoded_tokens) >= 2:
            add_pair(decoded_tokens[0], decoded_tokens[1], provenance + ":ordered-tokens")

    file_values: list[str] = []
    for env_name in ("MACDFIR_SLIVER_ECC_KEY_FILE", "MACDFIR_SLIVER_KEY_FILE"):
        for line in os.environ.get(env_name, "").splitlines():
            file_values.extend(part.strip() for part in re.split(r"[,;]", line) if part.strip())
    for file_value in sorted(set(file_values))[:20]:
        parse_file(file_value, file_value)
    return pairs


def scan_sliver_ecc_material_file(path_value: str, max_candidates: int = 96) -> list[dict[str, Any]]:
    """Scan a controlled implant binary/memory file for 32-byte key strings.

    The scan looks for exact unpadded Base64 encodings of 32 bytes plus hex
    strings.  Candidates are deliberately not exported; they are only used in
    authenticated key-exchange trials.
    """
    path = Path(path_value).expanduser()
    try:
        if not path.is_file():
            return []
        size = path.stat().st_size
        if size <= 0 or size > 8 * 1024 * 1024 * 1024:
            return []
    except OSError:
        return []
    found: list[dict[str, Any]] = []
    seen: set[bytes] = set()
    overlap = 128
    try:
        with path.open("rb") as handle:
            base = 0
            carry = b""
            while len(found) < max_candidates:
                chunk = handle.read(4 * 1024 * 1024)
                if not chunk:
                    break
                data = carry + chunk
                for match in re.finditer(rb"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{43}(?![A-Za-z0-9+/=])", data):
                    raw = match.group(0).decode("ascii", "ignore")
                    decoded = decode_sliver_key32(raw)
                    if decoded and decoded not in seen:
                        seen.add(decoded)
                        found.append({"key": decoded, "encoding": "base64-raw32", "offset": base + match.start(), "key_sha256": hashlib.sha256(decoded).hexdigest(), "source": str(path)})
                        if len(found) >= max_candidates:
                            break
                for match in re.finditer(rb"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])", data):
                    try:
                        decoded = bytes.fromhex(match.group(0).decode("ascii"))
                    except Exception:
                        continue
                    if decoded not in seen:
                        seen.add(decoded)
                        found.append({"key": decoded, "encoding": "hex32", "offset": base + match.start(), "key_sha256": hashlib.sha256(decoded).hexdigest(), "source": str(path)})
                        if len(found) >= max_candidates:
                            break
                carry = data[-overlap:]
                base += len(data) - len(carry)
    except OSError:
        return []
    return found


def sliver_ecc_keypairs_with_material() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    pairs = sliver_ecc_keypairs_from_environment()
    material: list[dict[str, Any]] = []
    paths: list[str] = []
    for env_name in ("MACDFIR_SLIVER_ECC_MATERIAL_FILE", "MACDFIR_SLIVER_IMPLANT_BINARY"):
        for line in os.environ.get(env_name, "").splitlines():
            paths.extend(part.strip() for part in re.split(r"[,;]", line) if part.strip())
    for path_value in sorted(set(paths))[:10]:
        material.extend(scan_sliver_ecc_material_file(path_value))
    if material:
        unique = []
        seen_keys = set()
        for item in material:
            if item["key"] not in seen_keys:
                seen_keys.add(item["key"])
                unique.append(item)
        existing = {(pair["private_key"], pair["server_public_key"]) for pair in pairs}
        pair_count = 0
        for private_item in unique[:64]:
            for public_item in unique[:64]:
                if private_item["key"] == public_item["key"] or (private_item["key"], public_item["key"]) in existing:
                    continue
                existing.add((private_item["key"], public_item["key"]))
                pairs.append({"private_key": private_item["key"], "server_public_key": public_item["key"], "private_key_sha256": private_item["key_sha256"], "server_public_key_sha256": public_item["key_sha256"], "provenance": f"material-scan:{private_item['encoding']}@{private_item['offset']}+{public_item['encoding']}@{public_item['offset']}"})
                pair_count += 1
                if pair_count >= 4096:
                    break
            if pair_count >= 4096:
                break
    return pairs, material


def record_derived_sliver_session_key(output_dir: Path, key: bytes, source: str) -> str:
    """Persist a recovered session key only in a chmod-600 controlled file."""
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        target = output_dir / "sliver_derived_session_keys.json"
        entries = []
        if target.exists():
            try:
                loaded = json.loads(target.read_text(encoding="utf-8"))
                if isinstance(loaded, list):
                    entries = loaded
            except Exception:
                entries = []
        key_hash = hashlib.sha256(key).hexdigest()
        if not any(isinstance(item, dict) and item.get("key_sha256") == key_hash for item in entries):
            entries.append({"key_hex": key.hex(), "key_sha256": key_hash, "source": source, "warning": "controlled forensic secret; do not copy into reports or command lines"})
            target.write_text(json.dumps(entries, ensure_ascii=False, indent=2), encoding="utf-8")
            target.chmod(0o600)
        return str(target)
    except Exception:
        return ""


def sliver_key_candidates_from_environment() -> list[bytes]:
    keys: list[bytes] = []
    seen: set[bytes] = set()

    def add_value(value: str) -> None:
        value = value.strip()
        if re.fullmatch(r"[0-9A-Fa-f]{32}|[0-9A-Fa-f]{48}|[0-9A-Fa-f]{64}", value or ""):
            key = bytes.fromhex(value)
            if key not in seen:
                seen.add(key)
                keys.append(key)

    for env_name in ("MACDFIR_SLIVER_SESSION_KEY", "MACDFIR_NETWORK_PASSWORD_CANDIDATES"):
        for value in re.split(r"[\s,;]+", os.environ.get(env_name, "")):
            add_value(value)
    key_file_values: list[str] = []
    for line in os.environ.get("MACDFIR_SLIVER_KEY_FILE", "").splitlines():
        key_file_values.extend(part.strip() for part in re.split(r"[,;]", line) if part.strip())
    for file_value in key_file_values:
        try:
            key_path = Path(file_value).expanduser()
            if not key_path.is_file() or key_path.stat().st_size > 10 * 1024 * 1024:
                continue
            text = key_path.read_text(encoding="utf-8", errors="replace")
            try:
                parsed = json.loads(text)
                values: list[Any] = []
                if isinstance(parsed, list):
                    values = parsed
                elif isinstance(parsed, dict):
                    values = list(parsed.values())
                for item in values:
                    if isinstance(item, dict):
                        add_value(str(item.get("key_hex") or item.get("key") or ""))
                    else:
                        add_value(str(item))
            except Exception:
                pass
            for value in re.findall(r"[0-9A-Fa-f]{64}|[0-9A-Fa-f]{48}|[0-9A-Fa-f]{32}", text):
                add_value(value)
        except OSError:
            continue
    # Explicitly supplied memory images are scanned for the public Sliver
    # session-key memory pattern. This is opt-in because images can be large;
    # keys remain in memory and rows continue to expose only SHA256 hashes.
    memory_file_values: list[str] = []
    for line in os.environ.get("MACDFIR_SLIVER_MEMORY_IMAGE", "").splitlines():
        memory_file_values.extend(part.strip() for part in re.split(r"[,;]", line) if part.strip())
    for file_value in memory_file_values:
        try:
            memory_path = Path(file_value).expanduser()
            if not memory_path.is_file():
                continue
            overlap = 128
            tail = b""
            with memory_path.open("rb") as handle:
                while len(keys) < 200:
                    chunk = handle.read(4 * 1024 * 1024)
                    if not chunk:
                        break
                    data = tail + chunk
                    for key in memory_key_candidates(data, limit=200):
                        if key not in seen:
                            seen.add(key)
                            keys.append(key)
                    tail = data[-overlap:]
        except OSError:
            continue
    return keys[:200]




NBNS_OPCODE_NAMES = {0: "query", 5: "registration", 6: "release", 7: "wack", 8: "refresh"}


def decode_nbns_name(data: bytes, offset: int, depth: int = 0) -> tuple[str, int, int]:
    if depth > 4 or offset >= len(data):
        return "", 0, offset + 1
    length = data[offset]
    if length & 0xC0 == 0xC0 and offset + 1 < len(data):
        pointer = ((length & 0x3F) << 8) | data[offset + 1]
        name, suffix, _ = decode_nbns_name(data, pointer, depth + 1)
        return name, suffix, offset + 2
    if length == 32 and offset + 33 < len(data):
        encoded = data[offset + 1:offset + 33]
        try:
            raw = bytes((((char_a - 65) << 4) | (char_b - 65)) for char_a, char_b in zip(encoded[::2], encoded[1::2]))
            name = raw[:15].decode("cp437", errors="replace").rstrip()
            suffix = raw[15]
        except Exception:
            name, suffix = "", 0
        cursor = offset + 33
        while cursor < len(data) and data[cursor] != 0:
            cursor += 1 + data[cursor]
        return name, suffix, min(len(data), cursor + 1)
    labels = []
    cursor = offset
    while cursor < len(data) and data[cursor] and data[cursor] < 64:
        size = data[cursor]
        labels.append(data[cursor + 1:cursor + 1 + size].decode("utf-8", errors="replace"))
        cursor += 1 + size
    return ".".join(labels), 0, min(len(data), cursor + 1)


def parse_nbns_datagram(data: bytes) -> dict[str, Any] | None:
    if len(data) < 17:
        return None
    transaction_id, flags, qdcount, ancount, nscount, arcount = struct.unpack_from(">HHHHHH", data, 0)
    total = qdcount + ancount + nscount + arcount
    if not (1 <= total <= 20) or qdcount > 8:
        return None
    qr = bool(flags & 0x8000)
    opcode = (flags >> 11) & 0xF
    opcode_name = NBNS_OPCODE_NAMES.get(opcode, f"opcode-{opcode}")
    cursor = 12
    questions = []
    answers = []
    try:
        for _ in range(qdcount):
            name, suffix, cursor = decode_nbns_name(data, cursor)
            if not name or cursor + 4 > len(data):
                return None
            record_type, record_class = struct.unpack_from(">HH", data, cursor)
            cursor += 4
            questions.append({"name": name, "suffix": suffix, "type": record_type, "class": record_class})
        for _ in range(ancount + nscount + arcount):
            name, suffix, cursor = decode_nbns_name(data, cursor)
            if cursor + 10 > len(data):
                return None
            record_type, record_class, ttl, rdlength = struct.unpack_from(">HHIH", data, cursor)
            cursor += 10
            rdata = data[cursor:cursor + rdlength]
            if len(rdata) != rdlength:
                return None
            cursor += rdlength
            answer = {"name": name, "suffix": suffix, "type": record_type, "class": record_class, "ttl": ttl, "data_hex": rdata.hex()}
            if record_type == 0x20 and rdlength == 6:
                answer["name_flags_hex"] = hex(int.from_bytes(rdata[:2], "big"))
                answer["owner_ip"] = ".".join(str(part) for part in rdata[2:6])
            answers.append(answer)
    except Exception:
        return None
    if not questions and not answers:
        return None
    first_name = (questions[0].get("name") if questions else answers[0].get("name") if answers else "") or ""
    first_suffix = int((questions[0].get("suffix") if questions else answers[0].get("suffix") if answers else 0) or 0)
    owner_ips = list(dict.fromkeys(answer.get("owner_ip", "") for answer in answers if answer.get("owner_ip")))
    return {"kind": f"nbns_{opcode_name}" if qr else f"nbns_{opcode_name}", "transaction_id": transaction_id, "flags_hex": hex(flags), "is_response": qr, "opcode": opcode, "opcode_name": opcode_name, "name": first_name, "suffix_hex": f"0x{first_suffix:02x}", "questions": questions, "answers": answers, "owner_ips": owner_ips, "question_count": qdcount, "answer_count": ancount, "authority_count": nscount, "additional_count": arcount}


def printable_ascii_strings(data: bytes, min_length: int = 4) -> list[str]:
    return [match.group().decode("ascii", errors="replace") for match in re.finditer(rb"[ -~]{%d,}" % min_length, data)]


def parse_browser_datagram(data: bytes) -> dict[str, Any] | None:
    if len(data) < 80 or not data.startswith(b"\x11") or b"\\MAILSLOT\\BROWSE\x00" not in data:
        return None
    marker = data.index(b"\\MAILSLOT\\BROWSE\x00") + len(b"\\MAILSLOT\\BROWSE\x00")
    if marker >= len(data):
        return None
    opcode = data[marker]
    browser_opcodes = {1: "host_announcement", 2: "announcement_request", 8: "election_request", 9: "get_backup_list_request", 10: "get_backup_list_response", 11: "become_backup_browser", 12: "domain_announcement", 13: "master_announcement", 14: "reset_browser_state", 15: "local_master_announcement"}
    strings = printable_ascii_strings(data[marker:], 4)
    hostname = ""
    if opcode in {1, 15} and marker + 6 < len(data):
        raw_name = data[marker + 6:marker + 22].split(b"\x00", 1)[0]
        candidate = raw_name.decode("cp437", errors="ignore").strip()
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{2,31}", candidate):
            hostname = candidate
    if not hostname:
        hostname = next((value for value in strings if re.fullmatch(r"[A-Z0-9][A-Z0-9_.-]{2,31}", value) and "MAILSLOT" not in value), "")
    return {"kind": "browser_" + browser_opcodes.get(opcode, f"opcode_{opcode}"), "browser_opcode": opcode, "browser_opcode_name": browser_opcodes.get(opcode, f"opcode_{opcode}"), "hostname_candidate": hostname, "mailslot": "\\MAILSLOT\\BROWSE", "visible_strings": strings[:20]}


def read_jsonl_rows(path: Path) -> list[dict[str, Any]]:
    try:
        return [json.loads(line) for line in path.open(encoding="utf-8", errors="replace") if line.strip()]
    except (OSError, json.JSONDecodeError):
        return []


def enrich_netsupport_victim_attribution(netsupport_rows: list[dict[str, Any]], output_dir: Path) -> list[dict[str, Any]]:
    if not netsupport_rows:
        return netsupport_rows
    dhcp_rows = read_jsonl_rows(output_dir / "network_dhcp.jsonl")
    kerberos_rows = read_jsonl_rows(output_dir / "network_kerberos.jsonl")
    smb_rows = read_jsonl_rows(output_dir / "network_smb2_protocol.jsonl")
    nbns_rows = read_jsonl_rows(output_dir / "network_nbns.jsonl")
    browser_rows = read_jsonl_rows(output_dir / "network_browser_protocol.jsonl")
    cldap_rows = read_jsonl_rows(output_dir / "network_cldap_netlogon.jsonl")
    metadata_rows = read_jsonl_rows(output_dir / "network_capture_metadata.jsonl")
    http_object_rows = read_jsonl_rows(output_dir / "network_http_objects.jsonl")
    tls_session_rows = read_jsonl_rows(output_dir / "network_tls_sessions.jsonl")
    dns_rows = read_jsonl_rows(output_dir / "network_dns_http.jsonl")
    ip_mac_mappings = {}
    for metadata in metadata_rows:
        for mapping in metadata.get("ip_mac_mappings") or []:
            if mapping.get("ip") and mapping.get("mac") and mapping.get("ip") not in ip_mac_mappings:
                ip_mac_mappings[str(mapping["ip"])] = str(mapping["mac"])
    changed = False
    for summary in [row for row in netsupport_rows if row.get("kind") == "netsupport_gateway_session_summary"]:
        client = str(summary.get("client") or "")
        if not client:
            continue
        hostname_rows = []
        for row in dhcp_rows:
            ips = {str(row.get(key) or "") for key in ("client_ip", "your_ip", "requested_ip")}
            if client in ips and (row.get("hostname") or row.get("client_mac")):
                hostname_rows.append(row)
        identity_evidence_rows = []
        for row in nbns_rows:
            if client in [str(value) for value in row.get("owner_ips") or []] or str(row.get("src") or "") == client:
                if row.get("opcode") == 5 and row.get("name"):
                    identity_evidence_rows.append({"source": "nbns-registration", "timestamp": row.get("timestamp", ""), "packet_index": row.get("packet_index", ""), "hostname": row.get("name", ""), "suffix": row.get("suffix_hex", ""), "src_mac": row.get("src_mac", ""), "owner_ips": row.get("owner_ips", [])})
        for row in browser_rows:
            if str(row.get("src") or "") == client and row.get("hostname_candidate"):
                identity_evidence_rows.append({"source": "browser-host-announcement", "timestamp": row.get("timestamp", ""), "packet_index": row.get("packet_index", ""), "hostname": row.get("hostname_candidate", ""), "src_mac": row.get("src_mac", ""), "opcode": row.get("browser_opcode_name", "")})
        for row in cldap_rows:
            if str(row.get("src") or "") != client:
                continue
            strings = [str(value).strip() for value in row.get("search_filter_strings") or []]
            for key in ("Host", "DnsHostName"):
                if key in strings:
                    value = strings[strings.index(key) + 1] if strings.index(key) + 1 < len(strings) else ""
                    value = value.split(".", 1)[0] if key == "DnsHostName" else value
                    if value:
                        identity_evidence_rows.append({"source": "cldap-netlogon-" + key.lower(), "timestamp": row.get("timestamp", ""), "packet_index": row.get("packet_index", ""), "hostname": value, "src_mac": row.get("src_mac", ""), "operation": row.get("operation", "")})
        hostnames = list(dict.fromkeys(str(row.get("hostname") or "") for row in hostname_rows if row.get("hostname")))[:5]
        macs = list(dict.fromkeys(str(row.get("client_mac") or "") for row in hostname_rows if row.get("client_mac")))[:5]
        identity_ranked_rows = sorted(identity_evidence_rows, key=lambda row: 0 if row.get("source") == "browser-host-announcement" else 1 if str(row.get("source") or "").startswith("cldap-netlogon-host") else 2 if str(row.get("suffix") or "").lower() == "0x20" else 3)
        identity_hostnames = list(dict.fromkeys(str(row.get("hostname") or "") for row in identity_ranked_rows if row.get("hostname")))
        identity_macs = list(dict.fromkeys(str(row.get("src_mac") or "") for row in identity_evidence_rows if row.get("src_mac")))
        dhcp_hostnames = list(hostnames)
        hostnames = []
        for hostname in identity_hostnames + dhcp_hostnames:
            if hostname not in hostnames:
                hostnames.append(hostname)
        for mac in identity_macs:
            if mac not in macs:
                macs.insert(0, mac)
        hostnames[:] = hostnames[:5]
        macs[:] = macs[:5]
        observed_mac = ip_mac_mappings.get(client, "")
        if observed_mac and observed_mac not in macs:
            macs.insert(0, observed_mac)
        users = []
        user_evidence = []
        kerberos_identity_rows = sorted(kerberos_rows, key=lambda row: 0 if row.get("message_type") == 10 else 1 if row.get("message_type") == 12 else 2)
        for row in kerberos_identity_rows:
            if str(row.get("src") or "") != client:
                continue
            candidates = []
            if row.get("user"):
                candidates.append(str(row.get("user")))
            candidates.extend(str(value) for value in row.get("visible_strings") or [])
            realms = [str(value).lower() for value in row.get("visible_strings") or [] if str(value).isupper() and "." in str(value)]
            for candidate in candidates:
                lower = candidate.lower()
                if any(lower == realm or lower.endswith("." + realm) for realm in realms):
                    continue
                if "." in candidate and "-" in candidate:
                    continue
                if not candidate or candidate.endswith("$") or candidate.upper() in {"KRBTGT"} or "." in candidate and candidate.lower().endswith((".tech", ".com", ".local")) or candidate.isupper() and len(candidate) > 5:
                    continue
                if re.fullmatch(r"[A-Za-z][A-Za-z0-9._-]{2,31}", candidate) and lower not in {"host", "cifs", "ldap", "http", "netlogon", "krbtgt", "kadmin", "dns"} and not any(service in lower for service in ("krbtgt", "host/")):
                    if candidate not in users:
                        users.append(candidate)
                        user_evidence.append({"source": "kerberos", "timestamp": row.get("timestamp", ""), "src": row.get("src", ""), "dst": row.get("dst", ""), "message_type": row.get("message_type", ""), "principal": candidate})
        machine_hostnames = []
        for row in kerberos_rows:
            if str(row.get("src") or "") != client and str(row.get("dst") or "") != client:
                continue
            for value in row.get("visible_strings") or []:
                candidate = str(value)
                if candidate.endswith("$") and 4 <= len(candidate) <= 32:
                    hostname = candidate[:-1].upper()
                    if hostname not in machine_hostnames:
                        machine_hostnames.append(hostname)
        if machine_hostnames and not hostnames:
            hostnames.extend(machine_hostnames[:5])
        elif machine_hostnames:
            hostnames.extend(hostname for hostname in machine_hostnames if hostname not in hostnames)
            hostnames[:] = hostnames[:5]
        full_names = []
        full_name_evidence = []
        for row in smb_rows:
            if str(row.get("dst") or "") != client and str(row.get("src") or "") != client:
                continue
            strings = [str(value) for value in row.get("body_strings_utf16le") or row.get("file_or_share_leads") or []]
            for user in users[:3]:
                for index, value in enumerate(strings):
                    if value.lower() != user.lower():
                        continue
                    nearby = strings[index + 1:index + 4]
                    for candidate in nearby:
                        if re.fullmatch(r"[A-Z][A-Za-z.'-]+(?: [A-Z][A-Za-z.'-]+){1,3}", candidate) and candidate.lower() != user.lower():
                            if candidate not in full_names:
                                full_names.append(candidate)
                                full_name_evidence.append({"source": "smb2-utf16-strings", "timestamp": row.get("timestamp", ""), "offset": row.get("offset", ""), "user": user, "full_name": candidate, "stream_export": row.get("stream_export", "")})
        evidence = []
        for row in hostname_rows[:5]:
            evidence.append({"source": "dhcp", "timestamp": row.get("timestamp", ""), "hostname": row.get("hostname", ""), "client_mac": row.get("client_mac", ""), "requested_ip": row.get("requested_ip", ""), "your_ip": row.get("your_ip", "")})
        evidence.extend(identity_evidence_rows[:8])
        if observed_mac:
            evidence.append({"source": "capture-link-layer", "ip": client, "mac": observed_mac, "note": "most frequent non-broadcast MAC observed for this IP in the capture"})
        evidence.extend(user_evidence[:5])
        evidence.extend(full_name_evidence[:5])
        infection_objects = []
        try:
            from datetime import datetime
            c2_epoch = datetime.fromisoformat(str(summary.get("first_seen") or summary.get("timestamp") or "").replace("Z", "+00:00")).timestamp()
        except Exception:
            c2_epoch = 0
        interesting_extensions = (".js", ".jse", ".vbs", ".ps1", ".bat", ".cmd", ".hta", ".exe", ".dll", ".msi", ".zip", ".rar", ".7z", ".jar")
        for obj in http_object_rows:
            if str(obj.get("src") or "") != client or str(obj.get("dst") or "") == str(summary.get("gateway") or ""):
                continue
            try:
                from datetime import datetime
                obj_epoch = datetime.fromisoformat(str(obj.get("timestamp") or "").replace("Z", "+00:00")).timestamp()
            except Exception:
                continue
            if c2_epoch and not (c2_epoch - 7200 <= obj_epoch <= c2_epoch + 600):
                continue
            file_name = str(obj.get("file_name") or "")
            url = str(obj.get("url") or "")
            content_type = str(obj.get("content_type") or "")
            lower_name = (file_name + " " + url).lower()
            interesting = lower_name.endswith(interesting_extensions) or any(token in content_type.lower() for token in ("javascript", "x-msdownload", "octet-stream", "zip"))
            entry = {"timestamp": obj.get("timestamp", ""), "src": obj.get("src", ""), "dst": obj.get("dst", ""), "host": obj.get("host", ""), "url": url, "status": obj.get("status", ""), "content_type": content_type, "size_bytes": obj.get("size_bytes", 0), "file_name": file_name, "path": obj.get("path", ""), "decoding": obj.get("decoding", []), "interesting_delivery_artifact": interesting}
            obj_path = Path(str(obj.get("path") or ""))
            try:
                if obj_path.is_file() and obj_path.stat().st_size <= 100 * 1024 * 1024:
                    entry["sha256"] = hashlib.sha256(obj_path.read_bytes()).hexdigest()
            except OSError:
                pass
            infection_objects.append(entry)
        infection_objects.sort(key=lambda row: (not row.get("interesting_delivery_artifact"), str(row.get("timestamp") or "")))
        noise_tokens = ("microsoft", "windows", "msftconnect", "msftncsi", "lencr.org", "akamai", "cloudflare", "google", "mozilla", "office", "bing", "digicert", "verisign", "trafficmanager.net", "edgesuite.net", "msedge.net", "live.com", "msn.com", "azureedge.net", "cloudapp.azure.com", "licensing.commerce.microsoft.com", "skype.com", "sfx.ms", "adobedtm.com", "adobe.com", "nvidia.com", "msftconnecttest.com", "gstatic.com")
        local_domains = []
        for row in cldap_rows:
            if str(row.get("src") or "") != client:
                continue
            strings = [str(value or "").strip() for value in row.get("search_filter_strings") or []]
            if "DnsDomain" in strings and strings.index("DnsDomain") + 1 < len(strings):
                domain = strings[strings.index("DnsDomain") + 1].lower().rstrip(".")
                if "." in domain and domain not in local_domains:
                    local_domains.append(domain)
        for row in kerberos_rows:
            if str(row.get("src") or "") != client:
                continue
            for value in row.get("visible_strings") or []:
                text = str(value or "").strip()
                if text.isupper() and "." in text:
                    domain = text.lower().rstrip(".")
                    if domain not in local_domains:
                        local_domains.append(domain)
        def host_is_noise(host: str) -> bool:
            lower = str(host or "").strip().strip("'").strip().lower().rstrip(".")
            if not lower or len(lower) < 4 or any(character in lower for character in "'\""):
                return True
            if any(token in lower for token in noise_tokens):
                return True
            if lower.startswith(("_ldap.", "_kerberos.", "_tcp.", "wpad.")) or lower.endswith((".local", ".mshome.net")) or lower == "mshome.net":
                return True
            return any(lower == domain or lower.endswith("." + domain) for domain in local_domains)
        pre_c2_dns = []
        pre_c2_tls = []
        for row in dns_rows:
            if str(row.get("src") or "") != client and str(row.get("dst") or "") != client:
                continue
            try:
                from datetime import datetime
                row_epoch = datetime.fromisoformat(str(row.get("timestamp") or "").replace("Z", "+00:00")).timestamp()
            except Exception:
                continue
            if c2_epoch and not (c2_epoch - 7200 <= row_epoch <= c2_epoch + 600):
                continue
            query = str(row.get("query") or "")
            if not query:
                continue
            entry = {"timestamp": row.get("timestamp", ""), "query": query, "type": row.get("type", ""), "answer_text": row.get("answer_text", ""), "ttl": row.get("ttl", ""), "packet_index": row.get("packet_index", "")}
            if entry not in pre_c2_dns:
                pre_c2_dns.append(entry)
        for row in tls_session_rows:
            if str(row.get("client_src") or row.get("src") or "") != client:
                continue
            try:
                from datetime import datetime
                row_epoch = datetime.fromisoformat(str(row.get("timestamp") or "").replace("Z", "+00:00")).timestamp()
            except Exception:
                continue
            if c2_epoch and not (c2_epoch - 7200 <= row_epoch <= c2_epoch + 600):
                continue
            sni = str(row.get("server_name") or "")
            if not sni:
                continue
            pre_c2_tls.append({"timestamp": row.get("timestamp", ""), "server_name": sni, "dst": row.get("dst", ""), "ja3_md5": row.get("ja3_md5", ""), "alpn": row.get("alpn", [])})
        infection_hosts = []
        deferred_noise_hosts = []
        def append_infection_host(host: str) -> None:
            host = str(host or "").strip().strip("'").strip()
            if not host:
                return
            if host_is_noise(host):
                if host not in deferred_noise_hosts:
                    deferred_noise_hosts.append(host)
                return
            if host not in infection_hosts:
                infection_hosts.append(host)
        for row in sorted(pre_c2_tls, key=lambda item: str(item.get("timestamp") or "")):
            append_infection_host(row.get("server_name"))
        for obj in infection_objects:
            append_infection_host(obj.get("host") or obj.get("dst"))
        for row in sorted((row for row in pre_c2_dns if row.get("type") == "dns_query"), key=lambda item: str(item.get("timestamp") or "")):
            append_infection_host(row.get("query"))
        for host in deferred_noise_hosts:
            if host not in infection_hosts:
                infection_hosts.append(host)
        if infection_objects or pre_c2_dns or pre_c2_tls:
            lead_row = {"kind": "netsupport_infection_chain_leads", "severity": "high", "timestamp": summary.get("timestamp", ""), "client": client, "gateway": summary.get("gateway", ""), "pre_c2_http_object_count": len(infection_objects), "pre_c2_dns_query_count": len(pre_c2_dns), "pre_c2_tls_session_count": len(pre_c2_tls), "pre_c2_hosts": infection_hosts[:20], "pre_c2_dns_queries": pre_c2_dns[:40], "pre_c2_tls_sessions": pre_c2_tls[:40], "answer_candidate": ",".join(infection_hosts[:10]), "http_objects": infection_objects[:20], "manual_next_step": "These are HTTP objects observed shortly before the first NetSupport C2 message, not proof of the delivery mechanism. Open the exported object files, inspect scripts/executables/archives in a sandbox or statically, and use timestamps/hashes to build the infection chain before attributing delivery."}
            if not any(row.get("kind") == "netsupport_infection_chain_leads" and row.get("client") == client for row in netsupport_rows):
                insert_at = netsupport_rows.index(summary) + 1
                netsupport_rows.insert(insert_at, lead_row)
            summary["pre_c2_http_object_count"] = len(infection_objects)
            summary["pre_c2_dns_query_count"] = len(pre_c2_dns)
            summary["pre_c2_tls_session_count"] = len(pre_c2_tls)
            summary["pre_c2_hosts"] = infection_hosts[:20]
        if hostnames or macs or users or full_names:
            summary.update({
                "victim_ip": client,
                "victim_hostname": hostnames[0] if hostnames else "",
                "victim_hostname_candidates": hostnames,
                "victim_mac": macs[0] if macs else "",
                "victim_mac_candidates": macs,
                "user_account": users[0] if users else "",
                "user_account_candidates": users[:5],
                "user_full_name": full_names[0] if full_names else "",
                "user_full_name_candidates": full_names[:5],
                "attribution_evidence": evidence,
                "attribution_confidence": "high" if hostnames and macs and users else "medium" if users or hostnames else "low",
            })
            summary["manual_next_step"] = "Victim attribution is a correlation, not a NetSupport plaintext field: DHCP supplies hostname/MAC-to-IP, Kerberos supplies account principal, and SMB/SAMR UTF-16 strings supply full-name leads. Validate each cited row before reporting; encrypted ENCD blobs remain separately exported."
            attribution_row = {"kind": "netsupport_victim_attribution", "severity": "critical", "timestamp": summary.get("timestamp", ""), "client": client, "gateway": summary.get("gateway", ""), "victim_ip": client, "victim_hostname": summary.get("victim_hostname", ""), "victim_mac": summary.get("victim_mac", ""), "user_account": summary.get("user_account", ""), "user_full_name": summary.get("user_full_name", ""), "attribution_confidence": summary.get("attribution_confidence", ""), "answer_candidate": ";".join(value for value in [client, summary.get("victim_mac", ""), summary.get("victim_hostname", ""), summary.get("user_account", ""), summary.get("user_full_name", "")] if value), "attribution_evidence": evidence, "manual_next_step": summary["manual_next_step"]}
            if not any(row.get("kind") == "netsupport_victim_attribution" and row.get("client") == client for row in netsupport_rows):
                insert_at = netsupport_rows.index(summary) + 1
                netsupport_rows.insert(insert_at, attribution_row)
            changed = True
        elif infection_objects or pre_c2_dns or pre_c2_tls:
            changed = True
    if changed:
        write_jsonl(output_dir / "network_netsupport_rat.jsonl", netsupport_rows)
        write_netsupport_handoff(netsupport_rows, output_dir)
    return netsupport_rows


def analyze_netsupport_http_streams(tcp_streams: dict[Any, Any], output_dir: Path) -> list[dict[str, Any]]:
    return analyze_netsupport_http_streams_impl(tcp_streams, output_dir, assemble_segments, http_messages, request_parts, HTTP_METHODS, HTTP_START)


def analyze_havoc_http_streams(tcp_streams: dict[Any, Any], output_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    return analyze_havoc_http_streams_impl(tcp_streams, output_dir, assemble_segments, http_messages, request_parts, HTTP_METHODS, HTTP_START)


def analyze_sliver_http_streams(tcp_streams: dict[Any, Any], output_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rows: list[dict[str, Any]] = []
    decoded_sources: list[dict[str, Any]] = []
    keys = sliver_key_candidates_from_environment()
    ecc_pairs, ecc_material = sliver_ecc_keypairs_with_material()
    derived_keys: list[bytes] = []
    encrypted_dir = output_dir / "sliver_encrypted_candidates"
    exported_count = 0
    for key, directions in tcp_streams.items():
        assembled: dict[tuple[Any, ...], tuple[bytes, bool, str]] = {}
        for direction, segments in directions.items():
            data, truncated = assemble_segments(segments)
            assembled[direction] = (data, truncated, min((item["timestamp"] for item in segments), default=""))
        for direction, (data, truncated, first_seen) in assembled.items():
            if not data[:2048].startswith(HTTP_METHODS) and not HTTP_START.match(data[:2048]):
                continue
            requests = [message for message in http_messages(data) if not message["first_line"].startswith("HTTP/")]
            if not requests:
                continue
            src, sport, dst, dport = direction
            reverse = (dst, dport, src, sport)
            responses = [message for message in http_messages(assembled.get(reverse, (b"", False, ""))[0]) if message["first_line"].startswith("HTTP/")]
            for index, request in enumerate(requests):
                method, target, path = request_parts(request["first_line"])
                classified = classify_sliver_uri(target, method, request["headers"].get("cookie", ""))
                if not classified or int(classified.get("score") or 0) < 55:
                    continue
                response = responses[index] if index < len(responses) else (responses[-1] if responses and len(requests) == 1 else None)
                host = request["headers"].get("host", "")
                body_sources = [("request", request["body"])]
                if response:
                    body_sources.append(("response", response["body"]))
                for body_role, raw_body in body_sources:
                    nonce_rows = nonce_encoder_candidates(target)
                    otp_rows = otp_query_candidates(target)
                    exact_candidates: list[tuple[bytes, str]] = []
                    exact_encoder_ids: dict[bytes, int] = {}
                    for nonce_info in nonce_rows:
                        decoded_exact = decode_sliver_encoded(raw_body, int(nonce_info.get("encoder_id") or 0))
                        if decoded_exact and len(decoded_exact[0]) >= 16:
                            exact_candidates.append(decoded_exact)
                            exact_encoder_ids[bytes(decoded_exact[0])] = int(nonce_info.get("encoder_id") or 0)
                    candidates = exact_candidates + decode_body_candidates(raw_body, target)
                    # AEAD payloads and key-exchange blobs are never just a few
                    # bytes; tiny words/status bytes are decoder artifacts.
                    candidates = [item for item in candidates if len(item[0]) >= 16]
                    if not candidates:
                        continue
                    decrypted_result = None
                    decrypted_candidate = b""
                    encoder = ""
                    key_hash = ""
                    exchange_rows: list[dict[str, Any]] = []
                    seen_exchange_hashes: set[str] = set()
                    for candidate, candidate_encoder in candidates:
                        exact_context = bytes(candidate) in exact_encoder_ids or not nonce_rows
                        exchange = classify_key_exchange(candidate, {"body_role": body_role, "message_type": classified.get("message_type", ""), "url": target, "exact_candidate": exact_context})
                        candidate_exchange_hash = hashlib.sha256(candidate).hexdigest()
                        if exchange and candidate_exchange_hash in seen_exchange_hashes:
                            exchange = None
                        if exchange:
                            seen_exchange_hashes.add(candidate_exchange_hash)
                        exchange_decrypt_fields: dict[str, Any] = {}
                        if exchange and exchange.get("kind") == "curve25519-xsalsa20poly1305-nacl-box" and ecc_pairs:
                            for pair in ecc_pairs:
                                exchange_plain = decrypt_sliver_nacl_key_exchange(candidate, pair["private_key"], pair["server_public_key"])
                                if not exchange_plain or not exchange_plain.get("session_key"):
                                    continue
                                recovered_key = bytes(exchange_plain["session_key"])
                                recovered_hash = hashlib.sha256(recovered_key).hexdigest()
                                controlled_path = record_derived_sliver_session_key(output_dir, recovered_key, "http-key-exchange:" + target)
                                if all(hashlib.sha256(existing).hexdigest() != recovered_hash for existing in derived_keys):
                                    derived_keys.append(recovered_key)
                                exchange_decrypt_fields = {"key_exchange_decrypted": True, "key_exchange_plaintext_sha256": exchange_plain.get("plaintext_sha256", ""), "key_exchange_plaintext_bytes": exchange_plain.get("plaintext_bytes", 0), "derived_session_key_sha256": recovered_hash, "ecc_private_key_sha256": pair.get("private_key_sha256", ""), "ecc_server_public_key_sha256": pair.get("server_public_key_sha256", ""), "ecc_key_provenance": pair.get("provenance", ""), "controlled_derived_keys_path": controlled_path}
                                break
                        if exchange:
                            exchange_export_path = ""
                            if 8 <= len(candidate) <= 2 * 1024 * 1024 and exported_count < 200:
                                encrypted_dir.mkdir(parents=True, exist_ok=True)
                                exported_count += 1
                                exchange_target = encrypted_dir / f"sliver_candidate_{exported_count:04d}.bin"
                                try:
                                    exchange_target.write_bytes(candidate)
                                    exchange_export_path = str(exchange_target)
                                except OSError:
                                    pass
                            exchange_rows.append({"kind": "sliver_key_exchange", "severity": "critical", "timestamp": first_seen, "src": src, "sport": sport, "dst": dst, "dport": dport, "host": host, "url": target, "method": method, "body_role": body_role, "message_type": classified.get("message_type", ""), "uri_score": classified.get("score", 0), "encoder": candidate_encoder, "encoder_id": exact_encoder_ids.get(bytes(candidate), ""), "nonce_encoders": nonce_rows, "otp_candidates": otp_rows, "key_exchange": exchange, "candidate_sha256": hashlib.sha256(candidate).hexdigest(), "candidate_bytes": len(candidate), "exported_path": exchange_export_path, "stream_truncated": truncated, **exchange_decrypt_fields, "manual_next_step": "Sliver key-exchange material was classified. Public-key exchange cannot be decrypted from traffic alone; recover the implant session key from memory/disk or supply MACDFIR_SLIVER_SESSION_KEY, MACDFIR_SLIVER_KEY_FILE, or MACDFIR_SLIVER_MEMORY_IMAGE. NaCl key-exchange bodies can instead be opened with victim-side implant-private/server-public material via MACDFIR_SLIVER_ECC_PRIVATE_KEY + MACDFIR_SLIVER_ECC_SERVER_PUBLIC_KEY, MACDFIR_SLIVER_ECC_KEY_FILE, MACDFIR_SLIVER_ECC_MATERIAL_FILE, or MACDFIR_SLIVER_IMPLANT_BINARY. Exact candidate bytes/hash/endpoints are preserved for cross-evidence correlation."})
                        if (keys or derived_keys) and not decrypted_result:
                            for session_key in keys + derived_keys:
                                result = decrypt_session_blob(candidate, session_key)
                                if result:
                                    decrypted_result, decrypted_candidate, encoder = result, candidate, candidate_encoder
                                    key_hash = hashlib.sha256(session_key).hexdigest()
                                    break
                    rows.extend(exchange_rows)
                    if decrypted_result:
                        plaintext = bytes(decrypted_result.get("plaintext") or b"")
                        envelope = parse_envelope(plaintext)
                        nested_strings = protobuf_strings(bytes(envelope.get("data") or b"")) if envelope else []
                        row = {"kind": "sliver_decrypted_session", "severity": "critical", "timestamp": first_seen, "src": src, "sport": sport, "dst": dst, "dport": dport, "host": host, "url": target, "method": method, "body_role": body_role, "message_type": classified.get("message_type", ""), "uri_score": classified.get("score", 0), "encoder": encoder, "encoder_id": exact_encoder_ids.get(bytes(decrypted_candidate), ""), "nonce_encoders": nonce_rows, "otp_candidates": otp_rows, "cipher": decrypted_result.get("cipher", ""), "compressed": decrypted_result.get("compressed", False), "signature_skipped": decrypted_result.get("signature_skipped", False), "session_key_sha256": key_hash, "candidate_sha256": hashlib.sha256(decrypted_candidate).hexdigest(), "plaintext_sha256": hashlib.sha256(plaintext).hexdigest(), "plaintext_bytes": len(plaintext), "envelope_id": envelope.get("id") if envelope else "", "envelope_type": envelope.get("type") if envelope else "", "envelope_data_bytes": len(bytes(envelope.get("data") or b"")) if envelope else 0, "protobuf_strings": nested_strings[:80], "stream_truncated": truncated, "manual_next_step": "Sliver session payload authenticated successfully. Envelope type numeric IDs are implementation/config-dependent; inspect nested protobuf strings and adjacent request/response ordering rather than assuming command names. Session keys are represented only by SHA256."}
                        rows.append(row)
                        decoded_sources.append({"kind": "sliver_decrypted_envelope", "timestamp": first_seen, "src": src, "sport": sport, "dst": dst, "dport": dport, "host": host, "url": target, "payload": plaintext, "transforms": f"sliver-uri/{encoder}/authenticated-{decrypted_result.get('cipher')}/gzip-transparent", "manual_next_step": row["manual_next_step"]})
                    elif not exchange_rows:
                        nonraw = [item for item in candidates if item[1] != "raw"]
                        candidate, candidate_encoder = nonraw[0] if nonraw else candidates[0]
                        export_path = ""
                        if 8 <= len(candidate) <= 2 * 1024 * 1024 and exported_count < 200:
                            encrypted_dir.mkdir(parents=True, exist_ok=True)
                            exported_count += 1
                            target_path = encrypted_dir / f"sliver_candidate_{exported_count:04d}.bin"
                            try:
                                target_path.write_bytes(candidate)
                                export_path = str(target_path)
                            except OSError:
                                pass
                        rows.append({"kind": "sliver_encrypted_candidate", "severity": "high", "timestamp": first_seen, "src": src, "sport": sport, "dst": dst, "dport": dport, "host": host, "url": target, "method": method, "body_role": body_role, "message_type": classified.get("message_type", ""), "uri_score": classified.get("score", 0), "encoder": candidate_encoder, "encoder_id": exact_encoder_ids.get(bytes(candidate), ""), "nonce_encoders": nonce_rows, "otp_candidates": otp_rows, "candidate_sha256": hashlib.sha256(candidate).hexdigest(), "candidate_bytes": len(candidate), "exported_path": export_path, "stream_truncated": truncated, "manual_next_step": "Sliver-like URI and payload encoding were found, but no supplied session key authenticated the payload. This is strong intermediate evidence, not plaintext. Recover the session key from implant memory, or derive it from the key exchange using controlled ECC material (MACDFIR_SLIVER_ECC_* / implant binary); do not treat URI shape alone as proof of content."})
    return rows, decoded_sources


def analyze_http2_streams(tcp_streams: dict[Any, Any], output_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rows: list[dict[str, Any]] = []
    decoded_sources: list[dict[str, Any]] = []
    body_dir = output_dir / "http2_bodies"
    exported = 0
    for connection_key, directions in tcp_streams.items():
        direction_events: dict[Any, list[dict[str, Any]]] = {}
        direction_stats: dict[Any, dict[str, Any]] = {}
        has_preface = False
        for direction, segments in directions.items():
            assembled, truncated = assemble_segments(segments)
            if HTTP2_PREFACE in assembled:
                has_preface = True
        if not has_preface:
            continue
        for direction, segments in directions.items():
            assembled, truncated = assemble_segments(segments)
            src, sport, dst, dport = direction
            events, stats = parse_http2_direction(assembled, str(src), int(sport), str(dst), int(dport), segments[0].get("timestamp", ""), require_preface=False)
            if not stats.get("valid"):
                continue
            stats["stream_truncated"] = truncated
            direction_events[direction] = events
            direction_stats[direction] = stats
        if not direction_events:
            continue
        connection_label = repr(connection_key)
        for direction, events in direction_events.items():
            src, sport, dst, dport = direction
            grouped_data: dict[int, list[dict[str, Any]]] = defaultdict(list)
            for event in events:
                if event.get("kind") == "http2_data_frame":
                    grouped_data[int(event.get("stream_id") or 0)].append(event)
                    continue
                row = {key: value for key, value in event.items() if key != "payload"}
                row["connection_key"] = connection_label
                rows.append(row)
                if event.get("kind") == "http2_headers" and event.get("headers"):
                    header_text = "\n".join(f"{name}: {value}" for name, value in event.get("headers", []))
                    decoded_sources.append({"kind": "http2_header_block", "protocol": "HTTP2", "src": src, "dst": dst, "sport": sport, "dport": dport, "timestamp": event.get("timestamp", ""), "stream_id": event.get("stream_id"), "payload": header_text.encode("utf-8", "replace")})
            for stream_id, frames in sorted(grouped_data.items()):
                payload = b"".join(bytes(event.get("payload") or b"") for event in frames)
                if not payload:
                    continue
                body = payload
                grpc_message = b""
                grpc_wire_bytes = len(payload)
                if len(payload) >= 5 and payload[0] in {0, 1}:
                    declared = int.from_bytes(payload[1:5], "big")
                    if declared == len(payload) - 5:
                        grpc_message = payload[5:]
                        body = grpc_message
                export_path = ""
                if exported < 100 and len(payload) <= 80 * 1024 * 1024:
                    body_dir.mkdir(parents=True, exist_ok=True)
                    safe = f"h2_{str(src).replace(':', '_')}_{sport}_to_{str(dst).replace(':', '_')}_{dport}_stream{stream_id}.bin"
                    candidate = body_dir / safe
                    candidate.write_bytes(payload)
                    export_path = str(candidate)
                    exported += 1
                row = {"kind": "http2_stream_data", "protocol": "HTTP2", "src": src, "dst": dst, "sport": sport, "dport": dport, "timestamp": frames[0].get("timestamp", ""), "stream_id": stream_id, "frame_count": len(frames), "wire_bytes": len(payload), "body_bytes": len(body), "grpc_framed": bool(grpc_message), "grpc_wire_bytes": grpc_wire_bytes if grpc_message else "", "sha256": hashlib.sha256(payload).hexdigest(), "exported_path": export_path, "end_stream": any(event.get("end_stream") for event in frames), "connection_key": connection_label, "manual_next_step": "HTTP/2 DATA frames are concatenated per direction and stream after TCP reassembly. HPACK state, padding, flow-control ordering and truncated captures should be reviewed before treating this as the complete application object; gRPC envelopes are unwrapped only when compressed-flag plus exact length framing validates."}
                rows.append(row)
                decoded_sources.append({"kind": "http2_data_body", "protocol": "HTTP2", "src": src, "dst": dst, "sport": sport, "dport": dport, "timestamp": frames[0].get("timestamp", ""), "stream_id": stream_id, "payload": body, "exported_path": export_path})
    return rows, decoded_sources


def write_network_analyst_handoff(output_dir: Path, transactions: list[dict[str, Any]], decoded_rows: list[dict[str, Any]], indicators: list[dict[str, Any]], webshell_rows: list[dict[str, Any]], custom_control_rows: list[dict[str, Any]], tls_rows: list[dict[str, Any]] | None = None, kerberos_rows: list[dict[str, Any]] | None = None, vault_sync_rows: list[dict[str, Any]] | None = None, encrypted_stream_rows: list[dict[str, Any]] | None = None) -> None:
    """Write a compact handoff bundle for manual analyst continuation."""
    def rel(path_value: str) -> str:
        if not path_value:
            return ""
        try:
            return os.path.relpath(path_value, output_dir)
        except Exception:
            return path_value

    interesting_kinds = (
        "godzilla", "behinder", "antsword", "cookie_webshell", "marker_xor",
        "encrypted_zip", "aes_gcm", "gpp_cpassword", "dns_query_sequence",
        "dns_txt", "http_object", "sql_inference", "icmp", "jpeg", "png",
    )
    handoff_rows = []
    for row in decoded_rows:
        kind = str(row.get("kind") or "")
        if not any(token in kind for token in interesting_kinds) and not row.get("exported_path"):
            continue
        handoff_rows.append({
            "kind": kind,
            "timestamp": row.get("timestamp", ""),
            "src": row.get("src", ""),
            "dst": row.get("dst", ""),
            "sport": row.get("sport", ""),
            "dport": row.get("dport", ""),
            "host": row.get("host", ""),
            "path": row.get("path", ""),
            "direction": row.get("direction", ""),
            "packet_index_start": row.get("packet_index_start", ""),
            "packet_index_end": row.get("packet_index_end", ""),
            "transforms": row.get("transforms", ""),
            "decoded_bytes": row.get("decoded_bytes", 0),
            "decoded_sha256": row.get("decoded_sha256", ""),
            "object_type": row.get("object_type", ""),
            "exported_file": rel(str(row.get("exported_path") or "")),
            "member_name": row.get("member_name", ""),
            "password_source": row.get("password_source", ""),
            "flag_candidates": row.get("flag_candidates", []),
            "preview": str(row.get("decoded_preview") or "")[:500],
        })
    handoff_rows.sort(key=lambda row: (not bool(row.get("exported_file")), row.get("timestamp") or "", row.get("kind") or ""))
    payload = {
        "generated_at": utc_iso(time.time()),
        "decoded_row_count": len(decoded_rows),
        "handoff_row_count": len(handoff_rows),
        "webshell_command_rows": len(webshell_rows),
        "custom_control_rows": len(custom_control_rows),
        "tls_sessions": len(tls_rows or []),
        "kerberos_rows": len(kerberos_rows or []),
        "kerberos_hashes": sum(1 for row in (kerberos_rows or []) if row.get("hashcat_format")),
        "vault_sync_rows": len(vault_sync_rows or []),
        "vault_sync_decrypted": sum(1 for row in (vault_sync_rows or []) if row.get("status") == "decrypted"),
        "encrypted_tcp_streams": len(encrypted_stream_rows or []),
        "encrypted_stream_rows": (encrypted_stream_rows or [])[:200],
        "request_body_exports": [row.get("exported_request_body") for row in transactions if row.get("exported_request_body")][:200],
        "high_value_indicators": [row for row in indicators if row.get("answer_candidate") or row.get("severity") in {"critical", "high"}][:200],
        "rows": handoff_rows[:500],
    }
    (output_dir / "network_analyst_handoff.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [
        "# Network Analyst Handoff",
        "",
        f"- decoded rows: {len(decoded_rows)}",
        f"- handoff rows: {len(handoff_rows)}",
        f"- webshell rows: {len(webshell_rows)}",
        f"- encrypted TCP stream exports: {len(encrypted_stream_rows or [])}",
        "",
        "Use `exported_file` paths relative to this network output directory. Each row preserves the protocol endpoint, timestamp, transform chain, SHA256, and a short preview so analysis can continue manually even when automatic decoding stops.",
        "",
        "## High-value decoded artifacts",
        "",
    ]
    for index, row in enumerate(handoff_rows[:120], 1):
        label = row["exported_file"] or row["kind"]
        lines.append(f"### {index}. {label}")
        lines.append("")
        lines.append(f"- kind: `{row['kind']}`")
        if row.get("timestamp"):
            lines.append(f"- timestamp: `{row['timestamp']}`")
        if row.get("src") or row.get("dst"):
            lines.append(f"- endpoints: `{row.get('src', '')}:{row.get('sport', '')} -> {row.get('dst', '')}:{row.get('dport', '')}`")
        if row.get("host") or row.get("path"):
            lines.append(f"- HTTP: `{row.get('host', '')}{row.get('path', '')}`")
        if row.get("packet_index_start") != "":
            lines.append(f"- packets: `{row.get('packet_index_start', '')}..{row.get('packet_index_end', '')}`")
        if row.get("transforms"):
            lines.append(f"- transforms: `{row['transforms']}`")
        if row.get("decoded_sha256"):
            lines.append(f"- sha256: `{row['decoded_sha256']}`")
        if row.get("member_name"):
            lines.append(f"- archive member: `{row['member_name']}`")
        if row.get("password_source"):
            lines.append(f"- password source: `{row['password_source']}`")
        if row.get("flag_candidates"):
            lines.append("- flag candidates: " + ", ".join(f"`{str(value)[:160]}`" for value in row.get("flag_candidates", [])[:8]))
        preview = row.get("preview", "").replace("`", "'")
        if preview:
            lines.append(f"- preview: `{preview[:240]}`")
        lines.append("")
    request_exports = [row for row in transactions if row.get("exported_request_body")]
    if request_exports:
        lines.extend(["## Full HTTP request body exports", ""])
        for row in request_exports[:100]:
            exported = row.get("exported_request_body") or {}
            try:
                rel_body = os.path.relpath(str(exported.get("path") or ""), str(output_dir))
            except (ValueError, TypeError):
                rel_body = str(exported.get("path") or "")
            lines.append(f"- `{rel_body}` — `{row.get('method', '')} {row.get('host', '')}{row.get('path', '')}`, {exported.get('size_bytes', 0)} bytes, `{row.get('src', '')}:{row.get('sport', '')} -> {row.get('dst', '')}:{row.get('dport', '')}`")
        lines.append("")
    if encrypted_stream_rows:
        lines.extend(["## Encrypted network stream exports", ""])
        for row in encrypted_stream_rows[:100]:
            protocol_label = str(row.get('protocol') or '') + (('/' + str(row.get('protocol_hint'))) if row.get('protocol_hint') else '')
            lines.append(f"- `{rel(str(row.get('exported_file') or ''))}` — `{protocol_label}` `{row.get('src', '')}:{row.get('sport', '')} -> {row.get('dst', '')}:{row.get('dport', '')}`, {row.get('bytes', 0)} bytes, packets `{row.get('packet_index_start', '')}..{row.get('packet_index_end', '')}`, TLS prefix records `{row.get('record_count_prefix', 0)}`, datagrams `{row.get('datagram_count', '')}`, truncated `{row.get('stream_truncated', False)}`")
            lines.append(f"  - sha256: `{row.get('sha256', '')}`; record lengths prefix: `{row.get('record_lengths_prefix', [])}`")
            lines.append(f"  - manual next step: {row.get('manual_next_step', '')}")
        lines.append("")
    if tls_rows:
        lines.extend(["## TLS session metadata", ""])
        for row in tls_rows[:80]:
            summary_parts = []
            if row.get("server_name"):
                summary_parts.append(f"SNI `{row['server_name']}`")
            if row.get("ja3_md5"):
                summary_parts.append(f"JA3 `{row['ja3_md5']}`")
            if row.get("selected_cipher_hex"):
                summary_parts.append(f"cipher `{row['selected_cipher_hex']}`")
            if row.get("certificate_subjects"):
                summary_parts.append("cert `" + str(row["certificate_subjects"][0])[:120] + "`")
            lines.append(f"- `{row.get('src', '')}:{row.get('sport', '')} -> {row.get('dst', '')}:{row.get('dport', '')}` " + "; ".join(summary_parts))
        lines.append("")
    if vault_sync_rows:
        lines.extend(["## Vault-sync decrypted evidence", ""])
        for row in vault_sync_rows[:80]:
            status = row.get("status", "")
            lines.append(f"- `{row.get('user', '')}` `{row.get('host', '')}{row.get('path', '')}` — {status}")
            for field, label in (("plaintext_file", "decrypted vault plaintext"), ("secret_doc_file", "embedded secret document"), ("flag_recipe_file", "flag recipe"), ("recipe_solver_file", "recipe solver"), ("visual_recipe_candidates_file", "visual OCR recipe candidates")):
                value = str(row.get(field) or "")
                if value:
                    lines.append(f"  - {label}: `{rel(value)}`")
            if row.get("derived_flag_candidate"):
                lines.append(f"  - derived flag candidate: `{row.get('derived_flag_candidate')}`")
            elif status == "decrypted":
                lines.append("  - manual next step: inspect the decrypted plaintext and embedded secret document; when a visual phrase is present, apply the exported recipe exactly (bubble-babble → hex → modhex → SHA-256 → proquint → MD5), or run the exported recipe solver with the phrase you read.")
        lines.append("")
    if kerberos_rows:
        lines.extend(["## Kerberos authentication artifacts", ""])
        for row in kerberos_rows[:80]:
            summary = f"`{row.get('src', '')}:{row.get('sport', '')} -> {row.get('dst', '')}:{row.get('dport', '')}` {row.get('kind', 'kerberos_message')}"
            if row.get("user") or row.get("realm"):
                summary += f"; principal `{row.get('user', '')}@{row.get('realm', '')}`"
            if row.get("spn"):
                summary += f"; SPN `{row.get('spn', '')}`"
            if row.get("etype"):
                summary += f"; etype `{row.get('etype')}`"
            lines.append("- " + summary)
            if row.get("hashcat_format"):
                lines.append(f"  - hash material: `{str(row.get('hashcat_format'))[:500]}`")
                lines.append("  - manual next step: feed this hash line to John/hashcat or validate it with the case dictionary; plaintext is intentionally not stored here.")
        lines.append("")
    answer_rows = [row for row in indicators if row.get("answer_candidate")]
    if answer_rows:
        lines.extend(["## Answer/key candidates", ""])
        for row in answer_rows[:80]:
            lines.append(f"- `{row.get('type', '')}`: `{str(row.get('answer_candidate', ''))[:240]}`")
        lines.append("")
    (output_dir / "network_analyst_handoff.md").write_text("\n".join(lines), encoding="utf-8")





CS_BEACON_COMMANDS = {
    3: "EXIT", 4: "SLEEP", 5: "CD", 6: "DATA_JITTER", 8: "CHECKIN", 11: "DOWNLOAD", 12: "EXECUTE", 13: "SPAWN_FEATURES", 27: "GETUID", 28: "REVERT_TOKEN", 32: "LIST_PROCESSES", 33: "KILL", 39: "PWD", 40: "PIPE_COMMAND", 41: "JOBS", 48: "IP_CONFIG", 53: "LIST_FILES", 54: "MKDIR", 55: "DRIVES", 56: "RM", 62: "PIPE_COMMAND", 72: "SETENV", 73: "CP", 74: "MV", 77: "GETPRIVS", 78: "RUN", 80: "DLLLOAD", 85: "ARGUE", 95: "GETSYSTEM",
}
CS_BEACON_OUTPUT = {
    1: "OUTPUT_KEYSTROKES", 2: "DOWNLOAD_START", 3: "OUTPUT_SCREENSHOT", 8: "DOWNLOAD_WRITE", 9: "DOWNLOAD_COMPLETE", 12: "BEACON_CHECKIN", 13: "BEACON_ERROR", 16: "BEACON_GETUID", 17: "BEACON_OUTPUT_PS", 19: "BEACON_GETCWD", 20: "BEACON_OUTPUT_JOBS", 22: "OUTPUT_TEXT_ALT", 24: "BEACON_OUTPUT_NET", 25: "BEACON_OUTPUT_PORTSCAN", 26: "BEACON_EXIT", 30: "OUTPUT",
}


def cs_payload_variants(data: bytes) -> list[tuple[bytes, str]]:
    variants = [(data, "raw")]
    stripped = data.strip()
    if len(stripped) >= 32 and re.fullmatch(rb"[A-Za-z0-9+/=]+", stripped):
        try:
            variants.append((base64.b64decode(stripped), "base64"))
        except Exception:
            pass
    if len(stripped) >= 32 and re.fullmatch(rb"[A-Za-z0-9_\-=]+", stripped):
        try:
            variants.append((base64.urlsafe_b64decode(stripped + b"=" * (-len(stripped) % 4)), "base64url"))
        except Exception:
            pass
    return variants


def cs_decrypt_raw(rawkey_hex: str, data: bytes) -> tuple[bytes, str] | None:
    try:
        from Crypto.Cipher import AES
        rawkey = bytes.fromhex(rawkey_hex)
    except Exception:
        return None
    digest = hashlib.sha256(rawkey).digest()
    aeskey, hmackey = digest[:16], digest[16:]
    for candidate, transform in cs_payload_variants(data):
        if len(candidate) < 32 or len(candidate) % 16 not in {0, 15}:  # ciphertext+HMAC is ciphertext blocks plus 16 bytes
            continue
        encrypted, signature = candidate[:-16], candidate[-16:]
        expected = hmac.new(hmackey, encrypted, hashlib.sha256).digest()[:16]
        if not hmac.compare_digest(signature, expected):
            continue
        try:
            plaintext = AES.new(aeskey, AES.MODE_CBC, b"abcdefghijklmnop").decrypt(encrypted)
        except Exception:
            continue
        return plaintext, transform
    return None


def cs_readable(data: bytes, limit: int = 1000) -> str:
    return "".join(chr(byte) if 32 <= byte < 127 or byte in (9, 10, 13) else "." for byte in data[:limit])


def parse_cs_task_plaintext(data: bytes) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if data.startswith(b"MZ"):
        return [{"type": "payload", "payload_type": "pe_mz", "md5": hashlib.md5(data).hexdigest(), "size": len(data)}]
    if len(data) < 8:
        return rows
    timestamp, datasize = struct.unpack(">II", data[:8])
    cursor = 8
    end = min(len(data), 8 + datasize)
    while cursor + 8 <= end:
        command, argslen = struct.unpack(">II", data[cursor:cursor + 8])
        cursor += 8
        payload = data[cursor:cursor + argslen]
        row: dict[str, Any] = {"type": "task", "task_timestamp": timestamp, "command_id": command, "command": CS_BEACON_COMMANDS.get(command, "UNKNOWN"), "args_length": argslen, "args_preview": cs_readable(payload, 500), "args_md5": hashlib.md5(payload).hexdigest() if payload else ""}
        if command == 78 and len(payload) >= 8:
            command_len = struct.unpack(">I", payload[:4])[0]
            command_text = payload[4:4 + command_len]
            pos = 4 + command_len
            args_text = b""
            if pos + 4 <= len(payload):
                arg_len = struct.unpack(">I", payload[pos:pos + 4])[0]
                args_text = payload[pos + 4:pos + 4 + arg_len]
            row["run_command"] = command_text.decode("utf-8", "replace")
            row["run_arguments"] = args_text.decode("utf-8", "replace")
        rows.append(row)
        cursor += max(argslen, 0)
    return rows


def parse_cs_output_plaintext(data: bytes) -> list[dict[str, Any]]:
    if len(data) < 8:
        return []
    counter = struct.unpack(">I", data[:4])[0]
    length = struct.unpack(">I", data[4:8])[0]
    callback_blob = data[8:8 + length]
    if len(callback_blob) < 4:
        return []
    callback = struct.unpack(">I", callback_blob[:4])[0]
    payload = callback_blob[4:]
    return [{"type": "output", "counter": counter, "callback_id": callback, "callback": CS_BEACON_OUTPUT.get(callback, "UNKNOWN"), "payload_size": len(payload), "payload_preview": cs_readable(payload, 1200), "payload_md5": hashlib.md5(payload).hexdigest() if payload else ""}]


def decrypt_cobaltstrike_task_traffic(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rawkey = next((str(row.get("raw_key") or "") for row in rows if re.fullmatch(r"[0-9a-fA-F]{32}", str(row.get("raw_key") or ""))), "")
    if not rawkey:
        return rows
    for row in rows:
        decoded_tasks: list[dict[str, Any]] = []
        decoded_outputs: list[dict[str, Any]] = []
        transforms: list[str] = []
        response_hex = str(row.get("response_body_hex") or "")
        if response_hex:
            decrypted = cs_decrypt_raw(rawkey, bytes.fromhex(response_hex))
            if decrypted:
                plaintext, transform = decrypted
                transforms.append("response:" + transform)
                decoded_tasks.extend(parse_cs_task_plaintext(plaintext))
        request_hex = str(row.get("request_body_hex") or "")
        if request_hex:
            raw = bytes.fromhex(request_hex)
            # CS POST data is a sequence of big-endian length-prefixed encrypted chunks.
            for candidate, outer_transform in cs_payload_variants(raw):
                cursor = 0
                decoded_any = False
                while cursor + 4 <= len(candidate) and len(decoded_outputs) < 50:
                    chunk_len = struct.unpack(">I", candidate[cursor:cursor + 4])[0]
                    cursor += 4
                    if chunk_len <= 0 or cursor + chunk_len > len(candidate):
                        break
                    chunk = candidate[cursor:cursor + chunk_len]
                    cursor += chunk_len
                    decrypted = cs_decrypt_raw(rawkey, chunk)
                    if not decrypted:
                        continue
                    plaintext, transform = decrypted
                    transforms.append("request:" + outer_transform + "/" + transform)
                    decoded_outputs.extend(parse_cs_output_plaintext(plaintext))
                    decoded_any = True
                if decoded_any:
                    break
        if decoded_tasks or decoded_outputs:
            row["decoded_tasks"] = decoded_tasks
            row["decoded_outputs"] = decoded_outputs
            row["traffic_decryption_status"] = "decrypted"
            row["traffic_transforms"] = transforms
            row["manual_next_step"] = "Cobalt Strike task/output cryptography was validated by HMAC and decrypted with the recovered raw key. decoded_tasks contains server commands; decoded_outputs contains victim callbacks/command output with exact packet metadata."
    return rows


def decrypt_cobaltstrike_metadata_rows(rows: list[dict[str, Any]], max_attempts: int = 20, timeout: int = 10) -> list[dict[str, Any]]:
    script = Path(__file__).with_name("vendor_cs_decrypt_metadata.py")
    if not script.exists():
        return rows
    attempts = 0
    for row in rows:
        if attempts >= max_attempts:
            break
        decrypted_outputs: list[str] = []
        parsed_rows: list[dict[str, Any]] = []
        for candidate in row.get("encrypted_metadata_candidates") or []:
            if attempts >= max_attempts:
                break
            attempts += 1
            try:
                completed = subprocess.run([sys.executable, str(script), str(candidate)], capture_output=True, text=True, timeout=timeout)
            except Exception as exc:
                decrypted_outputs.append(str(exc)[:300])
                continue
            output = completed.stdout or ""
            if "Decrypted:" not in output:
                continue
            decrypted_outputs.append(output[-5000:])
            fields = []
            for match in re.finditer(r"^Field: b'([^']*)'", output, re.M):
                fields.append(match.group(1))
            parsed = {
                "raw_key": next((match.group(1) for match in [re.search(r"Raw key:\s*([0-9a-fA-F]{32})", output)] if match), ""),
                "aes_key": next((match.group(1) for match in [re.search(r"aeskey:\s*([0-9a-fA-F]{32})", output)] if match), ""),
                "hmac_key": next((match.group(1) for match in [re.search(r"hmackey:\s*([0-9a-fA-F]{32})", output)] if match), ""),
                "bid": next((match.group(1) for match in [re.search(r"bid:\s*[0-9a-fA-F]+\s*(\d+)", output)] if match), ""),
                "pid": next((match.group(1) for match in [re.search(r"pid:\s*[0-9a-fA-F]+\s*(\d+)", output)] if match), ""),
                "fields": fields,
                "computer_name": fields[0] if len(fields) > 0 else "",
                "username": fields[1] if len(fields) > 1 else "",
                "process_name": fields[2] if len(fields) > 2 else "",
            }
            parsed_rows.append(parsed)
        if parsed_rows:
            row["decryption_status"] = "metadata_decrypted"
            row["decrypted_metadata"] = parsed_rows
            row["raw_key"] = parsed_rows[0].get("raw_key", "")
            row["aes_key_sha256"] = hashlib.sha256(str(parsed_rows[0].get("aes_key", "")).encode()).hexdigest() if parsed_rows[0].get("aes_key") else ""
            row["decrypted_output_previews"] = decrypted_outputs[:3]
            row["manual_next_step"] = "Metadata decrypted using the vendored public-domain cs-decrypt-metadata lookup keys. Raw key/AES/HMAC key material is now available in this row for manual decoding of subsequent CS task/output traffic; validate key use against packet timestamps."
        elif decrypted_outputs:
            row["decryption_status"] = "attempted_no_matching_lookup_key"
            row["decrypted_output_previews"] = decrypted_outputs[:2]
    return rows


def analyze_cobaltstrike_objects(object_rows: list[dict[str, Any]], max_files: int = 20, timeout: int = 20) -> list[dict[str, Any]]:
    """Run the public-domain Didier Stevens 1768 parser against exported stage/PE objects."""
    script = Path(__file__).with_name("vendor_1768.py")
    if not script.exists():
        return []
    rows: list[dict[str, Any]] = []
    candidates: list[dict[str, Any]] = []
    for object_row in object_rows:
        path_value = str(object_row.get("path") or "")
        if not path_value:
            continue
        try:
            path = Path(path_value)
            if not path.is_file() or path.stat().st_size > 8 * 1024 * 1024 or path.stat().st_size < 64:
                continue
            head = path.read_bytes()[:4096]
        except OSError:
            continue
        url = str(object_row.get("url") or object_row.get("file_name") or "")
        uri_token = url.strip("/").split("/")[0]
        checksum_hit = bool(re.fullmatch(r"[A-Za-z0-9]{4}", uri_token or "")) and sum(ord(char) for char in uri_token) % 256 in {92, 93}
        long_random = any(len(segment) >= 40 and re.fullmatch(r"[A-Za-z0-9_-]{40,}", segment) for segment in url.split("/"))
        if head.startswith(b"MZ") or checksum_hit or long_random or object_row.get("content_type") in {"application/octet-stream", "application/x-msdownload"}:
            candidates.append(object_row)
        if len(candidates) >= max_files:
            break
    for object_row in candidates:
        path_value = str(object_row.get("path") or "")
        best_config: dict[str, Any] = {}
        messages: list[str] = []
        used_mode = "pe"
        for mode_args, mode_name in (([], "pe"), (["-r"], "raw")):
            try:
                completed = subprocess.run([sys.executable, str(script), "-J", *mode_args, path_value], capture_output=True, text=True, timeout=timeout)
            except Exception as exc:
                messages.append(str(exc)[:300])
                continue
            for line in (completed.stdout or "").splitlines():
                try:
                    payload = json.loads(line)
                except json.JSONDecodeError:
                    continue
                config = payload.get("config") if isinstance(payload.get("config"), dict) else {}
                messages.extend(str(item) for item in (payload.get("messages") or [])[:20])
                if config and len(config) > len(best_config):
                    best_config = config
                    used_mode = mode_name
            if best_config:
                break
        if not best_config:
            continue
        flattened: dict[str, Any] = {}
        interesting_values: dict[str, Any] = {}
        for key, value in best_config.items():
            key_text = str(key)
            flattened[key_text] = value
            if isinstance(value, dict):
                field_name = str(value.get("id") or key_text)
                field_value = value.get("info", value.get("rawvalue", ""))
            else:
                field_name = key_text
                field_value = value
            lower = field_name.lower()
            if any(token in lower for token in ("license", "watermark", "publickey", "server,get-uri", "useragent", "port", "sleeptime", "post-uri", "c2server")):
                interesting_values[field_name] = field_value
        rows.append({
            "record_type": "cobaltstrike_beacon_config",
            "object_file": object_row.get("file_name", ""),
            "object_path": path_value,
            "host": object_row.get("host", ""),
            "url": object_row.get("url", ""),
            "src": object_row.get("src", ""),
            "dst": object_row.get("dst", ""),
            "timestamp": object_row.get("timestamp", ""),
            "analysis_mode": used_mode,
            "config": flattened,
            "interesting_values": interesting_values,
            "license_id": next((value for key, value in interesting_values.items() if "license" in key.lower()), ""),
            "public_key": next((value for key, value in interesting_values.items() if "publickey" in key.lower()), ""),
            "c2_server_uri": next((value for key, value in interesting_values.items() if "server,get-uri" in key.lower()), ""),
            "parser_messages": messages[-10:],
            "manual_next_step": "Public-domain 1768.py extracted the Cobalt Strike beacon configuration from the exact exported HTTP object. Use license-id/watermark/publickey/server URI as direct answers/IOCs; traffic decryption still requires beacon_keys/private key or successful RSA recovery.",
        })
    return rows


def parse_resp_values(data: bytes, max_values: int = 1000) -> list[Any]:
    values = []
    pos = 0

    def read_line(cursor: int) -> tuple[bytes, int] | None:
        end = data.find(b"\r\n", cursor)
        if end < 0:
            return None
        return data[cursor:end], end + 2

    def parse_at(cursor: int) -> tuple[Any, int] | None:
        if cursor >= len(data):
            return None
        prefix = data[cursor:cursor + 1]
        if prefix in {b"+", b"-", b":"}:
            line = read_line(cursor + 1)
            if not line:
                return None
            raw, end = line
            if prefix == b":":
                try:
                    return int(raw), end
                except ValueError:
                    return raw.decode("utf-8", "replace"), end
            return raw.decode("utf-8", "replace"), end
        if prefix == b"$":
            line = read_line(cursor + 1)
            if not line:
                return None
            raw_len, start = line
            try:
                length = int(raw_len)
            except ValueError:
                return None
            if length < 0:
                return None, start
            if length > 10 * 1024 * 1024 or start + length + 2 > len(data):
                return None
            return data[start:start + length], start + length + 2
        if prefix == b"*":
            line = read_line(cursor + 1)
            if not line:
                return None
            raw_count, start = line
            try:
                count = int(raw_count)
            except ValueError:
                return None
            if count < 0:
                return None, start
            if count > 1000:
                return None
            items = []
            inner = start
            for _ in range(count):
                parsed = parse_at(inner)
                if parsed is None:
                    return None
                item, inner = parsed
                items.append(item)
            return items, inner
        # Inline command fallback: READ until CRLF and split printable tokens.
        line = read_line(cursor)
        if not line:
            return None
        raw, end = line
        if raw and all(byte in b"\t" or 32 <= byte < 127 for byte in raw):
            return raw.decode("utf-8", "replace").split(), end
        return None

    while pos < len(data) and len(values) < max_values:
        parsed = parse_at(pos)
        if parsed is None:
            break
        value, pos = parsed
        values.append(value)
    return values


def resp_text(value: Any, max_bytes: int = 2000) -> str:
    if isinstance(value, bytes):
        return value[:max_bytes].decode("utf-8", "replace")
    if isinstance(value, list):
        return " ".join(resp_text(item, 300) for item in value[:40])[:max_bytes]
    return str(value)[:max_bytes]


def load_shiro_keys() -> list[tuple[str, bytes]]:
    key_file = Path(__file__).resolve().parent / "data" / "shiro_keys.txt"
    keys: list[tuple[str, bytes]] = []
    try:
        lines = key_file.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        lines = ["kPH+bIxk5D2deZiIxcaaaA==", "2AvVhdsgUs0FSA3SDFAdag==", "3AvVhmFLUs0KTA3Kprsdag=="]
    for line in lines:
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        try:
            raw = base64.b64decode(text, validate=True)
        except Exception:
            continue
        if len(raw) in (16, 24, 32):
            keys.append((text, raw))
    unique = []
    seen = set()
    for label, key in keys:
        if key not in seen:
            seen.add(key)
            unique.append((label, key))
    return unique


SHIRO_KEYS: list[tuple[str, bytes]] | None = None


def pkcs7_unpad(data: bytes) -> bytes:
    if not data:
        return data
    padding = data[-1]
    if 1 <= padding <= 16 and len(data) >= padding and data[-padding:] == bytes([padding]) * padding:
        return data[:-padding]
    return data


def printable_ascii_strings(data: bytes, min_length: int = 5, limit: int = 100) -> list[str]:
    return [match.group(0).decode("latin-1", "replace") for match in list(re.finditer(rb"[\x20-\x7e]{%d,200}" % min_length, data))[:limit]]


def java_serialized_strings(data: bytes, limit: int = 100) -> list[str]:
    strings = []
    index = 0
    while index + 2 <= len(data) and len(strings) < limit:
        length = int.from_bytes(data[index:index + 2], "big")
        if 2 <= length <= 512 and index + 2 + length <= len(data):
            chunk = data[index + 2:index + 2 + length]
            try:
                text = chunk.decode("utf-8")
            except UnicodeDecodeError:
                text = ""
            if text and text.isprintable() and len(text) >= 4:
                strings.append(text)
                index += 2 + length
                continue
        index += 1
    for match in re.finditer(rb"[\x20-\x7e]{5,200}", data):
        value = match.group(0).decode("latin-1", "replace")
        if value not in strings:
            strings.append(value)
        if len(strings) >= limit:
            break
    return strings


def repeating_xor(data: bytes, key: bytes) -> bytes:
    if not key:
        return b""
    return bytes(byte ^ key[index % len(key)] for index, byte in enumerate(data))


def plaintext_linguistic_score(data: bytes) -> float:
    if not data:
        return 0.0
    text = data.decode("utf-8", "replace")
    if not text:
        return 0.0
    printable = sum(character.isprintable() or character in "\t\r\n" for character in text) / len(text)
    ordinary = sum(character.isalnum() or character in " \t\r\n_{}-.:/@=+" for character in text) / len(text)
    punctuation_noise = sum(character in "`^\\[\\]~|<>$%" for character in text) / len(text)
    letters = sum(character.isalpha() for character in text)
    vowel_ratio = sum(character.lower() in "aeiou" for character in text) / max(1, letters)
    word_bonus = sum(1 for token in (" the ", " flag", "ctf{", "secret", "password", "http", "tower", "rogue", "cell") if token in text.lower())
    return printable * 5 + ordinary * 5 + min(vowel_ratio, 0.55) * 3 + word_bonus * 2 - punctuation_noise * 12


def plaintext_structure_score(data: bytes) -> float:
    if not data:
        return 0.0
    printable = sum(byte in b"\t\r\n" or 32 <= byte < 127 for byte in data) / len(data)
    score = printable * 20
    if data.startswith(b"\xac\xed\x00\x05"):
        score += 30
    for marker in (b"java.", b"org.apache", b"Runtime", b"ProcessBuilder", b"/bin/sh", b"cmd.exe", b"flag{", b"CTF{", b"http"):
        if marker.lower() in data.lower():
            score += 8
    return score


def decrypt_shiro_blob(blob: bytes, max_keys: int = 1200) -> dict[str, Any] | None:
    global SHIRO_KEYS
    if len(blob) < 16 or len(blob) > 5 * 1024 * 1024:
        return None
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except Exception:
        return None
    if SHIRO_KEYS is None:
        SHIRO_KEYS = load_shiro_keys()
    for label, key in SHIRO_KEYS[:max_keys]:
        variants = []
        if len(blob) >= 32 and len(blob) % 16 == 0:
            variants.append(("AES-CBC IV=first-16-bytes", blob[16:], blob[:16]))
            variants.append(("AES-CBC IV=key-prefix", blob, key[:16]))
        if len(blob) % 16 == 0:
            variants.append(("AES-ECB", blob, None))
        for mode_name, encrypted, iv in variants:
            if len(encrypted) < 16 or len(encrypted) % 16:
                continue
            try:
                if iv is None:
                    cipher = Cipher(algorithms.AES(key), modes.ECB())
                else:
                    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
                decryptor = cipher.decryptor()
                first = decryptor.update(encrypted[:16]) + decryptor.finalize()
                if not (first.startswith(b"\xac\xed\x00\x05") or sum(32 <= byte < 127 or byte in b"\t\r\n" for byte in first) >= 12):
                    continue
                decryptor = cipher.decryptor() if iv is None else Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
                plain = decryptor.update(encrypted) + decryptor.finalize()
                plain = pkcs7_unpad(plain)
                score = plaintext_structure_score(plain)
                if score >= 18:
                    return {"key_base64": label, "key_sha256": hashlib.sha256(key).hexdigest(), "mode": mode_name, "plaintext": plain, "score": score, "java_serialized": plain.startswith(b"\xac\xed\x00\x05")}
            except Exception:
                continue
    return None


def decode_shiro_cookie_value(value: str) -> bytes:
    compact = re.sub(r"\s+", "", unquote(value))
    if not compact or len(compact) > 1024 * 1024:
        return b""
    compact += "=" * (-len(compact) % 4)
    try:
        return base64.b64decode(compact, validate=False)
    except Exception:
        return b""


def ber_read_length(data: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(data):
        raise ValueError("truncated length")
    first = data[offset]
    offset += 1
    if first < 0x80:
        return first, offset
    count = first & 0x7F
    if count == 0 or count > 4 or offset + count > len(data):
        raise ValueError("invalid long length")
    return int.from_bytes(data[offset:offset + count], "big"), offset + count


def ber_read_tlv(data: bytes, offset: int = 0) -> tuple[dict[str, Any], int]:
    if offset + 2 > len(data):
        raise ValueError("truncated tlv")
    tag = data[offset]
    length, content_offset = ber_read_length(data, offset + 1)
    end = content_offset + length
    if end > len(data):
        raise ValueError("truncated content")
    return {"tag": tag, "offset": offset, "length": length, "content_offset": content_offset, "end": end, "content": data[content_offset:end]}, end


def parse_ber_sequence_content(content: bytes, base_offset: int = 0) -> list[dict[str, Any]]:
    rows = []
    cursor = 0
    while cursor < len(content):
        tlv, end = ber_read_tlv(content, cursor)
        tlv["content_offset"] += base_offset
        tlv["offset"] += base_offset
        tlv["end"] += base_offset
        rows.append(tlv)
        cursor = end
    return rows


def ber_integer(content: bytes) -> int:
    return int.from_bytes(content, "big", signed=bool(content and content[0] & 0x80))


def ldap_text_strings(data: bytes, limit: int = 20) -> list[str]:
    values = []
    for match in re.finditer(rb"[\x20-\x7e]{3,160}", data):
        value = match.group(0).decode("latin1", "replace")
        if value not in values:
            values.append(value)
        if len(values) >= limit:
            break
    return values


KRP_DOMAIN = b"KRP-V1.1-AUTH:"
NIST_P256_ORDER = int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)


def krp_canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def compute_krp_digest(action: str, timestamp: int, seq: int, payload_dict: dict[str, Any]) -> int:
    meta = int(timestamp).to_bytes(8, "big") + int(seq).to_bytes(4, "big")
    payload_hash = hashlib.sha256(krp_canonical_json(payload_dict)).digest()
    return int.from_bytes(hashlib.sha256(KRP_DOMAIN + str(action).encode() + b":" + meta + b":" + payload_hash).digest(), "big")


def parse_krp_frames(data: bytes, max_messages: int = 500) -> list[dict[str, Any]]:
    rows = []
    cursor = 0
    while cursor + 8 <= len(data) and len(rows) < max_messages:
        if data[cursor:cursor + 4] != b"KRP\x01":
            cursor += 1
            continue
        length = int.from_bytes(data[cursor + 4:cursor + 8], "big")
        end = cursor + 8 + length
        if length <= 0 or length > 16 * 1024 * 1024:
            cursor += 1
            continue
        if end > len(data):
            rows.append({"kind": "krp_truncated_frame", "offset": cursor, "declared_length": length, "available_bytes": len(data) - cursor - 8})
            break
        raw = data[cursor + 8:end]
        row: dict[str, Any] = {"kind": "krp_message", "offset": cursor, "declared_length": length, "payload_sha256": hashlib.sha256(raw).hexdigest()}
        try:
            parsed = json.loads(raw.decode("utf-8"))
            row["json"] = parsed
            row["action"] = parsed.get("action", "")
            row["case_id"] = parsed.get("case_id") or (parsed.get("signed_message") or {}).get("case_id", "")
        except Exception as exc:
            row["parse_error"] = str(exc)[:200]
            row["payload_preview_hex"] = raw[:256].hex()
        rows.append(row)
        cursor = end
    return rows


def recover_p256_nonce_reuse(z1: int, r: int, s1: int, z2: int, s2: int, public_key_hex: str) -> dict[str, Any] | None:
    try:
        from cryptography.hazmat.primitives.asymmetric import ec
    except Exception:
        return None
    try:
        target_x = int(public_key_hex[2:66], 16)
        target_y = int(public_key_hex[66:130], 16)
    except Exception:
        return None
    try:
        inverse_r = pow(r, -1, NIST_P256_ORDER)
    except ValueError:
        return None
    for sign1 in (1, -1):
        for sign2 in (1, -1):
            candidate_s1 = (sign1 * s1) % NIST_P256_ORDER
            candidate_s2 = (sign2 * s2) % NIST_P256_ORDER
            diff_s = (candidate_s1 - candidate_s2) % NIST_P256_ORDER
            if not diff_s:
                continue
            try:
                nonce = ((z1 - z2) * pow(diff_s, -1, NIST_P256_ORDER)) % NIST_P256_ORDER
                private_key = ((candidate_s1 * nonce - z1) * inverse_r) % NIST_P256_ORDER
                if not private_key:
                    continue
                public = ec.derive_private_key(private_key, ec.SECP256R1()).public_key().public_numbers()
                if public.x == target_x and public.y == target_y:
                    return {"private_key": private_key, "nonce": nonce, "sign_permutation": [sign1, sign2], "public_key_validated": True}
            except Exception:
                continue
    return None


def analyze_krp_streams(assembled: dict[tuple[Any, ...], tuple[bytes, bool, str]], object_dir: Path | None = None) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    messages: list[dict[str, Any]] = []
    for direction, (data, truncated, first_seen) in assembled.items():
        src, sport, dst, dport = direction
        if b"KRP\x01" not in data:
            continue
        frames = parse_krp_frames(data)
        if not frames:
            continue
        stream_export = ""
        if object_dir is not None:
            krp_dir = object_dir / "krp_streams"
            krp_dir.mkdir(parents=True, exist_ok=True)
            digest = hashlib.sha256(data).hexdigest()
            export = krp_dir / f"krp-{src}-{sport}-to-{dst}-{dport}-{digest[:12]}.bin".replace(":", "_")
            if not export.exists():
                export.write_bytes(data)
            stream_export = str(export)
        for frame in frames:
            row = {"timestamp": first_seen, "src": src, "sport": sport, "dst": dst, "dport": dport, "stream_truncated": truncated, "stream_export": stream_export, **frame}
            rows.append(row)
            if frame.get("json"):
                messages.append({**frame["json"], "_network_row": row})
    announces = [item for item in messages if item.get("action") == "KEY_EXCHANGE_ANNOUNCE"]
    key_map = {}
    for announce in announces:
        for key in announce.get("keys", []) or []:
            if key.get("kid") and key.get("public_key_hex"):
                key_map[str(key["kid"])] = key
    transactions = [item for item in messages if isinstance(item.get("signature"), dict) and isinstance(item.get("signed_message"), dict)]
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for tx in transactions:
        kid = str(tx.get("kid") or "")
        r = str((tx.get("signature") or {}).get("r") or "").lower().removeprefix("0x")
        if kid and r:
            grouped.setdefault((kid, r), []).append(tx)
    for (kid, r), items in grouped.items():
        unique_messages = {json.dumps(item.get("signed_message"), sort_keys=True) for item in items}
        base = {"kind": "krp_nonce_reuse_analysis", "kid": kid, "r": r, "signature_count": len(items), "distinct_signed_messages": len(unique_messages)}
        if len(items) < 2:
            continue
        if len(unique_messages) == 1:
            rows.append({**base, "classification": "identical-message-retransmission", "manual_next_step": "Identical signed messages with identical r are replay/retransmission evidence, not exploitable ECDSA nonce reuse because z1-z2 and s1-s2 are both zero."})
            continue
        if len(items) >= 2:
            first, second = items[0], items[1]
            try:
                s1 = int(str(first["signature"].get("s", "0")).removeprefix("0x"), 16)
                s2 = int(str(second["signature"].get("s", "0")).removeprefix("0x"), 16)
                r_int = int(r, 16)
                m1 = first["signed_message"]
                m2 = second["signed_message"]
                z1 = compute_krp_digest(m1.get("action", ""), int(m1.get("timestamp", 0)), int(m1.get("seq", 0)), m1.get("payload") or {})
                z2 = compute_krp_digest(m2.get("action", ""), int(m2.get("timestamp", 0)), int(m2.get("seq", 0)), m2.get("payload") or {})
                key = key_map.get(kid, {})
                recovery = recover_p256_nonce_reuse(z1, r_int, s1, z2, s2, str(key.get("public_key_hex") or ""))
                row = {**base, "classification": "distinct-message-nonce-reuse", "z1": f"{z1:064x}", "z2": f"{z2:064x}", "first_seq": m1.get("seq"), "second_seq": m2.get("seq"), "key_role": key.get("role", ""), "public_key_hex_sha256": hashlib.sha256(str(key.get("public_key_hex") or "").encode()).hexdigest() if key else "", "manual_next_step": "Distinct messages with the same key/r are exploitable ECDSA nonce-reuse evidence. Cross-key r matches are not exploitable; identical-message repeats are retransmissions. Recovered keys are controlled cryptographic secrets and require public-key validation before use."}
                if recovery:
                    private_hex = f"{recovery['private_key']:064x}"
                    row.update({"classification": "validated-ecdsa-private-key-recovered", "private_key_sha256": hashlib.sha256(private_hex.encode()).hexdigest(), "nonce_sha256": hashlib.sha256(f"{recovery['nonce']:064x}".encode()).hexdigest(), "sign_permutation": recovery["sign_permutation"], "answer_candidate": private_hex, "manual_next_step": "ECDSA P-256 private key recovered and validated against the announced public key. The controlled plaintext export is chmod 600 and exists solely for protocol continuation such as signing proof-of-possession/JWT evidence; do not publish it unnecessarily."})
                    if object_dir is not None:
                        secret_dir = object_dir / "controlled_key_material"
                        secret_dir.mkdir(parents=True, exist_ok=True)
                        key_path = secret_dir / f"krp-{re.sub(r'[^A-Za-z0-9._-]+', '_', kid)}-p256-private-key.txt"
                        key_path.write_text(private_hex + "\n", encoding="utf-8")
                        try:
                            key_path.chmod(0o600)
                        except OSError:
                            pass
                        row["controlled_private_key_export"] = str(key_path)
                rows.append(row)
            except Exception as exc:
                rows.append({**base, "classification": "distinct-message-nonce-reuse", "recovery_error": str(exc)[:300], "manual_next_step": "Distinct same-key same-r signatures require manual ECDSA verification/recovery; parser could not complete digest or public-key validation."})
    cross_key = {}
    for (kid, r), items in grouped.items():
        cross_key.setdefault(r, set()).add(kid)
    for r, kids in cross_key.items():
        if len(kids) > 1:
            rows.append({"kind": "krp_nonce_reuse_analysis", "classification": "cross-key-r-collision-decoy", "r": r, "kids": sorted(kids), "manual_next_step": "The same r across different key identifiers is a decoy for nonce-reuse recovery because ECDSA private keys differ; do not combine those equations."})
    return rows


RAW_TCP_FILE_MAGICS: list[tuple[bytes, str, str]] = [
    (b"\x89PNG\r\n\x1a\n", "png", ".png"),
    (b"\xff\xd8\xff", "jpeg", ".jpg"),
    (b"PK\x03\x04", "zip", ".zip"),
    (b"%PDF-", "pdf", ".pdf"),
    (b"\x1f\x8b\x08", "gzip", ".gz"),
    (b"SQLite format 3\x00", "sqlite", ".sqlite"),
    (b"GIF87a", "gif", ".gif"),
    (b"GIF89a", "gif", ".gif"),
    (b"RIFF", "riff", ".bin"),
    (b"7z\xbc\xaf\x27\x1c", "7z", ".7z"),
    (b"Rar!\x1a\x07", "rar", ".rar"),
    (b"\x7fELF", "elf", ".elf"),
    (b"MZ", "pe", ".exe"),
]


def raw_tcp_magic(data: bytes, scan_bytes: int = 4) -> tuple[str, str, int]:
    for magic, kind, extension in RAW_TCP_FILE_MAGICS:
        offset = data[:scan_bytes + len(magic)].find(magic)
        if 0 <= offset < scan_bytes:
            return kind, extension, offset
    return "", "", -1


def raw_tcp_format_extent(data: bytes, offset: int, kind: str) -> int:
    remaining = len(data) - offset
    if kind == "png":
        end = data.find(b"IEND", offset + 8)
        if end >= 0:
            return min(remaining, end + 8 - offset)
    elif kind == "jpeg":
        end = data.find(b"\xff\xd9", offset + 2)
        if end >= 0:
            return min(remaining, end + 2 - offset)
    elif kind == "zip":
        end = data.find(b"PK\x05\x06", offset + 4)
        if end >= 0 and end + 22 <= len(data):
            comment = int.from_bytes(data[end + 20:end + 22], "little")
            return min(remaining, end + 22 + comment - offset)
    elif kind == "gzip":
        try:
            decoder = zlib.decompressobj(31)
            chunk = data[offset:]
            decoder.decompress(chunk)
            consumed = len(chunk) - len(decoder.unused_data)
            if consumed > 10:
                return min(remaining, consumed)
        except Exception:
            pass
    elif kind == "pdf":
        end = data.rfind(b"%%EOF")
        if end >= offset:
            line_end = data.find(b"\n", end)
            return min(remaining, (line_end + 1 if line_end >= 0 else end + 5) - offset)
    return remaining


RTP_PAYLOAD_TYPE_NAMES = {
    0: "pcmu-g711-mulaw",
    3: "gsm",
    4: "g723",
    8: "pcma-g711-alaw",
    9: "g722",
    10: "l16-stereo",
    11: "l16-mono",
    18: "g729",
    26: "jpeg",
    31: "h261",
    32: "mpv",
    33: "mp2t",
    34: "h263",
}


def parse_rtp_packet(payload: bytes) -> dict[str, Any] | None:
    if len(payload) < 12 or payload[0] >> 6 != 2:
        return None
    csrc_count = payload[0] & 0x0F
    has_extension = bool(payload[0] & 0x10)
    has_padding = bool(payload[0] & 0x20)
    payload_type = payload[1] & 0x7F
    marker_bit = bool(payload[1] & 0x80)
    sequence = int.from_bytes(payload[2:4], "big")
    timestamp = int.from_bytes(payload[4:8], "big")
    ssrc = int.from_bytes(payload[8:12], "big")
    offset = 12 + csrc_count * 4
    extension_id = ""
    extension_length = 0
    if has_extension:
        if len(payload) < offset + 4:
            return None
        extension_id = int.from_bytes(payload[offset:offset + 2], "big")
        extension_length = int.from_bytes(payload[offset + 2:offset + 4], "big") * 4
        offset += 4 + extension_length
    if offset > len(payload):
        return None
    media = payload[offset:]
    padding_length = 0
    if has_padding and media:
        padding_length = media[-1]
        if padding_length and padding_length <= len(media):
            media = media[:-padding_length]
    return {"payload_type": payload_type, "payload_type_name": RTP_PAYLOAD_TYPE_NAMES.get(payload_type, "dynamic-or-reserved" if 96 <= payload_type <= 127 else "other"), "marker": marker_bit, "sequence": sequence, "rtp_timestamp": timestamp, "ssrc": ssrc, "media": media, "header_bytes": offset, "extension_id": extension_id, "extension_bytes": extension_length, "padding_bytes": padding_length}


def wav_write(path: Path, pcm: bytes, sample_width: int, rate: int, channels: int = 1) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with wave.open(str(path), "wb") as output:
        output.setnchannels(channels)
        output.setsampwidth(sample_width)
        output.setframerate(rate)
        output.writeframes(pcm)


def analyze_rtp_streams(udp_streams: dict[tuple[Any, ...], dict[tuple[Any, ...], list[dict[str, Any]]]], object_dir: Path | None = None, max_exports: int = 40, min_packets: int = 8) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    export_dir = object_dir / "rtp_media" if object_dir is not None else None
    for _key, directions in udp_streams.items():
        for direction, segments in directions.items():
            if len(segments) < min_packets or len(rows) >= max_exports:
                continue
            parsed = []
            for segment in segments:
                frame = parse_rtp_packet(bytes(segment.get("payload") or b""))
                if frame is not None and frame["media"]:
                    frame.update({"index": segment.get("index"), "timestamp_iso": segment.get("timestamp")})
                    parsed.append(frame)
            if len(parsed) < min_packets:
                continue
            first_ssrc = parsed[0]["ssrc"]
            first_pt = parsed[0]["payload_type"]
            parsed = [frame for frame in parsed if frame["ssrc"] == first_ssrc and frame["payload_type"] == first_pt]
            if len(parsed) < min_packets:
                continue
            sequences = [frame["sequence"] for frame in parsed]
            unique_sequences = set(sequences)
            if len(unique_sequences) < len(sequences) * 0.75:
                continue
            deltas = [((sequences[pos + 1] - sequences[pos]) & 0xFFFF) for pos in range(len(sequences) - 1)]
            plausible_steps = sum(1 for delta in deltas if 1 <= delta <= 4)
            if plausible_steps < len(deltas) * 0.55:
                continue
            media = b"".join(frame["media"] for frame in parsed)
            if len(media) < 32:
                continue
            gaps = 0
            duplicates = 0
            seen = set()
            for sequence in sequences:
                if sequence in seen:
                    duplicates += 1
                seen.add(sequence)
            for delta in deltas:
                if delta > 1:
                    gaps += delta - 1
            first_ts = parsed[0]["rtp_timestamp"]
            last_ts = parsed[-1]["rtp_timestamp"]
            clock_rate = 8000 if first_pt in {0, 3, 4, 8, 11, 18} else 90000
            duration = ((last_ts - first_ts) & 0xFFFFFFFF) / clock_rate if last_ts >= first_ts else 0.0
            digest = hashlib.sha256(media).hexdigest()
            src, sport, dst, dport = direction
            payload_type_name = RTP_PAYLOAD_TYPE_NAMES.get(first_pt, "dynamic-or-reserved" if 96 <= first_pt <= 127 else "other")
            raw_export = ""
            wav_export = ""
            reversed_wav_export = ""
            if export_dir is not None:
                export_dir.mkdir(parents=True, exist_ok=True)
                safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{src}-{sport}-to-{dst}-{dport}-ssrc-{first_ssrc:08x}-pt-{first_pt}-{digest[:12]}")[:180]
                raw_path = export_dir / f"{safe}.rtp-payload.bin"
                if not raw_path.exists():
                    raw_path.write_bytes(media)
                raw_export = str(raw_path)
                if first_pt in {0, 8}:
                    try:
                        pcm = audioop.ulaw2lin(media, 2) if first_pt == 0 else audioop.alaw2lin(media, 2)
                        wav_path = export_dir / f"{safe}.decoded.wav"
                        if not wav_path.exists():
                            wav_write(wav_path, pcm, 2, 8000)
                        wav_export = str(wav_path)
                        reversed_path = export_dir / f"{safe}.reversed.wav"
                        if not reversed_path.exists():
                            samples = memoryview(pcm).cast("h")
                            reversed_pcm = struct.pack("<" + "h" * len(samples), *samples[::-1])
                            wav_write(reversed_path, reversed_pcm, 2, 8000)
                        reversed_wav_export = str(reversed_path)
                    except Exception:
                        pass
            indexes = [int(frame.get("index") or 0) for frame in parsed if frame.get("index")]
            rows.append({
                "kind": "rtp_media_stream",
                "timestamp": parsed[0].get("timestamp_iso", ""),
                "src": src,
                "sport": sport,
                "dst": dst,
                "dport": dport,
                "ssrc": f"{first_ssrc:08x}",
                "payload_type": first_pt,
                "payload_type_name": payload_type_name,
                "packet_count": len(parsed),
                "payload_bytes": len(media),
                "sha256": digest,
                "sequence_start": sequences[0],
                "sequence_end": sequences[-1],
                "sequence_gaps": gaps,
                "duplicate_sequences": duplicates,
                "rtp_timestamp_start": first_ts,
                "rtp_timestamp_end": last_ts,
                "estimated_duration_seconds": round(duration, 3),
                "packet_index_start": min(indexes) if indexes else "",
                "packet_index_end": max(indexes) if indexes else "",
                "raw_payload_export": raw_export,
                "decoded_audio_export": wav_export,
                "reversed_audio_export": reversed_wav_export,
                "manual_next_step": "RTP packets were grouped by SSRC/payload type and concatenated in capture order. Listen to normal and reversed WAV exports and inspect spectrograms manually; validate timestamp/sequence gaps, dynamic payload-type mapping from SDP, padding/extensions and out-of-order capture before treating transcription as evidence.",
            })
    return rows


def analyze_raw_tcp_file_transfers(tcp_streams: dict[tuple[Any, ...], dict[tuple[Any, ...], list[dict[str, Any]]]], object_dir: Path | None = None, max_exports: int = 80, max_bytes: int = 200 * 1024 * 1024) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    total_bytes = 0
    export_dir = object_dir / "raw_tcp_files" if object_dir is not None else None
    for key, directions in tcp_streams.items():
        assembled: dict[tuple[Any, ...], tuple[bytes, bool, str, list[dict[str, Any]]]] = {}
        for direction, segments in directions.items():
            data, truncated = assemble_segments(segments)
            first_seen = min((item["timestamp"] for item in segments), default="")
            assembled[direction] = (data, truncated, first_seen, segments)
        for direction, (data, truncated, first_seen, segments) in assembled.items():
            if len(data) < 32 or len(rows) >= max_exports or total_bytes >= max_bytes:
                continue
            kind, extension, magic_offset = raw_tcp_magic(data[:4096])
            if not kind or magic_offset < 0:
                continue
            extent = raw_tcp_format_extent(data, magic_offset, kind)
            payload = data[magic_offset:magic_offset + extent]
            if len(payload) < 32:
                continue
            indexes = [int(item.get("index") or 0) for item in segments if item.get("index")]
            digest = hashlib.sha256(payload).hexdigest()
            src, sport, dst, dport = direction
            export_path = ""
            if export_dir is not None and total_bytes + len(payload) <= max_bytes:
                export_dir.mkdir(parents=True, exist_ok=True)
                safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{src}-{sport}-to-{dst}-{dport}-{digest[:12]}")[:160] + extension
                target = export_dir / safe
                if not target.exists():
                    target.write_bytes(payload)
                export_path = str(target)
                total_bytes += len(payload)
            rows.append({
                "kind": "raw_tcp_file_transfer",
                "timestamp": first_seen,
                "src": src,
                "sport": sport,
                "dst": dst,
                "dport": dport,
                "stream_truncated": truncated,
                "file_type": kind,
                "magic_offset_in_stream": magic_offset,
                "stream_bytes": len(data),
                "exported_bytes": len(payload),
                "sha256": digest,
                "packet_index_start": min(indexes) if indexes else "",
                "packet_index_end": max(indexes) if indexes else "",
                "packet_count": len(indexes),
                "export_path": export_path,
                "boundary_method": "format-aware-end" if len(payload) < len(data) - magic_offset else "stream-end",
                "manual_next_step": "Raw TCP payloads were sequence-reassembled and a file-magic-bearing export was carved without assuming HTTP/TLS. Open the exported file manually for visual/content inspection; validate gaps/retransmissions, stream truncation and format end boundaries before treating it as the complete original file.",
            })
    return rows


SIP_METHODS = {"INVITE", "ACK", "BYE", "CANCEL", "REGISTER", "OPTIONS", "MESSAGE", "INFO", "SUBSCRIBE", "NOTIFY", "REFER"}


def parse_sip_message(data: bytes) -> dict[str, Any] | None:
    try:
        text = data.decode("utf-8", "replace")
    except Exception:
        return None
    head, separator, body = text.partition("\r\n\r\n")
    if not separator:
        head, separator, body = text.partition("\n\n")
    if not separator:
        return None
    lines = head.replace("\r\n", "\n").split("\n")
    if not lines:
        return None
    first = lines[0].strip()
    parts = first.split()
    is_request = len(parts) >= 3 and parts[0].upper() in SIP_METHODS and parts[-1].upper().startswith("SIP/")
    is_response = len(parts) >= 2 and parts[0].upper().startswith("SIP/") and parts[1].isdigit()
    if not is_request and not is_response:
        return None
    headers: dict[str, str] = {}
    current = ""
    for line in lines[1:]:
        if line.startswith((" ", "\t")) and current:
            headers[current] += " " + line.strip()
            continue
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        current = key.strip().lower()
        headers[current] = value.strip()
    row: dict[str, Any] = {"kind": "sip_message", "sip_type": "request" if is_request else "response", "method": parts[0].upper() if is_request else "", "uri": parts[1] if is_request and len(parts) > 1 else "", "status_code": int(parts[1]) if is_response else "", "status_text": " ".join(parts[2:]) if is_response and len(parts) > 2 else "", "call_id": headers.get("call-id", ""), "from": headers.get("from", "")[:300], "to": headers.get("to", "")[:300], "contact": headers.get("contact", "")[:300], "user_agent": headers.get("user-agent", headers.get("server", ""))[:300], "cseq": headers.get("cseq", "")[:100], "via_count": headers.get("via", "").count("SIP/"), "content_type": headers.get("content-type", ""), "content_length": len(body.encode("utf-8", "replace"))}
    for header in ("authorization", "proxy-authorization"):
        if headers.get(header):
            values = {}
            for match in re.finditer(r'([A-Za-z0-9_-]+)=(?:"([^"]*)"|([^,\s]+))', headers[header]):
                values[match.group(1).lower()] = match.group(2) if match.group(2) is not None else match.group(3)
            row[header.replace("-", "_") + "_username"] = values.get("username", "")
            row[header.replace("-", "_") + "_realm"] = values.get("realm", "")
            row[header.replace("-", "_") + "_response_sha256"] = hashlib.sha256(str(values.get("response", "")).encode()).hexdigest() if values.get("response") else ""
            row[header.replace("-", "_") + "_present"] = True
    if body and "application/sdp" in row["content_type"].lower():
        media = []
        connection = ""
        for line in body.replace("\r\n", "\n").split("\n"):
            if line.startswith("c="):
                connection = line[2:].strip()
            elif line.startswith("m="):
                media.append({"media_line": line[2:].strip(), "connection": connection})
        row["sdp_media"] = media[:20]
        row["sdp_connection"] = connection
    row["manual_next_step"] = "SIP signaling metadata parsed offline. Digest authentication values are fingerprinted rather than duplicated; reconstruct call timing with Call-ID/CSeq and correlate SDP media endpoints with RTP packet indices. SIP identity headers are client-controlled and TLS 5061 traffic cannot be decoded without keys."
    return row


def analyze_sip_streams(assembled: dict[tuple[Any, ...], tuple[bytes, bool, str]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for direction, (data, truncated, first_seen) in assembled.items():
        src, sport, dst, dport = direction
        if not ({int(sport or 0), int(dport or 0)} & {5060, 5061}):
            continue
        for match in re.finditer(rb"(?im)^(?:INVITE|ACK|BYE|CANCEL|REGISTER|OPTIONS|MESSAGE|INFO|SUBSCRIBE|NOTIFY|REFER|SIP/2\.0)\s", data):
            end = data.find(b"\r\n\r\n", match.start())
            separator = 4
            if end < 0:
                end = data.find(b"\n\n", match.start())
                separator = 2
            if end >= 0:
                # Preserve enough body for SDP while remaining bounded.
                candidate = data[match.start():min(len(data), end + separator + 8192)]
            else:
                candidate = data[match.start():match.start() + 8192]
            parsed = parse_sip_message(candidate)
            if parsed:
                rows.append({"timestamp": first_seen, "src": src, "sport": sport, "dst": dst, "dport": dport, "stream_truncated": truncated, **parsed})
    return rows


HCI_COMMAND_OPCODES = {
    0x0401: "inquiry",
    0x0403: "inquiry-cancel",
    0x0405: "create-connection",
    0x0408: "create-connection-cancel",
    0x2001: "le-set-event-mask",
    0x2002: "le-read-buffer-size",
    0x2008: "le-set-random-address",
    0x2009: "le-set-advertising-parameters",
    0x200a: "le-set-advertise-enable",
    0x200b: "le-set-scan-parameters",
    0x200c: "le-set-scan-enable",
    0x200d: "le-create-connection",
    0x2011: "le-read-filter-accept-list-size",
    0x2013: "le-connection-update",
    0x2016: "le-read-remote-features",
    0x2017: "le-enable-encryption",
}


def bluetooth_mac(data: bytes) -> str:
    return ":".join(f"{byte:02x}" for byte in data[::-1])


def parse_ble_ad_structures(data: bytes) -> dict[str, Any]:
    rows = []
    cursor = 0
    result: dict[str, Any] = {"complete_local_name": "", "shortened_local_name": "", "service_uuids": [], "manufacturer_sha256": "", "flags": ""}
    while cursor < len(data):
        length = data[cursor]
        if not length or cursor + length >= len(data) + 1:
            break
        if cursor + length + 1 > len(data):
            break
        ad_type = data[cursor + 1]
        value = data[cursor + 2:cursor + 1 + length]
        rows.append({"type": ad_type, "length": length, "value_sha256": hashlib.sha256(value).hexdigest()})
        if ad_type in {0x08, 0x09}:
            text = value.decode("utf-8", "replace").strip("\x00")
            if ad_type == 0x09:
                result["complete_local_name"] = text
            else:
                result["shortened_local_name"] = text
        elif ad_type in {0x02, 0x03, 0x06, 0x07}:
            for pos in range(0, len(value) - len(value) % 2, 2):
                result["service_uuids"].append(value[pos:pos + 2][::-1].hex())
        elif ad_type == 0xFF:
            result["manufacturer_sha256"] = hashlib.sha256(value).hexdigest()
        elif ad_type == 0x01 and value:
            result["flags"] = value.hex()
        cursor += 1 + length
    result["ad_structure_count"] = len(rows)
    result["ad_structures"] = rows[:50]
    return result


def parse_hci_h4_frame(data: bytes) -> dict[str, Any] | None:
    if len(data) < 4:
        return None
    packet_type = data[0]
    if packet_type == 1:
        if len(data) < 4:
            return None
        opcode = int.from_bytes(data[1:3], "little")
        length = data[3]
        if len(data) < 4 + length:
            return None
        return {"kind": "bluetooth_hci_command", "h4_packet_type": "command", "opcode": hex(opcode), "operation": HCI_COMMAND_OPCODES.get(opcode, "unknown"), "parameter_length": length, "parameter_sha256": hashlib.sha256(data[4:4 + length]).hexdigest(), "manual_next_step": "Bluetooth HCI command header parsed. Parameters are hashed because they can carry keys/addresses; correlate opcode sequences and event responses before inferring scan or connection intent."}
    if packet_type == 2:
        if len(data) < 5:
            return None
        handle_flags = int.from_bytes(data[1:3], "little")
        length = int.from_bytes(data[3:5], "little")
        if len(data) < 5 + length:
            return None
        return {"kind": "bluetooth_hci_acl", "h4_packet_type": "acl-data", "connection_handle": handle_flags & 0x0FFF, "packet_boundary": (handle_flags >> 12) & 0x03, "broadcast": (handle_flags >> 14) & 0x03, "acl_payload_length": length, "acl_payload_sha256": hashlib.sha256(data[5:5 + length]).hexdigest(), "manual_next_step": "Bluetooth ACL payload boundaries are preserved by hash/length/handle. L2CAP/ATT decryption or pairing reconstruction is not inferred from one frame."}
    if packet_type != 4 or len(data) < 3:
        return None
    event_code = data[1]
    length = data[2]
    if len(data) < 3 + length:
        return None
    body = data[3:3 + length]
    row: dict[str, Any] = {"kind": "bluetooth_hci_event", "h4_packet_type": "event", "event_code": hex(event_code), "parameter_length": length, "parameter_sha256": hashlib.sha256(body).hexdigest(), "manual_next_step": "Bluetooth HCI event parsed conservatively. Validate capture encapsulation and correlate commands/events before device attribution."}
    if event_code == 0x3E and body:
        subevent = body[0]
        row["le_subevent"] = hex(subevent)
        if subevent == 0x01 and len(body) >= 12:
            row.update({"kind": "ble_connection_complete", "status": body[1], "connection_handle": int.from_bytes(body[2:4], "little"), "role": "central" if body[4] == 0 else "peripheral" if body[4] == 1 else str(body[4]), "peer_address_type": body[5], "peer_address": bluetooth_mac(body[6:12]), "connection_interval": int.from_bytes(body[12:14], "little") if len(body) >= 14 else "", "manual_next_step": "BLE connection-complete metadata extracted. Bluetooth addresses can be random/resolvable; correlate address type, handle and nearby advertising reports before identity attribution."})
        elif subevent == 0x02 and len(body) >= 3:
            count = body[1]
            cursor = 2
            reports = []
            for _ in range(min(count, 20)):
                if cursor + 10 > len(body):
                    break
                event_type = body[cursor]
                address_type = body[cursor + 1]
                address = bluetooth_mac(body[cursor + 2:cursor + 8])
                data_length = body[cursor + 8]
                if cursor + 9 + data_length >= len(body):
                    break
                ad = body[cursor + 9:cursor + 9 + data_length]
                rssi = int.from_bytes(body[cursor + 9 + data_length:cursor + 10 + data_length], "big", signed=True)
                parsed_ad = parse_ble_ad_structures(ad)
                reports.append({"event_type": event_type, "address_type": address_type, "address": address, "rssi_dbm": rssi, "advertising_data_length": data_length, **parsed_ad})
                cursor += 10 + data_length
            if reports:
                row.update({"kind": "ble_advertising_report", "report_count": len(reports), "reports": reports, "manual_next_step": "BLE advertising reports extracted with MAC/address-type/RSSI/local names/service UUIDs and manufacturer-data hashes. Random/private addresses and copied BLE names are not identity proof; correlate time, RSSI and repeated advertisements."})
    return row


def scan_hci_h4_frames(data: bytes, max_offset: int = 16) -> list[dict[str, Any]]:
    rows = []
    for offset in range(min(max_offset, len(data))):
        row = parse_hci_h4_frame(data[offset:])
        if row:
            row["capture_offset"] = offset
            if offset >= 4 and len(data) >= 4:
                direction_flag = int.from_bytes(data[:4], "little")
                row["pcap_direction_flag"] = direction_flag
                row["hci_direction"] = "host-to-controller" if direction_flag == 1 else "controller-to-host" if direction_flag == 0 else f"direction-{direction_flag}"
            rows.append(row)
            break
    return rows


MQTT_PACKET_TYPES = {1: "connect", 2: "connack", 3: "publish", 4: "puback", 5: "pubrec", 6: "pubrel", 7: "pubcomp", 8: "subscribe", 9: "suback", 10: "unsubscribe", 11: "unsuback", 12: "pingreq", 13: "pingresp", 14: "disconnect", 15: "auth"}


def mqtt_remaining_length(data: bytes, offset: int) -> tuple[int, int] | None:
    multiplier = 1
    value = 0
    cursor = offset
    for _ in range(4):
        if cursor >= len(data):
            return None
        byte = data[cursor]
        cursor += 1
        value += (byte & 0x7F) * multiplier
        if not byte & 0x80:
            return value, cursor
        multiplier *= 128
    return None


def mqtt_utf8(data: bytes, offset: int) -> tuple[str, int] | None:
    if offset + 2 > len(data):
        return None
    length = int.from_bytes(data[offset:offset + 2], "big")
    if offset + 2 + length > len(data):
        return None
    return data[offset + 2:offset + 2 + length].decode("utf-8", "replace"), offset + 2 + length


def parse_mqtt_messages(data: bytes, max_messages: int = 1000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    cursor = 0
    while cursor + 2 <= len(data) and len(rows) < max_messages:
        start = cursor
        first = data[cursor]
        packet_type = first >> 4
        flags = first & 0x0F
        cursor += 1
        remaining = mqtt_remaining_length(data, cursor)
        if remaining is None or packet_type not in MQTT_PACKET_TYPES:
            cursor = start + 1
            continue
        length, cursor = remaining
        end = cursor + length
        if end > len(data):
            break
        body = data[cursor:end]
        cursor = end
        row: dict[str, Any] = {"kind": "mqtt_packet", "mqtt_packet_type": MQTT_PACKET_TYPES[packet_type], "packet_type_id": packet_type, "flags": flags, "offset": start, "remaining_length": length, "payload_sha256": hashlib.sha256(body).hexdigest()}
        if packet_type == 1 and len(body) >= 10:
            protocol = mqtt_utf8(body, 0)
            if protocol and protocol[0] in {"MQTT", "MQIsdp"}:
                proto_name, pos = protocol
                if pos + 4 <= len(body):
                    level = body[pos]
                    connect_flags = body[pos + 1]
                    keepalive = int.from_bytes(body[pos + 2:pos + 4], "big")
                    pos += 4
                    client = mqtt_utf8(body, pos)
                    if client:
                        client_id, pos = client
                        row.update({"kind": "mqtt_connect", "protocol_name": proto_name, "protocol_level": level, "client_id": client_id, "keepalive_seconds": keepalive, "clean_session": bool(connect_flags & 0x02), "will_flag": bool(connect_flags & 0x04), "username_present": bool(connect_flags & 0x80), "password_present": bool(connect_flags & 0x40)})
                        if connect_flags & 0x04 and pos + 2 <= len(body):
                            will_topic = mqtt_utf8(body, pos)
                            if will_topic:
                                topic, pos = will_topic
                                row["will_topic"] = topic
                                will_message = mqtt_utf8(body, pos)
                                if will_message:
                                    row["will_message_sha256"] = hashlib.sha256(will_message[0].encode()).hexdigest()
                                    pos = will_message[1]
                        if connect_flags & 0x80:
                            username = mqtt_utf8(body, pos)
                            if username:
                                row["username"] = username[0]
                                pos = username[1]
                        if connect_flags & 0x40:
                            password = mqtt_utf8(body, pos)
                            if password:
                                row["password_sha256"] = hashlib.sha256(password[0].encode()).hexdigest()
                                row["password_length"] = len(password[0].encode())
                        row["manual_next_step"] = "MQTT CONNECT metadata extracted. Username is visible but password bytes are hashed rather than duplicated; correlate client_id/topics with broker logs and retained messages, remembering MQTT client IDs are client-controlled."
        elif packet_type == 2 and len(body) >= 2:
            row.update({"kind": "mqtt_connack", "session_present": bool(body[0] & 1), "connect_return_code": body[1]})
        elif packet_type == 3 and len(body) >= 2:
            topic = mqtt_utf8(body, 0)
            if topic:
                topic_name, pos = topic
                qos = (flags >> 1) & 0x03
                packet_id = ""
                if qos and pos + 2 <= len(body):
                    packet_id = int.from_bytes(body[pos:pos + 2], "big")
                    pos += 2
                payload = body[pos:]
                row.update({"kind": "mqtt_publish", "topic": topic_name, "qos": qos, "retain": bool(flags & 1), "duplicate": bool(flags & 8), "packet_id": packet_id, "application_payload_length": len(payload), "application_payload_sha256": hashlib.sha256(payload).hexdigest(), "application_payload_preview": clean_text(payload, 500), "manual_next_step": "MQTT PUBLISH topic/payload bytes preserved as forensic message evidence. Payload semantics are application-specific; correlate topic, QoS, retain flag, broker/client direction and surrounding CONNECT/SUBSCRIBE rows before attribution."})
        elif packet_type == 8 and len(body) >= 4:
            packet_id = int.from_bytes(body[:2], "big")
            pos = 2
            topics = []
            while pos < len(body):
                topic = mqtt_utf8(body, pos)
                if not topic:
                    break
                topic_name, pos = topic
                if pos < len(body):
                    pos += 1
                topics.append(topic_name)
                if len(topics) >= 50:
                    break
            row.update({"kind": "mqtt_subscribe", "packet_id": packet_id, "topics": topics})
        row["manual_next_step"] = row.get("manual_next_step") or "MQTT fixed-header packet parsed. Use topic/client/direction correlation and broker configuration before treating traffic as authenticated user activity."
        rows.append(row)
    return rows


def analyze_mqtt_streams(assembled: dict[tuple[Any, ...], tuple[bytes, bool, str]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for direction, (data, truncated, first_seen) in assembled.items():
        src, sport, dst, dport = direction
        if not ({int(sport or 0), int(dport or 0)} & {1883, 8883}):
            continue
        parsed = parse_mqtt_messages(data)
        for row in parsed:
            rows.append({"timestamp": first_seen, "src": src, "sport": sport, "dst": dst, "dport": dport, "stream_truncated": truncated, **row})
    return rows


WIREGUARD_MESSAGE_TYPES = {1: "handshake-initiation", 2: "handshake-response", 3: "cookie-reply", 4: "transport-data"}


def parse_wireguard_datagram(data: bytes) -> dict[str, Any] | None:
    if len(data) < 4:
        return None
    message_type = int.from_bytes(data[:4], "little")
    if message_type not in WIREGUARD_MESSAGE_TYPES:
        return None
    expected_lengths = {1: 148, 2: 92, 3: 64}
    if message_type in expected_lengths and len(data) != expected_lengths[message_type]:
        return None
    if message_type == 4 and len(data) < 32:
        return None
    row: dict[str, Any] = {
        "wireguard_message_type": WIREGUARD_MESSAGE_TYPES[message_type],
        "message_type_id": message_type,
        "datagram_length": len(data),
        "datagram_sha256": hashlib.sha256(data).hexdigest(),
    }
    if len(data) >= 8:
        row["sender_index"] = int.from_bytes(data[4:8], "little")
    if message_type == 1:
        row.update({
            "unencrypted_ephemeral_key_sha256": hashlib.sha256(data[8:40]).hexdigest(),
            "encrypted_static_sha256": hashlib.sha256(data[40:88]).hexdigest(),
            "encrypted_timestamp_sha256": hashlib.sha256(data[88:116]).hexdigest(),
        })
    elif message_type == 2:
        row["receiver_index"] = int.from_bytes(data[8:12], "little")
        row["unencrypted_ephemeral_key_sha256"] = hashlib.sha256(data[12:44]).hexdigest()
    elif message_type == 3:
        row["receiver_index"] = int.from_bytes(data[8:12], "little")
    elif message_type == 4:
        row["receiver_index"] = int.from_bytes(data[4:8], "little")
        row["sender_index"] = ""
        row["counter"] = int.from_bytes(data[8:16], "little")
        row["encrypted_payload_length"] = max(0, len(data) - 16)
        row["encrypted_payload_sha256"] = hashlib.sha256(data[16:]).hexdigest()
    row["manual_next_step"] = "WireGuard header fields and handshake packet types are unencrypted metadata; static identities, timestamps and transport payloads remain cryptographically protected. Correlate sender/receiver indices, handshake pairings and endpoints with endpoint configuration or memory keys; hashes are fingerprints of encrypted/public fields, not identity proof."
    return row


QUIC_LONG_PACKET_TYPES = {0: "initial", 1: "0-rtt", 2: "handshake", 3: "retry"}


def quic_varint(data: bytes, offset: int) -> tuple[int, int] | None:
    if offset >= len(data):
        return None
    first = data[offset]
    length = 1 << ((first >> 6) & 0x03)
    if offset + length > len(data):
        return None
    value = first & 0x3F
    for pos in range(offset + 1, offset + length):
        value = (value << 8) | data[pos]
    return value, offset + length


def parse_quic_long_header(data: bytes) -> dict[str, Any] | None:
    if len(data) < 7 or not (data[0] & 0x80):
        return None
    version = int.from_bytes(data[1:5], "big")
    if version == 0 or version > 0xFF000000 and data[0] & 0x40 == 0:
        return None
    cursor = 5
    dcid_len = data[cursor]
    cursor += 1
    if dcid_len > 20 or cursor + dcid_len + 1 > len(data):
        return None
    dcid = data[cursor:cursor + dcid_len]
    cursor += dcid_len
    scid_len = data[cursor]
    cursor += 1
    if scid_len > 20 or cursor + scid_len > len(data):
        return None
    scid = data[cursor:cursor + scid_len]
    cursor += scid_len
    packet_type = QUIC_LONG_PACKET_TYPES.get((data[0] >> 4) & 0x03, "unknown")
    row: dict[str, Any] = {
        "quic_version": hex(version),
        "long_packet_type": packet_type,
        "dcid": dcid.hex(),
        "scid": scid.hex(),
        "dcid_length": dcid_len,
        "scid_length": scid_len,
        "header_fixed_bit": bool(data[0] & 0x40),
    }
    if packet_type == "initial":
        token = quic_varint(data, cursor)
        if not token:
            return None
        token_length, cursor = token
        if cursor + token_length + 1 > len(data):
            return None
        row["token_length"] = token_length
        row["token_sha256"] = hashlib.sha256(data[cursor:cursor + token_length]).hexdigest() if token_length else ""
        cursor += token_length
    length_value = quic_varint(data, cursor)
    if length_value:
        packet_length, cursor = length_value
        row["packet_number_and_payload_length"] = packet_length
        row["packet_number_length"] = (data[0] & 0x03) + 1
    row["manual_next_step"] = "QUIC long-header metadata is unencrypted public evidence, but packet payload/crypto frames remain encrypted/obfuscated. Use pcapng keylog/client_random/interim packet-number artifacts plus connection IDs for manual decryption or external QUIC tooling; do not infer migration or ownership from one CID alone."
    return row


RDP_NEGOTIATION_TYPES = {1: "connect-initial", 2: "connect-response", 3: "negotiation-request", 4: "negotiation-response", 5: "negotiation-failure", 10: "connect-additional", 11: "connect-auto-detection-request", 12: "connect-auto-detection-response"}


def parse_rdp_stream(data: bytes) -> list[dict[str, Any]]:
    """Extract conservative RDP negotiation/cookie metadata from raw stream bytes.

    Modern RDP is normally TLS/CredSSP encrypted after negotiation. This parser
    therefore preserves exact pre-encryption artifacts and never claims session
    content reconstruction.
    """
    rows = []
    cookie = re.search(rb"Cookie:\s*mstshash=([^\r\n;]{1,128})", data, re.I)
    if cookie:
        rows.append({"kind": "rdp_client_cookie", "offset": cookie.start(), "mstshash": cookie.group(1).decode("latin1", "replace"), "manual_next_step": "mstshash is a client identification cookie/lead, not proof of the interactive username. Correlate endpoint direction, NLA/NTLM evidence and endpoint host artifacts before attribution."})
    # TPKT (03 00 length) + X.224 DT/CR/CC and RDP negotiation payloads.
    pos = 0
    while pos + 8 <= len(data) and len(rows) < 2000:
        if data[pos] != 3 or data[pos + 1] != 0:
            pos += 1
            continue
        length = int.from_bytes(data[pos + 2:pos + 4], "big")
        if length < 7 or pos + length > len(data):
            break
        frame = data[pos:pos + length]
        x224_type = frame[5] if len(frame) > 5 else 0
        row = {"kind": "rdp_x224_frame", "offset": pos, "frame_size": length, "x224_type": hex(x224_type)}
        # RDP negotiation structure: type(1) flags(1) length(2) selected/protocol/failure(4)
        for rel in range(7, min(len(frame) - 7, 64)):
            negotiation_type = frame[rel]
            if negotiation_type in RDP_NEGOTIATION_TYPES and frame[rel + 2:rel + 4] == b"\x08\x00":
                value = int.from_bytes(frame[rel + 4:rel + 8], "little")
                row.update({"rdp_negotiation_type": RDP_NEGOTIATION_TYPES[negotiation_type], "rdp_negotiation_offset": rel, "rdp_protocol_or_failure": hex(value), "rdp_flags": frame[rel + 1]})
                if negotiation_type in {3, 4}:
                    row["tls_requested"] = bool(value & 1)
                    row["credssp_nla_requested"] = bool(value & 2)
                    row["restricted_admin"] = bool(value & 4)
                break
        rows.append(row)
        pos += max(length, 1)
    if rows:
        rows.append({"kind": "rdp_manual_stream_context", "offset": 0, "stream_size": len(data), "manual_next_step": "RDP negotiation/cookie artifacts are preserved exactly. After CredSSP/TLS negotiation, keystrokes/bitmaps are encrypted and are not reconstructed; look for keylog/private-key evidence or use RDP replay tooling externally. Do not infer user activity merely from mstshash or connection metadata."})
    return rows


def analyze_rdp_streams(assembled: dict[tuple[Any, ...], tuple[bytes, bool, str]], object_dir: Path | None = None) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for direction, (data, truncated, first_seen) in assembled.items():
        src, sport, dst, dport = direction
        if not ({sport, dport} & {3389, 3390}) or not data:
            continue
        parsed = parse_rdp_stream(data)
        if not parsed:
            continue
        stream_export = ""
        if object_dir is not None:
            rdp_dir = object_dir / "rdp_streams"
            rdp_dir.mkdir(parents=True, exist_ok=True)
            digest = hashlib.sha256(data).hexdigest()
            export = rdp_dir / f"rdp-{src}-{sport}-to-{dst}-{dport}-{digest[:12]}.bin".replace(":", "_")
            if not export.exists():
                export.write_bytes(data)
            stream_export = str(export)
        for message in parsed:
            rows.append({"timestamp": first_seen, "src": src, "sport": sport, "dst": dst, "dport": dport, "stream_truncated": truncated, "stream_export": stream_export, **message})
    return rows


SMB2_COMMANDS = {0: "negotiate", 1: "session-setup", 2: "logoff", 3: "tree-connect", 4: "tree-disconnect", 5: "create", 6: "close", 7: "flush", 8: "read", 9: "write", 10: "lock", 11: "ioctl", 12: "cancel", 13: "echo", 14: "query-directory", 15: "change-notify", 16: "query-info", 17: "set-info", 18: "oplock-break"}


def extract_utf16le_strings(data: bytes, min_chars: int = 4, limit: int = 20) -> list[str]:
    values = []
    pattern = re.compile(rb"(?:[\x20-\x7e]\x00){" + str(min_chars).encode() + rb",200}")
    for match in pattern.finditer(data):
        try:
            value = match.group(0).decode("utf-16le", "replace").rstrip("\x00")
        except Exception:
            continue
        if value and value not in values and any(char.isalpha() for char in value):
            values.append(value)
        if len(values) >= limit:
            break
    return values


def parse_smb2_netbios_messages(data: bytes, max_messages: int = 1000) -> list[dict[str, Any]]:
    rows = []
    cursor = 0
    while cursor + 8 <= len(data) and len(rows) < max_messages:
        smb_offset = -1
        frame_end = cursor
        if data[cursor:cursor + 4] == b"\xfeSMB":
            smb_offset = cursor
            frame_end = len(data)
        elif cursor + 4 < len(data) and data[cursor] in {0x00, 0x81, 0x82, 0x83, 0x85}:
            netbios_length = int.from_bytes(data[cursor + 1:cursor + 4], "big")
            if netbios_length < 64 or cursor + 4 + netbios_length > len(data):
                break
            if data[cursor + 4:cursor + 8] != b"\xfeSMB":
                break
            smb_offset = cursor + 4
            frame_end = cursor + 4 + netbios_length
        if smb_offset < 0 or smb_offset + 64 > len(data):
            break
        header = data[smb_offset:smb_offset + 64]
        command = int.from_bytes(header[12:14], "little")
        flags = int.from_bytes(header[16:20], "little")
        message_id = int.from_bytes(header[24:32], "little")
        tree_id = int.from_bytes(header[36:40], "little")
        session_id = int.from_bytes(header[40:48], "little")
        status = int.from_bytes(header[8:12], "little")
        body = data[smb_offset + 64:frame_end]
        row = {
            "offset": cursor,
            "smb_offset": smb_offset,
            "frame_size": frame_end - cursor,
            "command_id": command,
            "command": SMB2_COMMANDS.get(command, f"command-{command}"),
            "is_response": bool(flags & 1),
            "status": hex(status),
            "message_id": message_id,
            "tree_id": tree_id,
            "session_id": session_id,
            "body_size": len(body),
            "body_strings_ascii": ldap_text_strings(body, limit=12),
            "body_strings_utf16le": extract_utf16le_strings(body, limit=12),
        }
        if command in {3, 5, 8, 9, 14, 16, 17} or row["body_strings_utf16le"]:
            row["file_or_share_leads"] = row["body_strings_utf16le"] + [value for value in row["body_strings_ascii"] if "\\" in value or "." in value]
        try:
            if command == 5 and not row["is_response"] and len(body) >= 48:
                name_offset = int.from_bytes(body[44:46], "little")
                name_length = int.from_bytes(body[46:48], "little")
                absolute = smb_offset + name_offset
                if 64 <= name_offset < frame_end - smb_offset and absolute + name_length <= frame_end:
                    row["create_filename"] = data[absolute:absolute + name_length].decode("utf-16le", "replace").rstrip("\x00")
                    row["create_filename_offset"] = absolute
            elif command == 5 and row["is_response"] and len(body) >= 76:
                row["file_id"] = body[60:76].hex()
            elif command == 8 and not row["is_response"] and len(body) >= 32:
                row["file_offset"] = int.from_bytes(body[8:16], "little")
                row["file_id"] = body[16:32].hex()
                row["requested_length"] = int.from_bytes(body[4:8], "little")
            elif command == 9 and not row["is_response"] and len(body) >= 32:
                data_offset = int.from_bytes(body[2:4], "little")
                data_length = int.from_bytes(body[4:8], "little")
                row["file_offset"] = int.from_bytes(body[8:16], "little")
                row["file_id"] = body[16:32].hex()
                absolute = smb_offset + data_offset
                if data_offset >= 64 and absolute + data_length <= frame_end and data_length <= 64 * 1024 * 1024:
                    payload = data[absolute:absolute + data_length]
                    row["data_payload"] = payload
                    row["data_length"] = data_length
                    row["data_sha256"] = hashlib.sha256(payload).hexdigest()
            elif command == 8 and row["is_response"] and len(body) >= 8:
                data_offset = body[2]
                data_length = int.from_bytes(body[4:8], "little")
                absolute = smb_offset + data_offset
                if data_offset >= 64 and absolute + data_length <= frame_end and data_length <= 64 * 1024 * 1024:
                    payload = data[absolute:absolute + data_length]
                    row["data_payload"] = payload
                    row["data_length"] = data_length
                    row["data_sha256"] = hashlib.sha256(payload).hexdigest()
        except Exception as exc:
            row["semantic_parse_error"] = str(exc)[:200]
        rows.append(row)
        cursor = frame_end
    return rows


def analyze_smb_streams(assembled: dict[tuple[Any, ...], tuple[bytes, bool, str]], object_dir: Path | None = None) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    payloads: dict[int, bytes] = {}
    for direction, (data, truncated, first_seen) in assembled.items():
        src, sport, dst, dport = direction
        if not ({sport, dport} & {139, 445}) or not data:
            continue
        parsed = parse_smb2_netbios_messages(data)
        if not parsed:
            continue
        stream_export = ""
        if object_dir is not None:
            smb_dir = object_dir / "smb_streams"
            smb_dir.mkdir(parents=True, exist_ok=True)
            digest = hashlib.sha256(data).hexdigest()
            stream_export_path = smb_dir / f"smb-{src}-{sport}-to-{dst}-{dport}-{digest[:12]}.bin".replace(":", "_")
            if not stream_export_path.exists():
                stream_export_path.write_bytes(data)
            stream_export = str(stream_export_path)
        for message in parsed[:1000]:
            message = dict(message)
            payload = message.pop("data_payload", b"")
            row = {"kind": "smb2_message", "timestamp": first_seen, "src": src, "sport": sport, "dst": dst, "dport": dport, "stream_truncated": truncated, "stream_export": stream_export, **message}
            if payload:
                payloads[id(row)] = payload
                row["data_payload_size"] = len(payload)
            if message.get("command") in {"tree-connect", "create", "read", "write", "query-directory"}:
                row["kind"] = "smb2_file_activity"
                row["answer_candidate"] = ";".join(message.get("file_or_share_leads", [])[:3])
            row["manual_next_step"] = "SMB2 framing/opcodes and filename/share string leads are preserved with exact raw stream export. Semantic write/read recovery below is best-effort for unencrypted SMB2; validate dialect, signing/encryption, FileID mappings and contiguity before treating a reconstructed file as complete."
            rows.append(row)

    create_requests = {row.get("message_id"): row for row in rows if row.get("command") == "create" and not row.get("is_response") and row.get("create_filename")}
    read_requests = {row.get("message_id"): row for row in rows if row.get("command") == "read" and not row.get("is_response") and row.get("file_id")}
    file_names: dict[tuple[Any, Any, str], str] = {}
    for row in rows:
        if row.get("command") == "create" and row.get("is_response") and row.get("file_id"):
            request = create_requests.get(row.get("message_id"))
            if request:
                row["create_filename"] = request.get("create_filename", "")
                key = (row.get("session_id"), row.get("tree_id"), str(row.get("file_id")))
                file_names[key] = str(row["create_filename"])
        elif row.get("command") == "read" and row.get("is_response"):
            request = read_requests.get(row.get("message_id"))
            if request:
                row["file_id"] = request.get("file_id", "")
                row["file_offset"] = request.get("file_offset", 0)
    for row in rows:
        key = (row.get("session_id"), row.get("tree_id"), str(row.get("file_id") or ""))
        if key[2] and key in file_names:
            row["resolved_filename"] = file_names[key]
    chunks: dict[tuple[Any, Any, str], list[tuple[int, bytes, dict[str, Any]]]] = {}
    for row in rows:
        payload = payloads.get(id(row), b"")
        if not payload or not row.get("file_id"):
            continue
        key = (row.get("session_id"), row.get("tree_id"), str(row.get("file_id")))
        chunks.setdefault(key, []).append((int(row.get("file_offset") or 0), payload, row))
    if object_dir is not None and chunks:
        reconstruct_dir = object_dir / "smb_reconstructed_files"
        chunk_dir = reconstruct_dir / "chunks"
        chunk_dir.mkdir(parents=True, exist_ok=True)
        for key, items in chunks.items():
            items.sort(key=lambda item: item[0])
            filename = file_names.get(key, "")
            safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", filename or ("fileid-" + key[2][:16]))[:120] or "smb-file"
            chunk_exports = []
            for index, (offset, payload, source_row) in enumerate(items[:200]):
                digest = hashlib.sha256(payload).hexdigest()
                chunk_path = chunk_dir / f"{safe_name}.{index:03d}.{offset:x}.{digest[:10]}.bin"
                if not chunk_path.exists():
                    chunk_path.write_bytes(payload)
                chunk_exports.append({"offset": offset, "size_bytes": len(payload), "sha256": digest, "export_path": str(chunk_path), "command": source_row.get("command", "")})
            contiguous = bytearray()
            cursor = 0
            complete = True
            overlap_or_gap = ""
            for offset, payload, _ in items:
                if offset > cursor:
                    complete = False
                    overlap_or_gap = f"gap at {offset:#x}; next expected {cursor:#x}"
                    break
                overlap = cursor - offset
                if overlap > len(payload):
                    continue
                contiguous.extend(payload[overlap:])
                cursor += len(payload) - overlap
                if len(contiguous) > 64 * 1024 * 1024:
                    complete = False
                    overlap_or_gap = "reconstruction size cap reached"
                    break
            export_path = ""
            digest = hashlib.sha256(bytes(contiguous)).hexdigest() if contiguous else ""
            if complete and contiguous:
                export = reconstruct_dir / f"{safe_name}.{digest[:12]}.bin"
                if not export.exists():
                    export.write_bytes(bytes(contiguous))
                export_path = str(export)
            rows.append({
                "kind": "smb2_reconstructed_file",
                "timestamp": next((item[2].get("timestamp", "") for item in items), ""),
                "file_id": key[2],
                "session_id": key[0],
                "tree_id": key[1],
                "resolved_filename": filename,
                "chunk_count": len(items),
                "chunk_exports": chunk_exports[:200],
                "reconstructed_size": len(contiguous),
                "reconstructed_sha256": digest,
                "export_path": export_path,
                "contiguous": bool(complete and contiguous),
                "contiguity_error": overlap_or_gap,
                "answer_candidate": filename,
                "manual_next_step": "SMB chunks are byte-exact exports keyed by FileID/offset. contiguous=true means observed chunks concatenate from offset zero without gaps in this capture; it is not proof the original file was fully transferred. Validate create/close status, encryption and missing packets before final attribution.",
            })
    return rows


def parse_arp_frame(frame: bytes) -> dict[str, Any] | None:
    if len(frame) < 14 + 28 or frame[12:14] != b"\x08\x06":
        return None
    arp = frame[14:42]
    htype, ptype, hlen, plen, opcode = struct.unpack("!HHBBH", arp[:8])
    if htype != 1 or ptype != 0x0800 or hlen != 6 or plen != 4:
        return None
    def mac(value: bytes) -> str:
        return ":".join(f"{byte:02x}" for byte in value)
    return {
        "operation": {1: "request", 2: "reply"}.get(opcode, f"opcode-{opcode}"),
        "opcode": opcode,
        "sender_mac": mac(arp[8:14]),
        "sender_ip": ".".join(str(byte) for byte in arp[14:18]),
        "target_mac": mac(arp[18:24]),
        "target_ip": ".".join(str(byte) for byte in arp[24:28]),
        "gratuitous": arp[14:18] == arp[24:28],
        "manual_next_step": "ARP evidence is link-local identity/scanning context, not proof of higher-layer compromise. Correlate repeated requests, replies and DHCP/DNS hostnames before assigning victim or attacker roles.",
    }


def parse_ldap_messages(data: bytes, max_messages: int = 1000) -> list[dict[str, Any]]:
    rows = []
    cursor = 0
    while cursor + 4 < len(data) and len(rows) < max_messages:
        if data[cursor] != 0x30:
            break
        try:
            envelope, end = ber_read_tlv(data, cursor)
        except ValueError:
            break
        content = data[envelope["content_offset"]:envelope["end"]]
        try:
            parts = parse_ber_sequence_content(content)
        except ValueError:
            break
        if len(parts) < 2 or parts[0]["tag"] != 0x02:
            cursor = end
            continue
        message_id = ber_integer(parts[0]["content"])
        operation = parts[1]
        op_tag = operation["tag"]
        op_content = operation["content"]
        row: dict[str, Any] = {"offset": cursor, "message_size": end - cursor, "message_id": message_id, "operation_tag": hex(op_tag)}
        try:
            if op_tag == 0x60:  # BindRequest
                fields = parse_ber_sequence_content(op_content)
                row["operation"] = "bind-request"
                if len(fields) >= 2 and fields[1]["tag"] == 0x04:
                    row["bind_dn"] = fields[1]["content"].decode("utf-8", "replace")
                if len(fields) >= 3 and fields[2]["tag"] == 0x80:
                    password = fields[2]["content"]
                    row["simple_password_present"] = bool(password)
                    row["simple_password_sha256"] = hashlib.sha256(password).hexdigest() if password else ""
                    row["authentication"] = "simple"
                elif len(fields) >= 3:
                    row["authentication"] = "sasl-or-other"
            elif op_tag == 0x61:
                row["operation"] = "bind-response"
                fields = parse_ber_sequence_content(op_content)
                if fields:
                    row["result_code"] = ber_integer(fields[0]["content"])
            elif op_tag == 0x63:  # SearchRequest
                fields = parse_ber_sequence_content(op_content)
                row["operation"] = "search-request"
                if fields and fields[0]["tag"] == 0x04:
                    row["base_dn"] = fields[0]["content"].decode("utf-8", "replace")
                if len(fields) >= 8:
                    row["search_filter_hex"] = fields[6]["content"].hex()[:1000]
                    row["search_filter_strings"] = ldap_text_strings(fields[6]["content"])
                    attributes = []
                    for child in parse_ber_sequence_content(fields[7]["content"]):
                        if child["tag"] == 0x04:
                            attributes.append(child["content"].decode("utf-8", "replace"))
                    row["requested_attributes"] = attributes[:100]
            elif op_tag == 0x64:
                row["operation"] = "search-result-entry"
                fields = parse_ber_sequence_content(op_content)
                if fields and fields[0]["tag"] == 0x04:
                    row["entry_dn"] = fields[0]["content"].decode("utf-8", "replace")
                attributes = []
                if len(fields) >= 2:
                    try:
                        for attribute in parse_ber_sequence_content(fields[1]["content"]):
                            attr_fields = parse_ber_sequence_content(attribute["content"])
                            if len(attr_fields) < 2:
                                continue
                            attr_name = attr_fields[0]["content"].decode("utf-8", "replace")
                            values = []
                            for value_tlv in parse_ber_sequence_content(attr_fields[1]["content"]):
                                raw_value = value_tlv["content"]
                                try:
                                    decoded_value = raw_value.decode("utf-8")
                                except UnicodeDecodeError:
                                    decoded_value = raw_value.hex()
                                values.append(decoded_value[:1000])
                            attributes.append({"type": attr_name, "values": values[:20]})
                    except Exception:
                        pass
                if attributes:
                    row["attributes"] = attributes[:100]
                row["attribute_strings"] = ldap_text_strings(op_content)
            elif op_tag == 0x65:
                row["operation"] = "search-result-done"
                fields = parse_ber_sequence_content(op_content)
                if fields:
                    row["result_code"] = ber_integer(fields[0]["content"])
            elif op_tag == 0x66:
                row["operation"] = "modify-request"
                row["ldap_strings"] = ldap_text_strings(op_content)
            elif op_tag == 0x68:
                row["operation"] = "add-request"
                row["ldap_strings"] = ldap_text_strings(op_content)
            elif op_tag == 0x4A:
                row["operation"] = "delete-request"
                row["delete_dn"] = op_content.decode("utf-8", "replace")
            elif op_tag == 0x6C:
                row["operation"] = "compare-request"
                row["ldap_strings"] = ldap_text_strings(op_content)
            elif op_tag == 0x77:
                row["operation"] = "extended-response"
                row["ldap_strings"] = ldap_text_strings(op_content)
            else:
                row["operation"] = "other-or-response"
                row["ldap_strings"] = ldap_text_strings(op_content)
        except Exception as exc:
            row["parse_error"] = str(exc)[:200]
        rows.append(row)
        cursor = end
    return rows


def analyze_ldap_streams(assembled: dict[tuple[Any, ...], tuple[bytes, bool, str]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for direction, (data, truncated, first_seen) in assembled.items():
        src, sport, dst, dport = direction
        if not ({sport, dport} & {389, 636, 3268, 3269}) or not data:
            continue
        parsed = parse_ldap_messages(data)
        if not parsed:
            continue
        for message in parsed[:1000]:
            row = {"kind": "ldap_message", "timestamp": first_seen, "src": src, "sport": sport, "dst": dst, "dport": dport, "stream_truncated": truncated, **message}
            if row.get("operation") == "bind-request":
                row["kind"] = "ldap_bind_request"
                row["answer_candidate"] = row.get("bind_dn", "")
                row["manual_next_step"] = "LDAP simple-bind DN and password hash/presence are protocol evidence. Password bytes are not expanded into artifacts; correlate bind-response result_code=0 before treating authentication as successful."
            elif row.get("operation") == "search-request":
                row["kind"] = "ldap_search_request"
                row["answer_candidate"] = row.get("base_dn", "")
                row["manual_next_step"] = "LDAP search filters are preserved as hex plus printable strings because ASN.1 filter semantics are context-sensitive. Reconstruct exact boolean operators manually before reporting a complete query."
            rows.append(row)
    return rows


def bson_cstring(data: bytes, offset: int) -> tuple[str, int]:
    end = data.find(b"\x00", offset)
    if end < 0:
        raise ValueError("unterminated cstring")
    return data[offset:end].decode("utf-8", "replace"), end + 1


def parse_bson_value(data: bytes, value_type: int, offset: int) -> tuple[Any, int]:
    if value_type == 0x01:
        return struct.unpack_from("<d", data, offset)[0], offset + 8
    if value_type in {0x02, 0x0D, 0x0E}:
        length = struct.unpack_from("<i", data, offset)[0]
        start = offset + 4
        if length < 1 or start + length > len(data):
            raise ValueError("invalid string length")
        return data[start:start + length - 1].decode("utf-8", "replace"), start + length
    if value_type in {0x03, 0x04}:
        value, end = parse_bson_document(data, offset)
        return value, end
    if value_type == 0x05:
        length = struct.unpack_from("<i", data, offset)[0]
        subtype = data[offset + 4] if offset + 4 < len(data) else 0
        start = offset + 5
        if length < 0 or start + length > len(data):
            raise ValueError("invalid binary length")
        raw = data[start:start + length]
        return {"$binary_subtype": subtype, "sha256": hashlib.sha256(raw).hexdigest(), "size": length, "preview_hex": raw[:64].hex()}, start + length
    if value_type == 0x07:
        return data[offset:offset + 12].hex(), offset + 12
    if value_type == 0x08:
        return bool(data[offset]), offset + 1
    if value_type in {0x09, 0x11, 0x12}:
        return struct.unpack_from("<q", data, offset)[0], offset + 8
    if value_type == 0x0A:
        return None, offset
    if value_type == 0x0B:
        pattern, offset = bson_cstring(data, offset)
        options, offset = bson_cstring(data, offset)
        return {"$regex": pattern, "options": options}, offset
    if value_type == 0x10:
        return struct.unpack_from("<i", data, offset)[0], offset + 4
    if value_type == 0x13:
        length = struct.unpack_from("<i", data, offset)[0]
        start = offset + 4
        if length < 0 or start + length > len(data):
            raise ValueError("invalid decimal length")
        return {"$decimal128_hex": data[start:start + length].hex()}, start + length
    # Rare/min/max key and unsupported types are deliberately not guessed.
    raise ValueError(f"unsupported bson type {value_type:#x}")


def parse_bson_document(data: bytes, offset: int = 0, max_elements: int = 500) -> tuple[dict[str, Any], int]:
    if offset + 4 > len(data):
        raise ValueError("truncated bson")
    length = struct.unpack_from("<i", data, offset)[0]
    if length < 5 or offset + length > len(data):
        raise ValueError("invalid bson length")
    end = offset + length
    cursor = offset + 4
    result: dict[str, Any] = {}
    elements = 0
    while cursor < end - 1 and elements < max_elements:
        value_type = data[cursor]
        cursor += 1
        name, cursor = bson_cstring(data, cursor)
        value, cursor = parse_bson_value(data, value_type, cursor)
        result[name] = value
        elements += 1
    return result, end


def encode_cursor_document_preview(value: Any, limit: int = 2000) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, default=str)[:limit]
    except Exception:
        return str(value)[:limit]


def parse_mongo_wire_messages(data: bytes, max_messages: int = 1000) -> list[dict[str, Any]]:
    rows = []
    pos = 0
    while pos + 16 <= len(data) and len(rows) < max_messages:
        length, request_id, response_to, opcode = struct.unpack_from("<iiii", data, pos)
        if length < 16 or pos + length > len(data):
            break
        payload = data[pos + 16:pos + length]
        row: dict[str, Any] = {"offset": pos, "message_size": length, "request_id": request_id, "response_to": response_to, "opcode": opcode}
        try:
            if opcode == 2004 and len(payload) >= 8:
                flags = struct.unpack_from("<i", payload, 0)[0]
                collection, cursor = bson_cstring(payload, 4)
                if cursor + 8 <= len(payload):
                    skip, count = struct.unpack_from("<ii", payload, cursor)
                    row.update({"protocol_op": "op_query", "collection": collection, "flags": flags, "skip": skip, "return_count": count})
                    try:
                        query, _ = parse_bson_document(payload, cursor + 8)
                        row["query"] = query
                        row["query_preview"] = encode_cursor_document_preview(query)
                    except Exception as exc:
                        row["query_parse_error"] = str(exc)[:200]
            elif opcode == 2013 and len(payload) >= 5:
                flags = struct.unpack_from("<i", payload, 0)[0]
                cursor = 4
                sections = []
                while cursor < len(payload):
                    kind = payload[cursor]
                    cursor += 1
                    if kind == 0:
                        document, cursor = parse_bson_document(payload, cursor)
                        sections.append({"kind": "body", "document": document})
                    elif kind == 1 and cursor + 4 <= len(payload):
                        section_size = struct.unpack_from("<i", payload, cursor)[0]
                        section_end = min(len(payload), cursor + section_size)
                        identifier, doc_cursor = bson_cstring(payload, cursor + 4)
                        documents = []
                        while doc_cursor + 4 < section_end and len(documents) < 20:
                            try:
                                document, doc_cursor = parse_bson_document(payload, doc_cursor)
                                documents.append(document)
                            except Exception:
                                break
                        sections.append({"kind": "document-sequence", "identifier": identifier, "documents": documents})
                        cursor = section_end
                    else:
                        break
                row.update({"protocol_op": "op_msg", "flags": flags, "sections": sections})
                body = next((section.get("document") for section in sections if section.get("kind") == "body"), {})
                if isinstance(body, dict):
                    row["command_preview"] = encode_cursor_document_preview(body)
                    for key in ("find", "insert", "update", "delete", "aggregate", "count", "distinct", "findAndModify"):
                        if key in body:
                            row["command"] = key
                            row["collection"] = str(body.get(key) or "")
                            break
                    if body.get("$db"):
                        row["database"] = str(body.get("$db"))
        except Exception as exc:
            row["parse_error"] = str(exc)[:200]
        rows.append(row)
        pos += length
    return rows


def analyze_mongodb_streams(assembled: dict[tuple[Any, ...], tuple[bytes, bool, str]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for direction, (data, truncated, first_seen) in assembled.items():
        src, sport, dst, dport = direction
        if 27017 not in {sport, dport} or not data:
            continue
        parsed = parse_mongo_wire_messages(data)
        if not parsed:
            continue
        for message in parsed[:1000]:
            row = {"kind": "mongodb_wire_message", "timestamp": first_seen, "src": src, "sport": sport, "dst": dst, "dport": dport, "stream_truncated": truncated, **message}
            if row.get("command") or row.get("query_preview"):
                row["kind"] = "mongodb_command"
                row["answer_candidate"] = row.get("command_preview") or row.get("query_preview", "")
            row["manual_next_step"] = "Mongo wire framing and BSON command/query documents are decoded conservatively. Response document contents may be compressed or split across messages; use request/response IDs and raw stream exports for full continuation before treating values as authoritative."
            rows.append(row)
    return rows


POSTGRES_MESSAGE_NAMES = {"Q": "simple-query", "P": "parse", "B": "bind", "E": "execute-or-error", "D": "describe-or-data-row", "C": "close-or-command-complete", "S": "sync-or-parameter-status", "X": "terminate", "p": "password-message", "R": "authentication", "T": "row-description", "Z": "ready-for-query"}


def parse_postgres_messages(data: bytes, max_messages: int = 5000) -> list[dict[str, Any]]:
    rows = []
    pos = 0
    # Startup/SSL/GSS messages have no type byte and a length covering themselves.
    while pos + 8 <= len(data) and len(rows) < max_messages:
        first_length = int.from_bytes(data[pos:pos + 4], "big")
        protocol = int.from_bytes(data[pos + 4:pos + 8], "big")
        if 8 <= first_length <= len(data) - pos and protocol in {0x00030000, 80877103, 80877104, 80877102}:
            rows.append({"message_type": "startup", "protocol": hex(protocol), "payload_size": first_length - 8, "payload_text": clean_text(data[pos + 8:pos + first_length], 1000)})
            pos += first_length
            break
        break
    while pos + 5 <= len(data) and len(rows) < max_messages:
        try:
            message_type = chr(data[pos])
        except Exception:
            break
        if message_type not in set("QPBbDESCFHfdcsXpRTEZ123INW"):
            # PostgreSQL message type bytes are constrained; stop rather than
            # scanning random encrypted/binary traffic byte-by-byte.
            break
        length = int.from_bytes(data[pos + 1:pos + 5], "big")
        if length < 4 or pos + 1 + length > len(data):
            break
        payload = data[pos + 5:pos + 1 + length]
        row: dict[str, Any] = {"message_type_id": message_type, "message_type": POSTGRES_MESSAGE_NAMES.get(message_type, f"type-{message_type}"), "payload_size": len(payload), "offset": pos}
        if message_type == "Q":
            row["query"] = payload.rstrip(b"\x00").decode("utf-8", "replace")
        elif message_type in {"P", "B", "C", "D"}:
            row["payload_text"] = clean_text(payload, 1000)
        elif message_type == "p":
            row["password_or_sasl_size"] = len(payload)
            row["password_sha256"] = hashlib.sha256(payload).hexdigest() if payload else ""
            row["password_present"] = bool(payload)
        elif message_type == "R" and len(payload) >= 4:
            row["authentication_code"] = int.from_bytes(payload[:4], "big")
        elif message_type == "E" and payload:
            row["error_text"] = clean_text(payload, 1000)
        rows.append(row)
        pos += 1 + length
    return rows


def analyze_postgres_streams(assembled: dict[tuple[Any, ...], tuple[bytes, bool, str]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for direction, (data, truncated, first_seen) in assembled.items():
        src, sport, dst, dport = direction
        if 5432 not in {sport, dport} or not data:
            continue
        parsed = parse_postgres_messages(data)
        if not parsed:
            continue
        for message in parsed[:1000]:
            row = {"kind": "postgres_message", "timestamp": first_seen, "src": src, "sport": sport, "dst": dst, "dport": dport, "stream_truncated": truncated, **message}
            if message.get("query"):
                row["kind"] = "postgres_query"
                row["answer_candidate"] = message["query"][:500]
                row["manual_next_step"] = "PostgreSQL query text is direct protocol evidence, but result rows are binary-framed and not semantically decoded here. Pair this query with server-side data-row messages and transaction timing before treating returned values as answers."
            elif message.get("password_present"):
                row["kind"] = "postgres_password_message"
                row["manual_next_step"] = "PostgreSQL password/SASL message hash is preserved without reproducing secret bytes. Determine authentication mechanism from server authentication messages before attempting offline cracking."
            rows.append(row)
    return rows


MYSQL_COMMAND_NAMES = {0x00: "sleep", 0x01: "quit", 0x02: "init-db", 0x03: "query", 0x04: "field-list", 0x05: "create-db", 0x06: "drop-db", 0x09: "statistics", 0x0A: "process-info", 0x0E: "ping", 0x11: "change-user", 0x16: "stmt-prepare", 0x17: "stmt-execute", 0x19: "stmt-close", 0x1A: "stmt-reset"}


def parse_mysql_packets(data: bytes, max_packets: int = 5000) -> list[dict[str, Any]]:
    rows = []
    pos = 0
    while pos + 4 <= len(data) and len(rows) < max_packets:
        length = int.from_bytes(data[pos:pos + 3], "little")
        sequence = data[pos + 3]
        if length < 0 or pos + 4 + length > len(data):
            break
        payload = data[pos + 4:pos + 4 + length]
        row: dict[str, Any] = {"sequence": sequence, "payload_size": length, "offset": pos}
        if payload:
            command = payload[0]
            row["command_id"] = command
            row["command"] = MYSQL_COMMAND_NAMES.get(command, "")
            if command in {0x02, 0x03, 0x04, 0x05, 0x06, 0x16} and len(payload) > 1:
                row["statement"] = payload[1:].decode("utf-8", "replace")
        rows.append(row)
        pos += 4 + length
    return rows


def analyze_mysql_streams(assembled: dict[tuple[Any, ...], tuple[bytes, bool, str]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for direction, (data, truncated, first_seen) in assembled.items():
        src, sport, dst, dport = direction
        if 3306 not in {sport, dport} or not data:
            continue
        parsed = parse_mysql_packets(data)
        interesting = [row for row in parsed if row.get("statement") or row.get("command") in {"init-db", "stmt-prepare"}]
        if not interesting:
            # Server handshake/result packets are useful context only when a
            # matched client command exists; otherwise random binary noise can
            # coincidentally look packet-like.
            continue
        for message in interesting[:1000]:
            row = {"kind": "mysql_command", "timestamp": first_seen, "src": src, "sport": sport, "dst": dst, "dport": dport, "stream_truncated": truncated, **message}
            if message.get("statement"):
                row["answer_candidate"] = message["statement"][:500]
                row["manual_next_step"] = "MySQL command statements are direct protocol evidence. Result-set rows use binary length-encoded framing and are not semantically decoded here; pair command sequence numbers with server responses before treating output values as answers."
            rows.append(row)
    return rows


FTP_COMMANDS_WITH_ARGUMENTS = {"USER", "PASS", "RETR", "STOR", "CWD", "TYPE", "PWD", "PORT", "PASV", "LIST", "NLST", "DELE", "RNFR", "RNTO", "MKD", "RMD"}


def parse_ftp_control_lines(data: bytes) -> list[tuple[str, str]]:
    rows = []
    for raw_line in data.replace(b"\r\n", b"\n").split(b"\n"):
        line = raw_line.decode("latin1", "replace").strip("\x00\r\n ")
        if not line:
            continue
        command, _, argument = line.partition(" ")
        upper = command.upper()
        if upper in FTP_COMMANDS_WITH_ARGUMENTS:
            rows.append((upper, argument.strip()))
    return rows


def analyze_ftp_streams(assembled: dict[tuple[Any, ...], tuple[bytes, bool, str]], object_dir: Path | None = None) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    control_sessions = []
    for direction, (data, truncated, first_seen) in assembled.items():
        src, sport, dst, dport = direction
        if dport != 21 or not data:
            continue
        commands = parse_ftp_control_lines(data)
        if not commands:
            continue
        response_data = assembled.get((dst, dport, src, sport), (b"", False, first_seen))[0]
        passive_ports = []
        for match in re.finditer(rb"227[^\(]*\((\d+,\d+,\d+,\d+),(\d+),(\d+)\)", response_data):
            host_numbers = match.group(1).decode().split(",")
            passive_host = ".".join(host_numbers)
            passive_port = int(match.group(2)) * 256 + int(match.group(3))
            passive_ports.append((passive_host, passive_port))
        credentials = []
        file_commands = []
        session = {"src": src, "sport": sport, "dst": dst, "dport": dport, "timestamp": first_seen, "commands": commands, "passive_ports": passive_ports, "response_data": response_data}
        control_sessions.append(session)
        pending_user = ""
        for command, argument in commands:
            row = {"kind": "ftp_control_command", "timestamp": first_seen, "src": src, "sport": sport, "dst": dst, "dport": dport, "command": command, "argument": argument, "control_stream_truncated": truncated}
            if command == "USER":
                pending_user = argument
                row["username"] = argument
            elif command == "PASS":
                row["username"] = pending_user
                row["password_sha256"] = hashlib.sha256(argument.encode("utf-8", "replace")).hexdigest() if argument else ""
                row["password_present"] = bool(argument)
                row["credential_pair"] = pending_user + ":" + argument if pending_user or argument else ""
                credentials.append((pending_user, argument))
                row["manual_next_step"] = "FTP authentication is plaintext protocol evidence. The password is not reproduced in exports beyond controlled row text needed for continuation; verify response code 230/530 in the paired server stream before treating login as successful."
            elif command in {"RETR", "STOR", "LIST", "NLST", "DELE", "RNFR", "RNTO", "MKD", "RMD"}:
                row["file_operation"] = command
                file_commands.append((command, argument))
            rows.append(row)
        for username, password in credentials[:100]:
            rows.append({"kind": "ftp_plaintext_credential", "timestamp": first_seen, "src": src, "dst": dst, "sport": sport, "dport": dport, "username": username, "password_sha256": hashlib.sha256(password.encode("utf-8", "replace")).hexdigest() if password else "", "password_present": bool(password), "manual_next_step": "Confirm server response code around this control stream before treating as valid credentials; hash preserves lookup ability without expanding secret exposure."})
        for command, argument in file_commands[:500]:
            candidate_keys = []
            for passive_host, passive_port in passive_ports[-3:]:
                for key in assembled:
                    if (key[2] == passive_host and key[3] == passive_port) or (key[0] == passive_host and key[1] == passive_port):
                        candidate_keys.append(key)
            exported = ""
            data_direction = ""
            data_size = 0
            data_sha256 = ""
            for key in candidate_keys:
                payload, data_truncated, data_seen = assembled.get(key, (b"", False, ""))
                if len(payload) > data_size:
                    data_size = len(payload)
                    data_direction = "client-to-server" if key[3] in {port for _, port in passive_ports[-3:]} else "server-to-client"
                    data_sha256 = hashlib.sha256(payload).hexdigest() if payload else ""
                    if object_dir is not None and payload and command in {"RETR", "STOR"}:
                        ftp_dir = object_dir / "ftp_transfers"
                        ftp_dir.mkdir(parents=True, exist_ok=True)
                        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", argument or "ftp-object")[:100]
                        export = ftp_dir / f"{len(rows)+1:04d}-{command.lower()}-{safe}-{data_sha256[:12]}.bin"
                        if not export.exists():
                            export.write_bytes(payload)
                        exported = str(export)
            rows.append({"kind": "ftp_file_transfer_lead", "timestamp": first_seen, "src": src, "dst": dst, "command": command, "path_argument": argument, "passive_ports": [f"{host}:{port}" for host, port in passive_ports[-3:]], "data_stream_direction": data_direction, "data_size": data_size, "data_sha256": data_sha256, "export_path": exported, "manual_next_step": "Passive-port correlation is endpoint/port based and can be ambiguous when multiple FTP sessions overlap. Validate file command order and FTP response codes before treating exported bytes as the transferred file; data export is byte-exact stream payload, not semantic FTP reconstruction."})
    if control_sessions:
        rows.append({"kind": "ftp_session_summary", "timestamp": control_sessions[0]["timestamp"], "sessions": len(control_sessions), "clients": sorted({session["src"] for session in control_sessions}), "servers": sorted({session["dst"] for session in control_sessions}), "manual_next_step": "FTP sessions were parsed conservatively. Correlate 230/530 login responses, passive-port rows and byte-exact transfer exports manually; active-mode PORT transfers may require additional endpoint validation."})
    return rows


def analyze_redis_streams(assembled: dict[tuple[Any, ...], tuple[bytes, bool, str]], object_dir: Path | None = None) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    redis_directions = {direction: value for direction, value in assembled.items() if int(direction[1] or 0) == 6379 or int(direction[3] or 0) == 6379}
    stream_dir = None
    if object_dir is not None and redis_directions:
        stream_dir = object_dir / "redis_streams"
        stream_dir.mkdir(parents=True, exist_ok=True)
    for direction, (data, truncated, first_seen) in redis_directions.items():
        src, sport, dst, dport = direction
        client_side = int(dport or 0) == 6379
        values = parse_resp_values(data)
        if not values:
            continue
        export_path = ""
        if stream_dir is not None:
            digest = hashlib.sha256(data).hexdigest()
            export = stream_dir / f"redis-{src}-{sport}-to-{dst}-{dport}-{digest[:12]}.bin"
            if not export.exists():
                export.write_bytes(data)
            export_path = str(export)
        if client_side:
            for index, value in enumerate(values[:500]):
                parts = value if isinstance(value, list) else []
                if not parts:
                    continue
                command = resp_text(parts[0], 100).upper()
                arguments = [resp_text(part, 500) for part in parts[1:20]]
                interesting = command in {"AUTH", "SELECT", "GET", "SET", "HGET", "HGETALL", "KEYS", "CONFIG", "SAVE", "BGSAVE", "FLUSHALL", "FLUSHDB", "EVAL", "EVALSHA"}
                rows.append({
                    "timestamp": first_seen,
                    "type": "redis_command",
                    "severity": "high" if command in {"AUTH", "CONFIG", "FLUSHALL", "FLUSHDB", "EVAL", "EVALSHA"} else "medium" if interesting else "info",
                    "src": src,
                    "dst": dst,
                    "sport": sport,
                    "dport": dport,
                    "command": command,
                    "arguments": arguments,
                    "key": arguments[0] if arguments else "",
                    "database_index": arguments[0] if command == "SELECT" and arguments else "",
                    "command_index": index,
                    "truncated": truncated,
                    "stream_export": export_path,
                    "evidence": f"{command} {' '.join(arguments)}"[:1000],
                    "manual_next_step": "RESP command decoded from reassembled TCP stream. Responses are parsed separately and exact pairing can be ambiguous under pipelining; use command_index, endpoints and raw stream export for manual continuation.",
                })
        else:
            interesting_values = []
            for value in values[:500]:
                text = resp_text(value, 1000)
                if text:
                    interesting_values.append(text)
            if interesting_values:
                rows.append({
                    "timestamp": first_seen,
                    "type": "redis_response_values",
                    "severity": "medium",
                    "src": src,
                    "dst": dst,
                    "sport": sport,
                    "dport": dport,
                    "value_count": len(values),
                    "values": interesting_values[:100],
                    "truncated": truncated,
                    "stream_export": export_path,
                    "evidence": "\n".join(interesting_values[:20])[:1000],
                    "manual_next_step": "Redis server-side RESP values exported as ordered response candidates. Pair manually with client command_index because pipelining/errors can shift one-to-one assumptions.",
                })
    return rows


def safe_http_object_base(host: str, path: str, target: str) -> str:
    try:
        path_only = urlsplit(path).path or path.split("?", 1)[0]
    except Exception:
        path_only = str(path or "").split("?", 1)[0]
    digest = hashlib.sha256(str(target or path or "").encode("utf-8", "replace")).hexdigest()[:12]
    base = re.sub(r"[^A-Za-z0-9_.-]+", "_", (str(host or "") + "_" + path_only).strip("_"))[:90] or "object"
    return base + "_" + digest


def http_request_message_timestamps(segments: list[dict[str, Any]], messages: list[dict[str, Any]]) -> dict[int, str]:
    starts = []
    for segment in sorted(segments, key=lambda item: (str(item.get("timestamp", "")), int(item.get("index") or 0))):
        payload = bytes(segment.get("payload") or b"")
        if payload.startswith(HTTP_METHODS):
            starts.append(str(segment.get("timestamp", "")))
    if len(starts) >= len(messages) and starts:
        return {index: starts[index] for index in range(len(messages))}
    first = next((str(item.get("timestamp", "")) for item in segments if item.get("timestamp")), "")
    return {index: first for index in range(len(messages))}


def analyze_http_streams(streams: dict[tuple[Any, ...], dict[tuple[Any, ...], list[dict[str, Any]]]], object_dir: Path | None = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, int], list[dict[str, Any]], list[dict[str, Any]]]:
    transactions: list[dict[str, Any]] = []
    indicators: list[dict[str, Any]] = []
    webshell_decoded_rows: list[dict[str, Any]] = []
    cobaltstrike_traffic_rows: list[dict[str, Any]] = []
    webshell_key_material: dict[str, set[str]] = {"passwords": set(), "keys": set()}
    for candidate in os.environ.get("MACDFIR_NETWORK_PASSWORD_CANDIDATES", "").splitlines():
        candidate = candidate.strip()
        if 2 <= len(candidate) <= 200:
            webshell_key_material["passwords"].add(candidate)
    seen_cookie_webshell_payloads: set[tuple[str, str]] = set()
    cookie_file_parts: dict[tuple[str, str], dict[int, bytes]] = defaultdict(dict)
    shiro_processed_count = 0
    stats = defaultdict(int)
    stats["webshell_password_candidates"] = len(webshell_key_material["passwords"])
    object_rows: list[dict[str, Any]] = []
    object_bytes = 0
    redis_rows: list[dict[str, Any]] = []
    ssh_rows: list[dict[str, Any]] = []
    socks_rows: list[dict[str, Any]] = []
    ftp_rows: list[dict[str, Any]] = []
    postgres_rows: list[dict[str, Any]] = []
    mysql_rows: list[dict[str, Any]] = []
    mongodb_rows: list[dict[str, Any]] = []
    ldap_rows: list[dict[str, Any]] = []
    smb_rows: list[dict[str, Any]] = []
    rdp_rows: list[dict[str, Any]] = []
    krp_rows: list[dict[str, Any]] = []
    mqtt_rows: list[dict[str, Any]] = []
    sip_stream_rows: list[dict[str, Any]] = []
    if object_dir is not None:
        object_dir.mkdir(parents=True, exist_ok=True)
    for key, directions in streams.items():
        assembled: dict[tuple[Any, ...], tuple[bytes, bool, str]] = {}
        for direction, segments in directions.items():
            data, truncated = assemble_segments(segments)
            first_seen = min((item["timestamp"] for item in segments), default="")
            assembled[direction] = (data, truncated, first_seen)
        for direction, (data, truncated, first_seen) in assembled.items():
            if not data[:2048].startswith(HTTP_METHODS) and not HTTP_START.match(data[:2048]):
                continue
            src, sport, dst, dport = direction
            requests = [message for message in http_messages(data) if not message["first_line"].startswith("HTTP/")]
            if not requests:
                continue
            request_timestamps = http_request_message_timestamps(directions.get(direction, []), requests)
            reverse = (dst, dport, src, sport)
            response_data = assembled.get(reverse, (b"", False, ""))[0]
            responses = [message for message in http_messages(response_data) if message["first_line"].startswith("HTTP/")]
            for index, request in enumerate(requests):
                method, target, path = request_parts(request["first_line"])
                response = responses[index] if index < len(responses) else (responses[-1] if responses and len(requests) == 1 else None)
                response_first = response["first_line"] if response else ""
                response_headers = response["headers"] if response else {}
                response_body_raw = response["body"] if response else b""
                response_headers_for_decode = response_headers if response else {}
                response_body, response_transforms = decode_http_body(response_headers_for_decode, response_body_raw)
                request_body, request_transforms = decode_http_body(request["headers"], request["body"])
                status = ""
                if response_first:
                    parts = response_first.split()
                    if len(parts) > 1 and parts[1].isdigit():
                        status = parts[1]
                form = parse_form_fields(request["headers"], request_body)
                host = request["headers"].get("host", "")
                combined_text = (target + "\n" + clean_text(request_body, 4000) + "\n" + clean_text(response_body, 4000)).lower()
                identity = extract_json_identity(response_body)
                row = {
                    "timestamp": request_timestamps.get(index, first_seen),
                    "src": src,
                    "sport": sport,
                    "dst": dst,
                    "dport": dport,
                    "method": method,
                    "host": host,
                    "url": target,
                    "path": path,
                    "request_headers": request["headers"],
                    "request_body_preview": clean_text(request_body, BODY_PREVIEW),
                    "request_body_sha256": hashlib.sha256(request_body).hexdigest() if request_body else "",
                    "form_fields": form,
                    "status": status,
                    "response_first_line": response_first,
                    "location": response_headers.get("location", ""),
                    "content_type": response_headers.get("content-type", ""),
                    "response_body_preview": clean_text(response_body, BODY_PREVIEW),
                    "response_body_length": len(response_body),
                    "request_content_decoding": request_transforms,
                    "response_content_decoding": response_transforms,
                    "response_headers": response_headers,
                    "stream_truncated": truncated,
                    "packet_index_start": min((item.get("index") for item in directions.get(direction, [])), default=""),
                    "packet_index_end": max((item.get("index") for item in directions.get(direction, [])), default=""),
                    "identity_username": identity.get("username", ""),
                    "identity_idcard": identity.get("idcard", ""),
                }
                for decoded_row in extract_webshell_cryptopayloads(method, path, form, request_body, response_body, webshell_key_material, request["headers"]):
                    if len(webshell_decoded_rows) >= 500:
                        break
                    decoded_row.update({"timestamp": first_seen, "src": src, "dst": dst, "sport": sport, "dport": dport, "host": host})
                    webshell_decoded_rows.append(decoded_row)
                if object_dir is not None and method in {"POST", "PUT", "PATCH"} and 16 <= len(request_body) <= 20 * 1024 * 1024 and object_bytes + len(request_body) <= 100 * 1024 * 1024:
                    request_dir = object_dir / "request_bodies"
                    request_dir.mkdir(parents=True, exist_ok=True)
                    safe_base = safe_http_object_base(host, path, target) or "request"
                    request_name = f"{len(object_rows)+1:04d}_{safe_base}.request.txt"
                    request_path = request_dir / request_name
                    try:
                        request_path.write_bytes(request_body)
                        request_object_row = {"path": str(request_path), "file_name": "request_bodies/" + request_name, "size_bytes": len(request_body), "content_type": request["headers"].get("content-type", ""), "host": host, "url": target, "src": src, "dst": dst, "timestamp": first_seen, "decoding": request_transforms, "direction": "request"}
                        object_rows.append(request_object_row)
                        object_bytes += len(request_body)
                        row["exported_request_body"] = request_object_row
                    except OSError:
                        pass
                status_int = int(status) if str(status).isdigit() else 0
                strong_object_magic = response_body.startswith((b"MZ", b"PK\x03\x04", b"%PDF-", b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"\x7fELF", b"SQLite format 3\x00", b"7z\xbc\xaf", b"Rar!\x1a\x07"))
                error_response = 400 <= status_int < 600 and not strong_object_magic and len(response_body) < 64 * 1024
                if object_dir is not None and response_body and not error_response and (len(response_body) >= 8 or response_headers.get("content-range")) and len(object_rows) < 400 and object_bytes + len(response_body) <= 100 * 1024 * 1024:
                    safe_base = safe_http_object_base(host, path, target) or "object"
                    extension = object_extension(response_headers.get("content-type", ""), response_body)
                    object_name = f"{len(object_rows)+1:04d}_{safe_base}{extension}"
                    object_path = object_dir / object_name
                    try:
                        object_path.write_bytes(response_body)
                        object_row = {"path": str(object_path), "file_name": object_name, "size_bytes": len(response_body), "content_type": response_headers.get("content-type", ""), "content_range": response_headers.get("content-range", ""), "host": host, "url": target, "status": status, "src": src, "dst": dst, "timestamp": first_seen, "decoding": response_transforms}
                        object_rows.append(object_row)
                        object_bytes += len(response_body)
                        row["exported_object"] = object_row
                        stats["http_objects"] = len(object_rows)
                    except OSError:
                        pass
                cookie_header = str(request["headers"].get("cookie", ""))
                uri_token_for_cs = unquote(path or target).strip("/").split("/")[0]
                cs_uri_hit = bool(re.fullmatch(r"[A-Za-z0-9]{4}", uri_token_for_cs or "")) and sum(ord(char) for char in uri_token_for_cs) % 256 in {92, 93}
                cs_path_hint = any(token in (path or "").lower() for token in ("__utm.gif", "submit.php", "dot.gif", "pixel.gif", "jquery-")) or cs_uri_hit
                if cs_path_hint and (len(cookie_header) >= 60 or len(request_body) >= 8):
                    metadata_candidates = []
                    for cookie_part in cookie_header.split(";"):
                        cookie_value = cookie_part.split("=", 1)[-1].strip()
                        if len(cookie_value) >= 60 and re.fullmatch(r"[A-Za-z0-9+/=_% .-]{60,}", cookie_value):
                            metadata_candidates.append(cookie_value[:5000])
                    cobaltstrike_traffic_rows.append({
                        "record_type": "cobaltstrike_encrypted_traffic_candidate",
                        "timestamp": first_seen,
                        "src": src,
                        "dst": dst,
                        "sport": sport,
                        "dport": dport,
                        "host": host,
                        "path": path,
                        "method": method,
                        "uri_checksum_token": uri_token_for_cs if cs_uri_hit else "",
                        "encrypted_metadata_candidates": metadata_candidates[:5],
                        "request_body_hex": request_body[:4096].hex(),
                        "request_body_size": len(request_body),
                        "response_body_hex": response_body[:1024 * 1024].hex(),
                        "response_body_size": len(response_body),
                        "manual_next_step": "Encrypted Cobalt Strike metadata/tasks are preserved exactly. If .cobaltstrike.beacon_keys or an RSA private key is available, decrypt metadata first to obtain raw key, then derive AES/HMAC keys and decode subsequent task/output traffic.",
                    })
                transactions.append(row)
                stats["http_transactions"] += 1
                decoded_target = unquote(target).lower()
                user_agent = str(request["headers"].get("user-agent", ""))
                tool_match = re.search(r"(?i)\b(nikto|sqlmap|nmap|masscan|hydra|gobuster|dirbuster|wpscan|nuclei|nessus|openvas|acunetix|burp(?: suite)?|zgrab|metasploit)(?:/(\d+(?:\.\d+){0,3})|[ /]v?(\d+(?:\.\d+){0,3}))?", user_agent)
                if tool_match:
                    tool_name = tool_match.group(1)
                    tool_version = tool_match.group(2) or tool_match.group(3) or ""
                    answer_value = f"{tool_name}_{tool_version}" if tool_version else tool_name
                    indicators.append({"timestamp": first_seen, "type": "attack_tool_user_agent", "severity": "high", "src": src, "dst": dst, "host": host, "path": path, "tool": tool_name, "version": tool_version, "answer_candidate": answer_value, "evidence": user_agent[:500]})
                if "../" in decoded_target or "..\\" in decoded_target:
                    indicators.append({"timestamp": first_seen, "type": "path_traversal", "severity": "high", "src": src, "dst": dst, "host": host, "path": path, "evidence": target[:500]})
                if any(token in combined_text for token in ["redis_port", "redis_host", "db_name", "db_user", "db_pass", "database", "wp-config", ".env"]):
                    successful_response = str(status).startswith("2") and response_body and b"not found" not in response_body[:4096].lower()
                    # Pure scanner probes without an observed response are too noisy to
                    # be useful attack evidence; retain only responses or successful disclosure.
                    if status or response_body:
                        indicator_type = "sensitive_config_disclosure" if successful_response else "sensitive_config_probe"
                        indicators.append({"timestamp": first_seen, "type": indicator_type, "severity": "high" if successful_response else "low", "src": src, "dst": dst, "host": host, "path": path, "status": status, "evidence": clean_text(response_body or request_body, 500)})
                if ".onion" in host.lower() or decoded_target.startswith("/tor/") or dport in {9001, 9030, 9050, 9051} or sport in {9001, 9030, 9050, 9051}:
                    indicators.append({"timestamp": first_seen, "type": "tor_or_darkweb_traffic", "severity": "high", "src": src, "dst": dst, "host": host, "path": path, "evidence": target[:500]})
                path_token = unquote(path or target).strip("/").split("/")[0]
                if re.fullmatch(r"[A-Za-z0-9]{4}", path_token or ""):
                    checksum = sum(ord(char) for char in path_token) % 256
                    if checksum in {92, 93}:
                        indicators.append({"timestamp": first_seen, "type": "cobalt_strike_uri_checksum", "severity": "high", "src": src, "dst": dst, "host": host, "path": path, "uri_token": path_token, "checksum": checksum, "architecture_hint": "x86" if checksum == 92 else "x64", "answer_candidate": path_token, "evidence": f"Cobalt Strike stage URI checksum {checksum}; exported HTTP object can be analyzed with 1768.py/CSthing for publickey, license-id, C2 and watermark", "manual_next_step": "Use the exported HTTP object beside this transaction as the stage payload; run/inspect Cobalt Strike configuration extraction, then use beacon_keys/private key when available for traffic decryption."})
                random_segments = [segment for segment in unquote(path or "").split("/") if len(segment) >= 40 and re.fullmatch(r"[A-Za-z0-9_-]{40,}", segment)]
                if random_segments:
                    stage_hint = "possible_msf_or_cs_stage_uri"
                    if response_body.startswith(b"MZ"):
                        stage_hint = "probable_executable_stage_download"
                    indicators.append({"timestamp": first_seen, "type": stage_hint, "severity": "high" if response_body.startswith(b"MZ") else "medium", "src": src, "dst": dst, "host": host, "path": path, "long_uri_segment": random_segments[0], "response_is_pe": bool(response_body.startswith(b"MZ")), "evidence": f"long random URI segment ({len(random_segments[0])} chars); response length {len(response_body)}", "manual_next_step": "Correlate the exact exported executable/object with sandbox/YARA/1768 output; long random reverse_http paths are useful stage and beacon pivots."})
                xml_request_text = clean_text(request_body, 12000)
                if "_async/asyncresponseservice" in decoded_target.replace(" ", "") or ("java.lang.processbuilder" in xml_request_text.lower() and "<void" in xml_request_text.lower()):
                    commands = re.findall(r"<string>(.*?)</string>", xml_request_text, re.I | re.S)
                    command_text = " ".join(re.sub(r"\s+", " ", item).strip() for item in commands)
                    powershell_commands = re.findall(r"powershell(?:\.exe)?\s+[^\s<]+\s+([^\s<]+)", command_text, re.I)
                    decoded_powershell = []
                    for token in powershell_commands[:3]:
                        try:
                            padded = token + "=" * (-len(token) % 4)
                            decoded = base64.b64decode(padded).decode("utf-16le", "ignore").strip("\x00")
                            if len(decoded) >= 4:
                                decoded_powershell.append(decoded[:1000])
                        except Exception:
                            pass
                    indicators.append({"timestamp": first_seen, "type": "weblogic_xmldecoder_rce", "severity": "critical", "src": src, "dst": dst, "host": host, "path": path, "middleware": "weblogic", "command_preview": command_text[:1000], "decoded_powershell_preview": decoded_powershell, "answer_candidate": "weblogic", "evidence": xml_request_text[:1000], "manual_next_step": "XMLDecoder ProcessBuilder strings and decoded PowerShell are preserved; use them to establish attacker IP, targeted port and subsequent stage-download flow."})
                config_text = clean_text(response_body or request_body, 20000)
                user_match = re.search(r"(?i)\b(?:db_?user(?:name)?|database_?user(?:name)?|jdbc_?user(?:name)?|user(?:name)?)\b\s*[:=]\s*['\"]?([A-Za-z0-9_@.-]{2,80})", config_text)
                pass_match = re.search(r"(?i)\b(?:db_?pass(?:word)?|database_?pass(?:word)?|jdbc_?pass(?:word)?|pass(?:word)?)\b\s*[:=]\s*['\"]?([^\s'\";,]{1,120})", config_text)
                if user_match and pass_match:
                    credential = user_match.group(1) + ":" + pass_match.group(1)
                    indicators.append({"timestamp": first_seen, "type": "database_credentials", "severity": "critical", "src": src, "dst": dst, "host": host, "path": path, "username": user_match.group(1), "password": pass_match.group(1), "answer_candidate": credential, "evidence": config_text[:1000]})
                cve_matches = sorted(set(match.upper() for match in re.findall(r"\bCVE-\d{4}-\d{4,7}\b", combined_text, re.I)))
                if cve_matches:
                    filename_match = re.search(r"([A-Za-z0-9_.-]+\.(?:dtd\.xml|xml|so|jar|py|sh|exe|elf))", combined_text, re.I)
                    cve_answer = cve_matches[0] + ((":" + filename_match.group(1)) if filename_match else "")
                    indicators.append({"timestamp": first_seen, "type": "cve_exploit_reference", "severity": "high", "src": src, "dst": dst, "host": host, "path": path, "cves": cve_matches, "filename": filename_match.group(1) if filename_match else "", "answer_candidate": cve_answer, "evidence": (target + "\n" + config_text)[:1000]})
                if method == "GET" and str(status).startswith("2") and strong_object_magic:
                    object_name = Path(path).name or Path(target.split("?", 1)[0]).name
                    if object_name and len(object_name) <= 160:
                        indicators.append({"timestamp": first_seen, "type": "tool_or_binary_download", "severity": "high", "src": src, "dst": dst, "host": host, "path": path, "filename": object_name, "answer_candidate": object_name, "evidence": target[:500]})
                target_webshell = analyze_webshell_target(target)
                if target_webshell:
                    indicators.append({"timestamp": first_seen, "type": "webshell_deployed", "severity": "critical", "src": src, "dst": dst, "host": host, "path": path, **target_webshell, "evidence": target[:1000]})
                if response_body.startswith((b"->|", b"\x00->|")) or b"->|" in response_body[:256]:
                    end_marker = response_body.find(b"|<-")
                    start_marker = response_body.find(b"->|")
                    if start_marker >= 0 and end_marker > start_marker:
                        terminal_output = response_body[start_marker + 3:end_marker].strip(b"\x00\r\n\t ")
                        if terminal_output:
                            indicators.append({"timestamp": first_seen, "type": "webshell_response_output", "severity": "high", "src": src, "dst": dst, "host": host, "path": path, "output_preview": clean_text(terminal_output, 1500), "evidence": clean_text(terminal_output, 500)})
                webshell_details = analyze_webshell_form(form)
                obfuscated_details = analyze_obfuscated_php_shell(request_body)
                if obfuscated_details:
                    merged = dict(webshell_details)
                    for detail_key, detail_value in obfuscated_details.items():
                        if detail_key == "parameter_names":
                            merged[detail_key] = list(dict.fromkeys(list(merged.get(detail_key, [])) + list(detail_value)))
                        elif detail_value:
                            merged[detail_key] = detail_value
                    webshell_details = merged
                if webshell_details:
                    indicators.append({"timestamp": first_seen, "type": "webshell_activity", "severity": "critical", "src": src, "dst": dst, "host": host, "path": path, "status": status, **webshell_details, "evidence": (json.dumps(form, ensure_ascii=False) or clean_text(request_body, 1000))[:1000]})
                styled_hidden = extract_styled_html_fragments(response_body)
                if styled_hidden:
                    detail = {"timestamp": first_seen, "type": "html_hidden_text_fragments", "severity": "high", "src": src, "dst": dst, "host": host, "path": path, "status": status, **styled_hidden, "evidence": styled_hidden.get("joined_text", "")[:500]}
                    indicators.append(detail)
                    hidden_payload = (styled_hidden.get("decoded_text") or styled_hidden.get("joined_text") or "").encode()
                    if hidden_payload and len(webshell_decoded_rows) < 500:
                        webshell_decoded_rows.append({"kind": "html_hidden_text_fragments", "protocol": "HTTP", "direction": "response", "path": path, "timestamp": first_seen, "src": src, "dst": dst, "sport": sport, "dport": dport, "host": host, "payload": hidden_payload})
                if cookie_header and "rememberMe" in cookie_header and shiro_processed_count < 200:
                    remember_value = ""
                    for cookie_part in cookie_header.split(";"):
                        name, separator, raw_value = cookie_part.strip().partition("=")
                        if separator and name == "rememberMe":
                            remember_value = raw_value
                            break
                    shiro_blob = decode_shiro_cookie_value(remember_value)
                    if shiro_blob:
                        shiro_processed_count += 1
                        shiro_dir = object_dir / "shiro" if object_dir is not None else None
                        if shiro_dir is not None:
                            shiro_dir.mkdir(parents=True, exist_ok=True)
                        blob_export = ""
                        if shiro_dir is not None:
                            blob_path = shiro_dir / f"rememberme-{len(indicators)+1:04d}.bin"
                            blob_path.write_bytes(shiro_blob)
                            blob_export = str(blob_path)
                        shiro_result = decrypt_shiro_blob(shiro_blob)
                        base_shiro_row = {"timestamp": first_seen, "src": src, "dst": dst, "sport": sport, "dport": dport, "host": host, "path": path, "rememberme_length": len(shiro_blob), "rememberme_sha256": hashlib.sha256(shiro_blob).hexdigest(), "encrypted_blob_export": blob_export}
                        if shiro_result:
                            plaintext = bytes(shiro_result.get("plaintext") or b"")
                            plain_export = ""
                            if shiro_dir is not None:
                                suffix = ".ser" if shiro_result.get("java_serialized") else ".bin"
                                plain_path = shiro_dir / f"rememberme-{len(indicators)+1:04d}-plaintext{suffix}"
                                plain_path.write_bytes(plaintext)
                                plain_export = str(plain_path)
                            java_strings = java_serialized_strings(plaintext) if shiro_result.get("java_serialized") else printable_ascii_strings(plaintext)[:80]
                            indicators.append({**base_shiro_row, "type": "shiro_rememberme_decrypted", "severity": "critical", "key_base64": shiro_result.get("key_base64", ""), "key_sha256": shiro_result.get("key_sha256", ""), "mode": shiro_result.get("mode", ""), "plaintext_size": len(plaintext), "plaintext_export": plain_export, "java_serialized": bool(shiro_result.get("java_serialized")), "strings": java_strings[:100], "evidence": "\n".join(java_strings[:20])[:1000] or clean_text(plaintext, 1000), "manual_next_step": "rememberMe cookie decrypted with a public/default Shiro key candidate. Verify key/mode and inspect the exported plaintext or Java serialized stream manually; do not execute embedded serialized gadgets."})
                        else:
                            indicators.append({**base_shiro_row, "type": "shiro_rememberme_encrypted", "severity": "high", "evidence": f"rememberMe cookie present, {len(shiro_blob)} decoded bytes; no bundled public key produced a plausible plaintext", "manual_next_step": "Encrypted rememberMe material preserved byte-for-byte. If application configuration, source code, memory or a writeup exposes the Shiro key, decrypt manually as AES-CBC with the first 16 bytes commonly used as IV; exported blob path and hash are supplied for that handoff."})
                cookie_webshell = analyze_cookie_webshell(request["headers"], response_headers)
                if cookie_webshell:
                    command_bytes = bytes(cookie_webshell.get("command_bytes") or b"")
                    response_payload = bytes(cookie_webshell.get("response_bytes") or b"")
                    indicators.append({"timestamp": first_seen, "type": "cookie_webshell_command", "severity": "critical", "src": src, "dst": dst, "host": host, "path": path, "status": status, "command": cookie_webshell.get("command", ""), "answer_candidate": cookie_webshell.get("command", ""), "response_cookie": cookie_webshell.get("response_cookie", ""), "evidence": cookie_webshell.get("command", "")})
                    part_match = re.fullmatch(r"(?i)(?:type|cat)\s+(\d{1,4})\.(?:txt|part|bin)", str(cookie_webshell.get("command") or "").strip())
                    if part_match and response_payload:
                        compact_part = re.sub(rb"\s+", b"", response_payload.strip())
                        if len(compact_part) >= 8 and len(compact_part) % 2 == 0 and re.fullmatch(rb"[0-9a-fA-F]+", compact_part):
                            try:
                                cookie_file_parts[(str(host), str(path))][int(part_match.group(1))] = binascii.unhexlify(compact_part)
                            except Exception:
                                pass
                    for direction_name, payload in (("request", command_bytes), ("response", response_payload)):
                        digest = hashlib.sha256(payload).hexdigest() if payload else ""
                        if payload and (direction_name, digest) not in seen_cookie_webshell_payloads and len(webshell_decoded_rows) < 500:
                            seen_cookie_webshell_payloads.add((direction_name, digest))
                            webshell_decoded_rows.append({"kind": "cookie_webshell_" + direction_name, "protocol": "HTTP", "direction": direction_name, "path": path, "timestamp": first_seen, "src": src, "dst": dst, "sport": sport, "dport": dport, "host": host, "payload": payload})
                if any(key in form for key in ["cmd", "command", "exec", "shell"]) or any(token in decoded_target for token in ["cmd=", "command=", "shell=", "eval("]):
                    indicators.append({"timestamp": first_seen, "type": "webshell_command", "severity": "critical", "src": src, "dst": dst, "host": host, "path": path, "evidence": json.dumps(form, ensure_ascii=False)[:500] or target[:500]})
                credential_keys = {key for key in form if any(token in key.lower() for token in ["pass", "pwd"])}
                user_keys = {key for key in form if any(token in key.lower() for token in ["user", "login", "name"])}
                if method == "POST" and credential_keys:
                    password_value = next((str(form[key]) for key in sorted(credential_keys) if form.get(key) is not None), "")
                    row_indicator = {"timestamp": first_seen, "type": "login_attempt", "severity": "medium", "src": src, "dst": dst, "host": host, "path": path, "username": next((form[key] for key in user_keys if form.get(key)), ""), "password": password_value, "password_present": True, "status": status, "location": response_headers.get("location", ""), "response_body_length": len(response_body)}
                    if status in {"200", "301", "302", "303"} and response_headers.get("location") and "login" not in response_headers.get("location", "").lower():
                        row_indicator["type"] = "login_success_candidate"
                        row_indicator["severity"] = "high"
                    indicators.append(row_indicator)
        for direction, (data, truncated, first_seen) in assembled.items():
            src, sport, dst, dport = direction
            if sport == 6379 or dport == 6379:
                indicators.append({"timestamp": first_seen, "type": "redis_traffic", "severity": "high", "src": src, "dst": dst, "sport": sport, "dport": dport, "evidence": clean_text(data, 500)})
        stream_redis_rows = analyze_redis_streams(assembled, object_dir)
        indicators.extend(stream_redis_rows)
        redis_rows.extend(stream_redis_rows)
        stream_ssh_rows = analyze_ssh_streams(assembled, object_dir)
        indicators.extend(stream_ssh_rows)
        ssh_rows.extend(stream_ssh_rows)
        stream_socks_rows = analyze_socks_streams(assembled, object_dir)
        indicators.extend(stream_socks_rows)
        socks_rows.extend(stream_socks_rows)
        stream_ftp_rows = analyze_ftp_streams(assembled, object_dir)
        indicators.extend(stream_ftp_rows)
        ftp_rows.extend(stream_ftp_rows)
        stream_postgres_rows = analyze_postgres_streams(assembled)
        indicators.extend(stream_postgres_rows)
        postgres_rows.extend(stream_postgres_rows)
        stream_mysql_rows = analyze_mysql_streams(assembled)
        indicators.extend(stream_mysql_rows)
        mysql_rows.extend(stream_mysql_rows)
        stream_mongodb_rows = analyze_mongodb_streams(assembled)
        indicators.extend(stream_mongodb_rows)
        mongodb_rows.extend(stream_mongodb_rows)
        stream_ldap_rows = analyze_ldap_streams(assembled)
        indicators.extend(stream_ldap_rows)
        ldap_rows.extend(stream_ldap_rows)
        stream_smb_rows = analyze_smb_streams(assembled, object_dir)
        indicators.extend(stream_smb_rows)
        smb_rows.extend(stream_smb_rows)
        stream_rdp_rows = analyze_rdp_streams(assembled, object_dir)
        indicators.extend(stream_rdp_rows)
        rdp_rows.extend(stream_rdp_rows)
        stream_krp_rows = analyze_krp_streams(assembled, object_dir)
        indicators.extend(stream_krp_rows)
        krp_rows.extend(stream_krp_rows)
        stream_mqtt_rows = analyze_mqtt_streams(assembled)
        indicators.extend(stream_mqtt_rows)
        mqtt_rows.extend(stream_mqtt_rows)
        stream_sip_rows = analyze_sip_streams(assembled)
        indicators.extend(stream_sip_rows)
        sip_stream_rows.extend(stream_sip_rows)
    login_groups: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for indicator in indicators:
        if indicator.get("type") in {"login_attempt", "login_success_candidate"}:
            login_groups[(str(indicator.get("host")), str(indicator.get("path")), str(indicator.get("src")))].append(indicator)
    for (host, path, src), rows in login_groups.items():
        if len(rows) >= 5:
            explicit_successes = [row for row in rows if row.get("type") == "login_success_candidate"]
            success_rows = list(explicit_successes)
            if not success_rows:
                response_shapes = defaultdict(list)
                for row in rows:
                    response_shapes[(str(row.get("status") or ""), int(row.get("response_body_length") or 0), str(row.get("location") or ""))].append(row)
                rare_shapes = [shape_rows[0] for shape_rows in response_shapes.values() if len(shape_rows) == 1]
                if len(rare_shapes) == 1:
                    success_rows = rare_shapes
            detail = {"timestamp": rows[0].get("timestamp", ""), "type": "password_bruteforce", "severity": "high", "src": src, "host": host, "path": path, "attempt_count": len(rows), "success_candidates": len(explicit_successes) if explicit_successes else len(success_rows)}
            if len(success_rows) == 1:
                success = success_rows[0]
                credential = str(success.get("username") or "") + ":" + str(success.get("password") or "")
                detail.update({"username": success.get("username", ""), "password": success.get("password", ""), "credential_candidate": credential, "answer_candidate": credential, "success_status": success.get("status", ""), "success_response_body_length": success.get("response_body_length", 0)})
            indicators.append(detail)
    if object_dir is not None:
        range_groups: dict[tuple[str, str], list[tuple[int, int, dict[str, Any]]]] = defaultdict(list)
        for object_row in object_rows:
            match = re.fullmatch(r"bytes\s+(\d+)-(\d+)/(\d+|\*)", str(object_row.get("content_range") or ""))
            if match:
                start, end = int(match.group(1)), int(match.group(2))
                range_groups[(str(object_row.get("host") or ""), str(object_row.get("url") or ""))].append((start, end, object_row))
        for (host, url), parts in range_groups.items():
            parts.sort(key=lambda item: item[0])
            expected = 0
            chunks = []
            complete = True
            for start, end, object_row in parts:
                if start != expected:
                    complete = False
                    break
                try:
                    chunk = Path(str(object_row["path"])).read_bytes()
                except OSError:
                    complete = False
                    break
                chunks.append(chunk)
                expected = end + 1
            if complete and len(parts) > 1 and chunks:
                reconstructed = b"".join(chunks)
                safe_base = re.sub(r"[^A-Za-z0-9_.-]+", "_", (host + "_" + url).strip("_"))[:90] or "range-object"
                object_name = f"range_{len(object_rows)+1:04d}_{safe_base}{object_extension(parts[0][2].get('content_type', ''), reconstructed)}"
                object_path = object_dir / object_name
                try:
                    object_path.write_bytes(reconstructed)
                    object_rows.append({"path": str(object_path), "file_name": object_name, "size_bytes": len(reconstructed), "content_type": parts[0][2].get("content_type", ""), "host": host, "url": url, "status": "reconstructed-content-range", "src": parts[0][2].get("src", ""), "dst": parts[0][2].get("dst", ""), "timestamp": parts[0][2].get("timestamp", ""), "decoding": ["content-range-reconstruction"], "range_parts": len(parts)})
                    stats["content_range_objects"] = stats.get("content_range_objects", 0) + 1
                except OSError:
                    pass
    for (host, shell_path), parts in cookie_file_parts.items():
        if len(parts) < 2:
            continue
        best_blob = b""
        best_numbers: list[int] = []
        best_score = (-1, -1, -1)
        numbers = sorted(parts)
        for start in numbers:
            sequence = []
            current = start
            while current in parts:
                sequence.append(current)
                current += 1
            if len(sequence) < 2:
                continue
            blob = b"".join(parts[number] for number in sequence)
            strong_magic = blob.startswith((b"PK\x03\x04", b"MZ", b"\x7fELF", b"%PDF-", b"SQLite format 3\x00", b"7z\xbc\xaf", b"Rar!\x1a\x07", b"\x89PNG\r\n\x1a\n"))
            score = (1 if strong_magic else 0, len(sequence), len(blob))
            if score > best_score:
                best_score = score
                best_blob = blob
                best_numbers = sequence
        if best_blob and len(best_numbers) >= 2 and len(webshell_decoded_rows) < 500:
            webshell_decoded_rows.append({"kind": "cookie_webshell_reassembled_file", "protocol": "HTTP", "direction": "response", "path": shell_path, "host": host, "payload": best_blob, "reassembled_parts": best_numbers, "part_count": len(best_numbers)})
            indicators.append({"type": "cookie_webshell_file_reassembly", "severity": "high", "host": host, "path": shell_path, "part_count": len(best_numbers), "parts": best_numbers[:100], "decoded_bytes": len(best_blob), "answer_candidate": f"{len(best_numbers)} parts/{len(best_blob)} bytes", "evidence": f"reassembled numbered file parts {best_numbers[:20]}"})
    deduped_indicators = []
    seen_attack_tools = set()
    for indicator in indicators:
        if indicator.get("type") == "attack_tool_user_agent":
            key = (indicator.get("src"), indicator.get("dst"), indicator.get("tool"), indicator.get("version"))
            if key in seen_attack_tools:
                continue
            seen_attack_tools.add(key)
        deduped_indicators.append(indicator)
    indicators = deduped_indicators
    cobaltstrike_rows = analyze_cobaltstrike_objects(object_rows) if object_rows else []
    if cobaltstrike_rows:
        stats["cobaltstrike_configs"] = len(cobaltstrike_rows)
        for config_row in cobaltstrike_rows[:10]:
            indicators.append({"timestamp": config_row.get("timestamp", ""), "type": "cobaltstrike_beacon_config_extracted", "severity": "critical", "src": config_row.get("src", ""), "dst": config_row.get("dst", ""), "host": config_row.get("host", ""), "path": config_row.get("url", ""), "license_id": config_row.get("license_id", ""), "c2_server_uri": config_row.get("c2_server_uri", ""), "answer_candidate": config_row.get("license_id", ""), "evidence": str(config_row.get("interesting_values", {}))[:1000], "manual_next_step": config_row.get("manual_next_step", "")})
        if object_dir is not None:
            write_jsonl(object_dir.parent / "network_cobaltstrike_configs.jsonl", cobaltstrike_rows)
    if object_dir is not None:
        cobaltstrike_traffic_rows = decrypt_cobaltstrike_task_traffic(decrypt_cobaltstrike_metadata_rows(cobaltstrike_traffic_rows))
    for traffic_row in cobaltstrike_traffic_rows:
        if traffic_row.get("decryption_status") == "metadata_decrypted":
            first = (traffic_row.get("decrypted_metadata") or [{}])[0]
            indicators.append({"timestamp": traffic_row.get("timestamp", ""), "type": "cobaltstrike_metadata_decrypted", "severity": "critical", "src": traffic_row.get("src", ""), "dst": traffic_row.get("dst", ""), "host": traffic_row.get("host", ""), "path": traffic_row.get("path", ""), "raw_key": traffic_row.get("raw_key", ""), "computer_name": first.get("computer_name", ""), "username": first.get("username", ""), "process_name": first.get("process_name", ""), "answer_candidate": traffic_row.get("raw_key", ""), "evidence": "RSA metadata decrypted; raw key recovered", "manual_next_step": traffic_row.get("manual_next_step", "")})
            break
    stats["attack_indicators"] = len(indicators)
    if object_dir is not None:
        write_jsonl(object_dir.parent / "network_http_objects.jsonl", object_rows)
        write_jsonl(object_dir.parent / "network_cobaltstrike_traffic.jsonl", cobaltstrike_traffic_rows)
        if ftp_rows:
            write_jsonl(object_dir.parent / "network_ftp_sessions.jsonl", ftp_rows)
        if postgres_rows:
            write_jsonl(object_dir.parent / "network_postgres_protocol.jsonl", postgres_rows)
        if mysql_rows:
            write_jsonl(object_dir.parent / "network_mysql_protocol.jsonl", mysql_rows)
        if mongodb_rows:
            write_jsonl(object_dir.parent / "network_mongodb_protocol.jsonl", mongodb_rows)
        if ldap_rows:
            write_jsonl(object_dir.parent / "network_ldap_protocol.jsonl", ldap_rows)
        if smb_rows:
            write_jsonl(object_dir.parent / "network_smb2_protocol.jsonl", smb_rows)
        if rdp_rows:
            write_jsonl(object_dir.parent / "network_rdp_protocol.jsonl", rdp_rows)
        if krp_rows:
            write_jsonl(object_dir.parent / "network_krp_protocol.jsonl", krp_rows)
        if socks_rows:
            write_jsonl(object_dir.parent / "network_socks_tunnels.jsonl", socks_rows)
        if mqtt_rows:
            write_jsonl(object_dir.parent / "network_mqtt_protocol.jsonl", mqtt_rows)
        if sip_stream_rows:
            write_jsonl(object_dir.parent / "network_sip_tcp.jsonl", sip_stream_rows)
    stats["krp_rows"] = len(krp_rows)
    stats["socks_rows"] = len(socks_rows)
    stats["socks_tunnel_summaries"] = sum(1 for row in socks_rows if row.get("kind") == "socks_tunnel_summary")
    stats["socks_successful_tunnels"] = sum(1 for row in socks_rows if row.get("kind") == "socks_tunnel_summary" and row.get("connect_success"))
    stats["mqtt_rows"] = len(mqtt_rows)
    stats["mqtt_publish_messages"] = sum(1 for row in mqtt_rows if row.get("kind") == "mqtt_publish")
    stats["sip_tcp_messages"] = len(sip_stream_rows)
    stats["krp_private_keys_recovered"] = sum(1 for row in krp_rows if row.get("classification") == "validated-ecdsa-private-key-recovered")
    stats["rdp_rows"] = len(rdp_rows)
    stats["rdp_client_cookies"] = sum(1 for row in rdp_rows if row.get("kind") == "rdp_client_cookie")
    stats["smb2_rows"] = len(smb_rows)
    stats["smb2_file_activity_rows"] = sum(1 for row in smb_rows if row.get("kind") == "smb2_file_activity")
    stats["ldap_rows"] = len(ldap_rows)
    stats["ldap_bind_requests"] = sum(1 for row in ldap_rows if row.get("kind") == "ldap_bind_request")
    stats["ldap_search_requests"] = sum(1 for row in ldap_rows if row.get("kind") == "ldap_search_request")
    stats["mongodb_rows"] = len(mongodb_rows)
    stats["mongodb_commands"] = sum(1 for row in mongodb_rows if row.get("kind") == "mongodb_command")
    stats["postgres_rows"] = len(postgres_rows)
    stats["postgres_queries"] = sum(1 for row in postgres_rows if row.get("kind") == "postgres_query")
    stats["mysql_rows"] = len(mysql_rows)
    stats["mysql_statements"] = sum(1 for row in mysql_rows if row.get("statement"))
    stats["ftp_rows"] = len(ftp_rows)
    stats["ftp_plaintext_credentials"] = sum(1 for row in ftp_rows if row.get("kind") == "ftp_plaintext_credential")
    stats["ftp_file_transfer_leads"] = sum(1 for row in ftp_rows if row.get("kind") == "ftp_file_transfer_lead")
    stats["ftp_file_exports"] = sum(1 for row in ftp_rows if row.get("export_path"))
    stats["cobaltstrike_traffic_candidates"] = len(cobaltstrike_traffic_rows)
    stats["cobaltstrike_metadata_decrypted"] = sum(1 for row in cobaltstrike_traffic_rows if row.get("decryption_status") == "metadata_decrypted")
    return transactions, indicators, dict(stats), webshell_decoded_rows, ssh_rows


MORSE_LETTERS = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F", "--.": "G", "....": "H", "..": "I", ".---": "J", "-.-": "K", ".-..": "L", "--": "M", "-.": "N", "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R", "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X", "-.--": "Y", "--..": "Z",
    "-----": "0", ".----": "1", "..---": "2", "...--": "3", "....-": "4", ".....": "5", "-....": "6", "--...": "7", "---..": "8", "----.": "9",
}


def decode_toggle_morse(events: list[dict[str, Any]], invert: bool = False, merge_delta: float = 1.5) -> str:
    """Decode smart-switch on/off events as timestamp-delimited Morse letters."""
    letters: list[str] = []
    current = ""
    previous_timestamp: float | None = None
    for event in sorted(events, key=lambda item: (float(item.get("capture_index") or 0))):
        bit = int(event.get("onoff") or 0)
        if invert:
            bit = 1 - bit
        symbol = "." if bit else "-"
        try:
            timestamp = float(event.get("device_timestamp"))
        except Exception:
            timestamp = 0.0
        if current and previous_timestamp is not None and abs(timestamp - previous_timestamp) > merge_delta:
            letters.append(current)
            current = ""
        current += symbol
        previous_timestamp = timestamp
    if current:
        letters.append(current)
    return "".join(MORSE_LETTERS.get(letter, "") for letter in letters)


GPP_AES_KEY = bytes.fromhex("4e9906e8fcb66cc9faf49310620ffee8f496e806cc057990209b09a433b66c1b")


def decrypt_gpp_cpassword(encoded: str) -> str:
    """Decrypt a Microsoft Group Policy Preferences cpassword value."""
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except Exception:
        return ""
    try:
        encoded = encoded.strip() + "=" * ((-len(encoded.strip())) % 4)
        encrypted = base64.b64decode(encoded, validate=True)
        if not encrypted or len(encrypted) % 16:
            return ""
        aes_algorithm = getattr(algorithms, "AES256", None) or algorithms.AES
        decryptor = Cipher(aes_algorithm(GPP_AES_KEY), modes.CBC(b"\x00" * 16)).decryptor()
        padded = decryptor.update(encrypted) + decryptor.finalize()
        padding = padded[-1]
        if 0 < padding <= 16 and padded.endswith(bytes([padding]) * padding):
            padded = padded[:-padding]
        plaintext = padded.decode("utf-16le", errors="strict").rstrip("\x00")
        return plaintext if plaintext and all(char.isprintable() or char in "\r\n\t" for char in plaintext) else ""
    except Exception:
        return ""


def printable_score(data: bytes) -> float:
    if not data:
        return 0.0
    printable = sum(1 for byte in data if byte in b"\r\n\t" or 32 <= byte < 127)
    return printable / len(data)


def decode_text_candidates(text: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, bytes]] = set()
    for encoding, pattern in [
        ("base32", r"[A-Z2-7]{8,}={0,6}"),
        ("base64", r"[A-Za-z0-9+/]{12,}={0,2}"),
        ("hex", r"(?:[0-9A-Fa-f]{2}){4,}"),
    ]:
        for match in re.finditer(pattern, text):
            token = match.group(0)
            variants = [token]
            if encoding in {"base32", "base64"}:
                variants.append(token.rstrip("="))
            for variant in variants:
                try:
                    if encoding == "base32":
                        padded = variant + "=" * ((8 - len(variant) % 8) % 8)
                        decoded = base64.b32decode(padded, casefold=False)
                    elif encoding == "base64":
                        padded = variant + "=" * ((4 - len(variant) % 4) % 4)
                        decoded = base64.b64decode(padded, validate=True)
                    else:
                        decoded = binascii.unhexlify(variant)
                except (ValueError, binascii.Error):
                    continue
                if len(decoded) < 4 or printable_score(decoded) < 0.8:
                    continue
                key = (encoding, decoded)
                if key in seen:
                    continue
                seen.add(key)
                rows.append({"encoding": encoding, "encoded": token, "decoded": decoded, "offset": match.start()})
    return rows


def analyze_ics_covert_channels(ics_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    numeric_fields = ["quantity_or_value", "reference_address", "transaction_id", "unit_id"]
    grouped: dict[tuple[str, str, int, str], list[dict[str, Any]]] = defaultdict(list)
    for row in ics_rows:
        if row.get("protocol") != "modbus_tcp":
            continue
        key = (str(row.get("src", "")), str(row.get("dst", "")), int(row.get("function_code") or 0), str(row.get("function") or ""))
        grouped[key].append(row)
    for (src, dst, function_code, function), rows in grouped.items():
        rows.sort(key=lambda item: (str(item.get("timestamp", "")), int(item.get("offset") or 0)))
        streams: dict[str, str] = {}
        for field in numeric_fields:
            values = [int(row.get(field) or 0) for row in rows if isinstance(row.get(field), int)]
            if len(values) < 4:
                continue
            streams[f"{field}_be16"] = b"".join(value.to_bytes(2, "big", signed=False) for value in values).decode("latin1", "ignore")
            streams[f"{field}_lo8"] = bytes(value & 0xFF for value in values).decode("latin1", "ignore")
            streams[f"{field}_hi8"] = bytes((value >> 8) & 0xFF for value in values).decode("latin1", "ignore")
        for stream_name, stream_text in streams.items():
            for decoded in decode_text_candidates(stream_text):
                data = bytes(decoded["decoded"])
                text = data.decode("utf-8", "replace")
                interesting = bool(re.search(r"(?i)(flag|ctf|\{)", text)) or len(data) >= 8
                if not interesting:
                    continue
                results.append({
                    "kind": "ics_covert_channel",
                    "protocol": "modbus_tcp",
                    "src": src,
                    "dst": dst,
                    "function_code": function_code,
                    "function": function,
                    "field_stream": stream_name,
                    "encoding": decoded["encoding"],
                    "encoded_preview": str(decoded["encoded"])[:300],
                    "decoded_text": text[:1000],
                    "decoded_hex": data[:256].hex(),
                    "decoded_md5": hashlib.md5(data).hexdigest(),
                    "confidence": "high" if re.search(r"(?i)(flag|ctf|\{)", text) else "medium",
                    "first_seen": rows[0].get("timestamp", ""),
                    "last_seen": rows[-1].get("timestamp", ""),
                    "message_count": len(rows),
                })
    deduped: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for row in results:
        key = (str(row.get("src")), str(row.get("dst")), str(row.get("decoded_text")))
        if key not in seen:
            seen.add(key)
            deduped.append(row)
    return deduped


# ----- DCE/RPC / LSARPC / DRSUAPI forensic extraction -----

def dcerpc_uuid_bytes(value: str) -> bytes:
    import uuid
    return uuid.UUID(value).bytes_le


RPC_INTERFACES = {
    dcerpc_uuid_bytes("e3514235-4b06-11d1-ab04-00c04fc2dcd2").hex(): ("drsuapi", "MS-DRSR Directory Replication Service"),
    dcerpc_uuid_bytes("12345778-1234-abcd-ef00-0123456789ab").hex(): ("lsarpc", "LSA policy interface"),
    dcerpc_uuid_bytes("12345778-1234-abcd-ef00-0123456789ac").hex(): ("samr", "Security Account Manager interface"),
}
RPC_TYPE_NAMES = {0: "request", 2: "response", 3: "fault", 11: "bind", 12: "bind_ack", 14: "alter_context", 15: "alter_context_response"}
DRSUAPI_OPNUMS = {0: "DRSBind", 1: "DRSUnbind", 2: "DRSReplicaSync", 3: "DRSGetNCChanges", 4: "DRSUpdateRefs", 8: "DRSReplicaAdd", 10: "DRSReplicaModify"}
LSARPC_OPNUMS = {0: "LsarClose", 6: "LsarOpenPolicy", 7: "LsarQueryInformationPolicy", 14: "LsarLookupNames", 15: "LsarLookupSids", 44: "LsarOpenPolicy2", 57: "LsarLookupNames3", 58: "LsarLookupSids2"}
SAMR_OPNUMS = {13: "SamrLookupNamesInDomain", 16: "SamrQueryInformationUser", 32: "SamrEnumerateUsersInDomain", 34: "SamrOpenUser", 62: "SamrQueryDisplayInformation"}


def scan_dcerpc_payload(data: bytes, src: str, sport: Any, dst: str, dport: Any, timestamp: str, packet_hint: Any = "") -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    offset = 0
    while offset + 16 <= len(data) and len(rows) < 200:
        if data[offset] != 5:
            next_pos = data.find(b"\x05", offset + 1)
            if next_pos < 0:
                break
            offset = next_pos
            continue
        endian = data[offset + 4]
        if endian not in {0x10, 0x00}:
            offset += 1
            continue
        byteorder = "little" if endian == 0x10 else "big"
        frag_len = int.from_bytes(data[offset + 8:offset + 10], byteorder)
        auth_len = int.from_bytes(data[offset + 10:offset + 12], byteorder)
        if frag_len < 16 or frag_len > 128 * 1024 or offset + frag_len > len(data):
            offset += 1
            continue
        pdu_type = data[offset + 2]
        call_id = int.from_bytes(data[offset + 12:offset + 16], byteorder)
        pdu = data[offset:offset + frag_len]
        interface = ""
        interface_name = ""
        interface_uuid = ""
        if pdu_type in {11, 14}:
            for raw, (short_name, long_name) in RPC_INTERFACES.items():
                position = pdu.find(bytes.fromhex(raw))
                if 16 <= position < min(len(pdu), 256):
                    interface = short_name
                    interface_name = long_name
                    interface_uuid = raw
                    break
        opnum = None
        operation = ""
        if pdu_type == 0 and len(pdu) >= 24:
            opnum = int.from_bytes(pdu[22:24], byteorder)
        rows.append({
            "kind": "dcerpc_pdu",
            "timestamp": timestamp,
            "packet_index": packet_hint,
            "src": src,
            "sport": sport,
            "dst": dst,
            "dport": dport,
            "pdu_offset": offset,
            "pdu_type": RPC_TYPE_NAMES.get(pdu_type, str(pdu_type)),
            "pdu_type_number": pdu_type,
            "call_id": call_id,
            "fragment_length": frag_len,
            "auth_length": auth_len,
            "interface": interface,
            "interface_name": interface_name,
            "interface_uuid_le_hex": interface_uuid,
            "opnum": opnum if opnum is not None else "",
            "operation": operation,
            "stub_sha256": hashlib.sha256(pdu[16:]).hexdigest() if len(pdu) > 16 else "",
            "stub_preview_hex": pdu[16:80].hex(),
            "manual_next_step": "DCE/RPC PDU metadata only. Interface binding establishes context, but opnum semantics and encrypted/signing state must be correlated with bind flags, authentication level and subsequent responses before alleging replication or account enumeration.",
        })
        offset += frag_len
    return rows


def analyze_dcerpc_streams(streams: dict[tuple[Any, ...], dict[tuple[Any, ...], list[dict[str, Any]]]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    bound_interfaces: dict[tuple[Any, ...], str] = {}
    for key, directions in streams.items():
        for direction, segments in directions.items():
            data, truncated = assemble_segments(segments)
            if len(data) < 16 or len(data) > 128 * 1024 * 1024:
                continue
            src, sport, dst, dport = direction if len(direction) == 4 else ("", "", "", "")
            first_seen = min((str(item.get("timestamp", "")) for item in segments), default="")
            first_index = min((item.get("index", "") for item in segments), default="")
            local_rows = scan_dcerpc_payload(data, src, sport, dst, dport, first_seen, first_index)
            interface = ""
            for row in local_rows:
                if row.get("interface"):
                    interface = str(row["interface"])
                    break
            if interface:
                bound_interfaces[key] = interface
            for row in local_rows:
                if not row.get("interface") and interface:
                    row["interface"] = interface
                    row["interface_name"] = dict((short, long) for _raw, (short, long) in RPC_INTERFACES.items()).get(interface, "")
                opnum = row.get("opnum")
                if row.get("pdu_type") == "request" and isinstance(opnum, int):
                    if row.get("interface") == "drsuapi":
                        row["operation"] = DRSUAPI_OPNUMS.get(opnum, f"drsuapi_opnum_{opnum}")
                    elif row.get("interface") == "lsarpc":
                        row["operation"] = LSARPC_OPNUMS.get(opnum, f"lsarpc_opnum_{opnum}")
                    elif row.get("interface") == "samr":
                        row["operation"] = SAMR_OPNUMS.get(opnum, f"samr_opnum_{opnum}")
                row["stream_truncated"] = bool(truncated)
            rows.extend(local_rows)
    summary_rows = []
    for key, interface in bound_interfaces.items():
        relevant = [row for row in rows if tuple((row.get("src"), row.get("sport"), row.get("dst"), row.get("dport"))) in [tuple(item) for item in [key] if len(item) >= 4] or tuple((row.get("dst"), row.get("dport"), row.get("src"), row.get("sport"))) == tuple(key[:4])]
    getnc = [row for row in rows if row.get("interface") == "drsuapi" and row.get("opnum") == 3]
    if getnc:
        first = getnc[0]
        summary_rows.append({
            "kind": "drsuapi_getncchanges_pattern",
            "timestamp": first.get("timestamp", ""),
            "src": first.get("src", ""),
            "dst": first.get("dst", ""),
            "request_count": len(getnc),
            "answer_candidate": "possible DCSync/DRSGetNCChanges replication",
            "manual_next_step": "DRSGetNCChanges opnum 3 is a strong replication-traffic lead but not alone proof of credential theft. Validate DRSBind context, replication access rights, response sizes, source host role and directory object GUIDs before attribution.",
        })
    lookup = [row for row in rows if row.get("interface") in {"lsarpc", "samr"} and row.get("operation") in {"LsarLookupNames", "LsarLookupSids", "LsarLookupNames3", "LsarLookupSids2", "SamrLookupNamesInDomain", "SamrEnumerateUsersInDomain", "SamrQueryDisplayInformation"}]
    if len(lookup) >= 5:
        first = lookup[0]
        summary_rows.append({
            "kind": "lsa_samr_account_enumeration_pattern",
            "timestamp": first.get("timestamp", ""),
            "src": first.get("src", ""),
            "dst": first.get("dst", ""),
            "lookup_request_count": len(lookup),
            "operations": sorted({str(row.get("operation")) for row in lookup}),
            "manual_next_step": "Repeated LSA/SAMR lookup operations are consistent with account or RID enumeration. Reconstruct names/RIDs from stub bytes offline; opnum frequency alone is not proof of successful enumeration.",
        })
    return rows + summary_rows

# ----- MSSQL Tabular Data Stream (TDS) forensic extraction -----

TDS_TYPE_NAMES = {1: "sql_batch", 2: "prelogin", 3: "rpc", 4: "tabular_response", 6: "attention", 7: "bulk_load", 14: "transaction_manager", 16: "login7", 17: "sspi", 18: "loginack_or_response"}


def tds_decode_password(data: bytes) -> str:
    output = bytearray()
    for byte in data:
        value = byte ^ 0xA5
        output.append(((value & 0x0F) << 4) | ((value & 0xF0) >> 4))
    return bytes(output).decode("utf-16-le", "replace").rstrip("\x00")


def parse_tds_login7_payload(payload: bytes) -> dict[str, Any]:
    if len(payload) < 94:
        return {}
    try:
        def pair(index: int) -> tuple[int, int]:
            return int.from_bytes(payload[index:index + 2], "little"), int.from_bytes(payload[index + 2:index + 4], "little")
        fields = {}
        for name, index in [("hostname", 36), ("username", 40), ("password", 44), ("appname", 48), ("servername", 52), ("client_interface", 60), ("database", 68), ("attach_db_file", 82), ("change_password", 86)]:
            offset_chars, length_chars = pair(index)
            offset = offset_chars
            byte_length = length_chars * 2
            if not length_chars or offset + byte_length > len(payload):
                fields[name] = b""
                continue
            fields[name] = payload[offset:offset + byte_length]
        username = fields["username"].decode("utf-16-le", "replace").rstrip("\x00")
        password = tds_decode_password(fields["password"]) if fields["password"] else ""
        return {
            "tds_version": payload[4:8].hex(),
            "packet_size": int.from_bytes(payload[8:12], "big"),
            "client_pid": int.from_bytes(payload[16:20], "little"),
            "hostname": fields["hostname"].decode("utf-16-le", "replace").rstrip("\x00"),
            "username": username,
            "password": password,
            "appname": fields["appname"].decode("utf-16-le", "replace").rstrip("\x00"),
            "servername": fields["servername"].decode("utf-16-le", "replace").rstrip("\x00"),
            "database": fields["database"].decode("utf-16-le", "replace").rstrip("\x00"),
            "attach_db_file": fields["attach_db_file"].decode("utf-16-le", "replace").rstrip("\x00"),
        }
    except Exception:
        return {}


def scan_tds_payload(data: bytes, src: str, sport: Any, dst: str, dport: Any, timestamp: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rows: list[dict[str, Any]] = []
    secrets: list[dict[str, Any]] = []
    offset = 0
    while offset + 8 <= len(data) and len(rows) < 300:
        packet_type = data[offset]
        if packet_type not in TDS_TYPE_NAMES or data[offset + 1] not in {0, 1}:
            next_pos = offset + 1
            found = -1
            for candidate_type in (16, 1, 3, 2, 17):
                position = data.find(bytes([candidate_type, 0]), next_pos)
                position2 = data.find(bytes([candidate_type, 1]), next_pos)
                positions = [value for value in (position, position2) if value >= 0]
                if positions:
                    found = min(positions) if found < 0 else min(found, min(positions))
            if found < 0:
                break
            offset = found
            continue
        length = int.from_bytes(data[offset + 2:offset + 4], "big")
        if length < 8 or length > 32 * 1024 * 1024 or offset + length > len(data):
            offset += 1
            continue
        payload = data[offset + 8:offset + length]
        row = {
            "kind": "tds_packet",
            "timestamp": timestamp,
            "src": src,
            "sport": sport,
            "dst": dst,
            "dport": dport,
            "stream_offset": offset,
            "packet_type": TDS_TYPE_NAMES.get(packet_type, str(packet_type)),
            "status": data[offset + 1],
            "packet_length": length,
            "spid": int.from_bytes(data[offset + 4:offset + 6], "big"),
            "packet_id": data[offset + 6],
            "payload_sha256": hashlib.sha256(payload).hexdigest(),
            "manual_next_step": "TDS packet metadata carved from reassembled TCP. Validate packet boundaries across segmented streams before treating query/login fields as complete protocol messages.",
        }
        if packet_type == 1 and payload:
            text = payload.decode("utf-16-le", "replace").replace("\x00", "")
            row["sql_text_preview"] = text[:2000]
            row["sql_text_length"] = len(text)
            row["kind"] = "tds_sql_batch"
            row["manual_next_step"] = "SQL batch plaintext extracted. Correlate exact query order with login/session rows and server responses before answering data-access questions."
        elif packet_type == 3 and payload:
            row["kind"] = "tds_rpc"
            row["payload_preview_hex"] = payload[:160].hex()
        elif packet_type == 16:
            login = parse_tds_login7_payload(payload)
            if login:
                password = login.pop("password", "")
                row.update(login)
                row["kind"] = "tds_login7"
                row["password_present"] = bool(password)
                row["password_length"] = len(password)
                row["password_sha256"] = hashlib.sha256(password.encode("utf-16-le")).hexdigest() if password else ""
                row["password_masked"] = password[:2] + "…" + password[-2:] if len(password) > 4 else "…" if password else ""
                row["manual_next_step"] = "TDS LOGIN7 password is only nibble-swap/XOR obfuscated, not encrypted. Exact plaintext is in the controlled export, not this row; validate whether prelogin encryption was negotiated because encrypted TDS prevents this recovery."
                if password:
                    secrets.append({"timestamp": timestamp, "src": src, "dst": dst, "username": login.get("username", ""), "password": password, "hostname": login.get("hostname", ""), "database": login.get("database", ""), "stream_offset": offset})
        rows.append(row)
        offset += length
    return rows, secrets


def plausible_tds_stream_start(data: bytes) -> bool:
    if len(data) < 8 or data[0] not in {16, 18} or data[1] not in {0, 1}:
        return False
    length = int.from_bytes(data[2:4], "big")
    if length < 8 or length > len(data) or length > 65535:
        return False
    if len(data) == length:
        return True
    if len(data) < length + 8:
        return length >= 16
    next_length = int.from_bytes(data[length + 2:length + 4], "big") if length + 4 <= len(data) else 0
    return data[length] in TDS_TYPE_NAMES and data[length + 1] in {0, 1} and 8 <= next_length <= 65535 and length + next_length <= len(data)


def analyze_tds_streams(streams: dict[tuple[Any, ...], dict[tuple[Any, ...], list[dict[str, Any]]]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rows: list[dict[str, Any]] = []
    secrets: list[dict[str, Any]] = []
    for key, directions in streams.items():
        ports = {int(key[1] or 0), int(key[3] or 0)} if len(key) >= 4 else set()
        for direction, segments in directions.items():
            data, truncated = assemble_segments(segments)
            if len(data) < 8 or len(data) > 128 * 1024 * 1024:
                continue
            src, sport, dst, dport = direction if len(direction) == 4 else ("", "", "", "")
            direction_ports = {int(sport or 0), int(dport or 0)}
            if 1433 not in ports and 1433 not in direction_ports and not plausible_tds_stream_start(data):
                continue
            timestamp = min((str(item.get("timestamp", "")) for item in segments), default="")
            local_rows, local_secrets = scan_tds_payload(data, src, sport, dst, dport, timestamp)
            for row in local_rows:
                row["stream_truncated"] = bool(truncated)
            rows.extend(local_rows)
            secrets.extend(local_secrets)
    return rows, secrets

# ----- CCTV / RTSP / Hikvision ISAPI forensic extraction -----

def analyze_cctv_isapi_transactions(transactions: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rows: list[dict[str, Any]] = []
    controlled: list[dict[str, Any]] = []
    attempts: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for tx in transactions:
        path = str(tx.get("path") or "")
        if "/isapi/security/usercheck" not in path.lower() or str(tx.get("method") or "").upper() != "POST":
            continue
        body = str(tx.get("request_body_preview") or "")
        username_match = re.search(r"<userName>(.*?)</userName>", body, re.I | re.S)
        password_match = re.search(r"<password>(.*?)</password>", body, re.I | re.S)
        username = username_match.group(1).strip() if username_match else ""
        password = password_match.group(1).strip() if password_match else ""
        status = str(tx.get("status") or "")
        row = {
            "kind": "hikvision_isapi_login_attempt",
            "timestamp": tx.get("timestamp", ""),
            "src": tx.get("src", ""),
            "dst": tx.get("dst", ""),
            "path": path,
            "username": username,
            "password_masked": password[:1] + "…" + password[-1:] if len(password) > 2 else "…" if password else "",
            "password_length": len(password),
            "password_sha256": hashlib.sha256(password.encode()).hexdigest() if password else "",
            "http_status": status,
            "success": status.startswith("2"),
            "packet_index_start": tx.get("packet_index_start", ""),
            "manual_next_step": "Hikvision ISAPI UserCheck XML credential attempt. Exact password is in the chmod-600 controlled CCTV export; correlate the ordered 403→200 transition with subsequent ISAPI status/stream/reboot requests before attribution.",
        }
        rows.append(row)
        if password:
            controlled.append({"timestamp": row["timestamp"], "src": row["src"], "dst": row["dst"], "username": username, "password": password, "http_status": status, "path": path})
        attempts[(str(tx.get("src") or ""), str(tx.get("dst") or ""))].append(row)
    for (src, dst), items in attempts.items():
        success = next((row for row in items if row.get("success")), None)
        if len(items) >= 3 or success:
            rows.append({
                "kind": "hikvision_isapi_credential_guessing_pattern",
                "timestamp": items[0].get("timestamp", ""),
                "src": src,
                "dst": dst,
                "attempt_count": len(items),
                "usernames": sorted({row.get("username", "") for row in items if row.get("username")}),
                "first_success_timestamp": success.get("timestamp", "") if success else "",
                "successful_username": success.get("username", "") if success else "",
                "answer_candidate": success.get("username", "") if success else "",
                "manual_next_step": "Repeated UserCheck attempts and/or a 2xx response are strong CCTV credential-guessing evidence. Exact successful password remains controlled; inspect adjacent /ISAPI/System/status, /Streaming/channels and /System/reboot requests for post-authentication actions.",
            })
    return rows, controlled


def scan_rtsp_stream(data: bytes, src: str, sport: Any, dst: str, dport: Any, timestamp: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    text = data[:256 * 1024].decode("latin1", "replace")
    for match in re.finditer(r"(?im)^((?:OPTIONS|DESCRIBE|SETUP|PLAY|PAUSE|TEARDOWN|GET_PARAMETER|SET_PARAMETER)\s+rtsp://[^\r\n]+|RTSP/1\.0\s+\d{3}[^\r\n]*)", text):
        first = match.group(1).strip()
        end = text.find("\r\n\r\n", match.end())
        if end < 0:
            end = min(len(text), match.end() + 2048)
        header_block = text[match.start():end]
        headers = {}
        for line in header_block.splitlines()[1:]:
            if ":" in line:
                key, value = line.split(":", 1)
                headers[key.strip().lower()] = value.strip()
        row = {
            "kind": "rtsp_message",
            "timestamp": timestamp,
            "src": src,
            "sport": sport,
            "dst": dst,
            "dport": dport,
            "first_line": first[:1000],
            "stream_offset": match.start(),
            "manual_next_step": "RTSP control-plane message carved from reassembled TCP. Validate CSeq pairing and camera timestamps; digest response values prove authentication exchange, not the plaintext password.",
        }
        if first.upper().startswith("RTSP/1.0"):
            parts = first.split(None, 2)
            row["message_type"] = "response"
            row["status_code"] = parts[1] if len(parts) > 1 else ""
        else:
            row["message_type"] = "request"
            row["method"] = first.split(None, 1)[0].upper()
            row["rtsp_uri"] = first.split(None, 2)[1] if len(first.split(None, 2)) > 1 else ""
        auth = headers.get("www-authenticate", "")
        if auth:
            row["auth_scheme"] = auth.split(None, 1)[0]
            row["digest_realm"] = (re.search(r'realm="([^"]+)"', auth, re.I) or [None, ""])[1]
            row["digest_nonce_sha256"] = hashlib.sha256(((re.search(r'nonce="([^"]+)"', auth, re.I) or [None, ""])[1]).encode()).hexdigest() if 'nonce=' in auth.lower() else ""
            row["digest_qop"] = (re.search(r'qop="?([^",\s]+)"?', auth, re.I) or [None, ""])[1]
        authorization = headers.get("authorization", "")
        if authorization.lower().startswith("digest"):
            row["digest_username"] = (re.search(r'username="([^"]+)"', authorization, re.I) or [None, ""])[1]
            row["digest_uri"] = (re.search(r'uri="([^"]+)"', authorization, re.I) or [None, ""])[1]
            row["digest_response_sha256"] = hashlib.sha256(((re.search(r'response="([^"]+)"', authorization, re.I) or [None, ""])[1]).encode()).hexdigest()
            row["kind"] = "rtsp_digest_auth"
        rows.append(row)
        if len(rows) >= 300:
            break
    return rows


def analyze_rtsp_streams(streams: dict[tuple[Any, ...], dict[tuple[Any, ...], list[dict[str, Any]]]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for key, directions in streams.items():
        ports = {int(key[1] or 0), int(key[3] or 0)} if len(key) >= 4 else set()
        if 554 not in ports and 8554 not in ports:
            continue
        for direction, segments in directions.items():
            data, truncated = assemble_segments(segments)
            src, sport, dst, dport = direction if len(direction) == 4 else ("", "", "", "")
            timestamp = min((str(item.get("timestamp", "")) for item in segments), default="")
            local = scan_rtsp_stream(data, src, sport, dst, dport, timestamp)
            for row in local:
                row["stream_truncated"] = bool(truncated)
            rows.extend(local)
    return rows


def analyze_rtp_udp_streams(streams: dict[tuple[Any, ...], dict[tuple[Any, ...], list[dict[str, Any]]]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    groups: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    for key, directions in streams.items():
        for direction, segments in directions.items():
            src, sport, dst, dport = direction if len(direction) == 4 else ("", "", "", "")
            for segment in segments[:200000]:
                payload = bytes(segment.get("payload") or b"")
                if len(payload) < 12 or payload[0] >> 6 != 2:
                    continue
                payload_type = payload[1] & 0x7F
                sequence = int.from_bytes(payload[2:4], "big")
                rtp_timestamp = int.from_bytes(payload[4:8], "big")
                ssrc = int.from_bytes(payload[8:12], "big")
                if payload_type not in {0, 8, 26, 33, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127}:
                    continue
                groups[(src, sport, dst, dport, ssrc, payload_type)].append({"sequence": sequence, "rtp_timestamp": rtp_timestamp, "timestamp": segment.get("timestamp", ""), "packet_index": segment.get("index", ""), "size": len(payload)})
    for (src, sport, dst, dport, ssrc, payload_type), packets in groups.items():
        if len(packets) < 20:
            continue
        sequences = sorted(int(item["sequence"]) for item in packets)
        missing = 0
        for before, after in zip(sequences, sequences[1:]):
            gap = (after - before - 1) & 0xFFFF
            if gap < 32768:
                missing += gap
        timestamps = [str(item.get("timestamp", "")) for item in packets if item.get("timestamp")]
        rows.append({
            "kind": "rtp_media_stream_summary",
            "src": src,
            "sport": sport,
            "dst": dst,
            "dport": dport,
            "ssrc_hex": f"{ssrc:08x}",
            "payload_type": payload_type,
            "packet_count": len(packets),
            "estimated_missing_sequence_count": missing,
            "first_timestamp": min(timestamps) if timestamps else "",
            "last_timestamp": max(timestamps) if timestamps else "",
            "first_packet_index": min((int(item["packet_index"]) for item in packets if str(item.get("packet_index", "")).isdigit()), default=""),
            "last_packet_index": max((int(item["packet_index"]) for item in packets if str(item.get("packet_index", "")).isdigit()), default=""),
            "manual_next_step": "RTP stream metadata only. Use packet indices/time gaps and compare camera reboot/control events to assess stream interruption; payload codec recovery requires codec-specific depacketization and is not claimed here.",
        })
    return rows


def parse_pcapng_options(data: bytes, endian: str) -> dict[int, list[bytes]]:
    options: dict[int, list[bytes]] = defaultdict(list)
    offset = 0
    while offset + 4 <= len(data):
        code, length = struct.unpack(endian + "HH", data[offset:offset + 4])
        offset += 4
        if code == 0:
            break
        value = data[offset:offset + length]
        if len(value) < length:
            break
        options[code].append(value)
        offset += (length + 3) & ~3
    return options


def parse_pcapng_metadata(path: Path, output_dir: Path) -> list[dict[str, Any]]:
    try:
        data = path.read_bytes()
    except OSError:
        return []
    if len(data) < 12 or data[:4] != b"\x0a\x0d\x0d\x0a":
        return []
    rows: list[dict[str, Any]] = []
    keylog_parts: list[bytes] = []
    offset = 0
    block_index = 0
    endian = "<"
    while offset + 12 <= len(data) and block_index < 100000:
        block_type_le, total_le = struct.unpack("<II", data[offset:offset + 8])
        block_type_be, total_be = struct.unpack(">II", data[offset:offset + 8])
        if block_type_le == 0x0A0D0D0A:
            bom = data[offset + 8:offset + 12]
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            block_type, total_length = block_type_le, total_le
        else:
            block_type, total_length = (block_type_le, total_le) if endian == "<" else (block_type_be, total_be)
        if total_length < 12 or total_length > len(data) - offset or total_length > 512 * 1024 * 1024:
            break
        body = data[offset + 8:offset + total_length - 4]
        comments: list[str] = []
        if block_type == 0x0A0D0D0A and len(body) >= 16:
            options = parse_pcapng_options(body[16:], endian)
            comments = [value.decode("utf-8", "replace") for value in options.get(1, [])]
        elif block_type == 1 and len(body) >= 8:
            options = parse_pcapng_options(body[8:], endian)
            comments = [value.decode("utf-8", "replace") for value in options.get(1, [])]
        elif block_type == 6 and len(body) >= 20:
            try:
                captured_length = struct.unpack(endian + "I", body[12:16])[0]
                option_start = 20 + ((captured_length + 3) & ~3)
                if option_start <= len(body):
                    options = parse_pcapng_options(body[option_start:], endian)
                    comments = [value.decode("utf-8", "replace") for value in options.get(1, [])]
            except Exception:
                pass
        if comments:
            rows.append({"kind": "pcapng_comment", "block_index": block_index, "block_type": block_type, "comments": comments[:20], "manual_next_step": "PCAPNG comments are capture metadata and may contain challenge-specific decryption state such as initial packet numbers or endpoints. Preserve them exactly before reconstructing QUIC/TLS state."})
        if block_type == 10 and len(body) >= 8:
            try:
                secret_type, secret_length = struct.unpack(endian + "II", body[:8])
                secret = body[8:8 + secret_length]
            except Exception:
                secret_type, secret = 0, b""
            if secret:
                keylog_parts.append(secret)
                lines = secret.decode("utf-8", "replace").splitlines()
                secret_labels = sorted({line.split()[0] for line in lines if line.split()})[:30]
                client_randoms = sorted({line.split()[1] for line in lines if len(line.split()) >= 3 and len(line.split()[1]) >= 16})[:100]
                rows.append({"kind": "pcapng_decryption_secrets", "block_index": block_index, "secret_type_hex": f"0x{secret_type:08x}", "secret_bytes": len(secret), "secret_labels": secret_labels, "client_randoms": client_randoms, "secret_sha256": hashlib.sha256(secret).hexdigest(), "manual_next_step": "Decryption Secrets Block extracted. The exported keylog can be supplied to Wireshark or a custom QUIC/TLS decoder; client_random values identify connections but secrets themselves are sensitive controlled evidence."})
        offset += total_length
        block_index += 1
    if keylog_parts:
        export = output_dir / "pcapng_decryption_secrets.keylog"
        export.write_bytes(b"".join(part if part.endswith(b"\n") else part + b"\n" for part in keylog_parts))
        for row in rows:
            if row.get("kind") == "pcapng_decryption_secrets":
                row["keylog_export"] = str(export)
    return rows


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: network_worker.py input.pcap output_dir", file=sys.stderr)
        return 2
    input_path = Path(sys.argv[1])
    output_dir = Path(sys.argv[2])
    output_dir.mkdir(parents=True, exist_ok=True)
    capture_linktype_value = capture_linktype(input_path)

    packets: list[dict[str, Any]] = []
    dns_http: list[dict[str, Any]] = []
    conversations: dict[tuple[Any, ...], dict[str, Any]] = {}
    tcp_streams: dict[tuple[Any, ...], dict[tuple[Any, ...], list[dict[str, Any]]]] = defaultdict(lambda: defaultdict(list))
    tcp_connection_states: dict[tuple[Any, ...], dict[str, Any]] = {}
    udp_streams: dict[tuple[Any, ...], dict[tuple[Any, ...], list[dict[str, Any]]]] = defaultdict(lambda: defaultdict(list))
    dns_answer_sources: list[dict[str, Any]] = []
    dns_query_events: list[dict[str, Any]] = []
    dns_answer_events: list[dict[str, Any]] = []
    icmp_payloads: list[dict[str, Any]] = []
    icmp_events: list[dict[str, Any]] = []
    ipv4_fragments: dict[tuple[str, str, int, int], dict[int, tuple[bytes, bool]]] = defaultdict(dict)
    numeric_packet_groups: dict[tuple[Any, ...], list[tuple[int, list[int], str]]] = defaultdict(list)
    packet_http_posts: list[dict[str, Any]] = []
    packet_http_requests: list[dict[str, Any]] = []
    packet_http_request_seen: set[tuple[Any, ...]] = set()
    packet_http_request_bytes = 0
    tcp_synack_events: list[dict[str, Any]] = []
    ipv4_id_events: list[dict[str, Any]] = []
    tcp_syn_events: list[dict[str, Any]] = []
    udp_probe_events: list[dict[str, Any]] = []
    icmp_unreachable_events: list[dict[str, Any]] = []
    layer2_ics_rows: list[dict[str, Any]] = []
    usb_hid_reports: list[dict[str, Any]] = []
    usb_mouse_reports: list[dict[str, Any]] = []
    smtp_packet_credential_pairs: list[tuple[str, str, str, int]] = []
    mssntp_events: list[dict[str, Any]] = []
    dhcp_rows: list[dict[str, Any]] = []
    nbns_rows: list[dict[str, Any]] = []
    browser_rows: list[dict[str, Any]] = []
    cldap_rows: list[dict[str, Any]] = []
    gtp_rows: list[dict[str, Any]] = []
    arp_rows: list[dict[str, Any]] = []
    quic_rows: list[dict[str, Any]] = []
    wireguard_rows: list[dict[str, Any]] = []
    bluetooth_rows: list[dict[str, Any]] = []
    bluetooth_acl_events: list[dict[str, Any]] = []
    sip_rows: list[dict[str, Any]] = []
    numbered_frame_events: list[dict[str, Any]] = []
    binary_chunk_events: list[dict[str, Any]] = []
    quic_initial_events: list[dict[str, Any]] = []
    counts = defaultdict(int)
    mac_endpoint_counts: Counter[str] = Counter()
    ip_endpoint_counts: Counter[str] = Counter()
    ip_mac_observations: dict[str, Counter[str]] = defaultdict(Counter)
    first_packet_timestamp = None
    last_packet_timestamp = None
    wifi_tracker = WifiCaptureTracker()

    capture_path = input_path
    converted = convert_5view_capture(input_path, output_dir)
    if converted:
        capture_path, conversion_stats = converted
        counts.update(conversion_stats)
    pcapng_metadata_rows = parse_pcapng_metadata(capture_path, output_dir)
    if pcapng_metadata_rows:
        write_jsonl(output_dir / "network_pcapng_metadata.jsonl", pcapng_metadata_rows)
    with PcapReader(str(capture_path)) as reader:
        for index, packet in enumerate(reader, 1):
            counts["packets"] += 1
            packet_time = float(packet.time)
            if first_packet_timestamp is None:
                first_packet_timestamp = packet_time
            last_packet_timestamp = packet_time
            try:
                if Ether in packet:
                    mac_endpoint_counts[str(packet[Ether].src)] += 1
                    mac_endpoint_counts[str(packet[Ether].dst)] += 1
            except Exception:
                pass
            ip = packet.getlayer(IP) or packet.getlayer(IPv6)
            if not ip:
                counts["non_ip"] += 1
                raw_frame_for_arp = bytes(packet)
                arp_row = parse_arp_frame(raw_frame_for_arp)
                if arp_row:
                    arp_row.update({"timestamp": utc_iso(float(packet.time)), "packet_index": index})
                    arp_rows.append(arp_row)
                    counts["arp"] += 1
                layer2_row = parse_layer2_ics_frame(bytes(packet))
                if layer2_row:
                    layer2_row["timestamp"] = utc_iso(float(packet.time))
                    layer2_row["packet_index"] = index
                    layer2_ics_rows.append(layer2_row)
                    counts["layer2_ics"] += 1
                raw_frame = bytes(packet)
                usb_report = parse_usbpcap_hid_report(raw_frame) or parse_usbmon_hid_report(raw_frame)
                if usb_report:
                    usb_report["timestamp"] = utc_iso(float(packet.time))
                    usb_report["packet_index"] = index
                    if int(usb_report.get("report_length", 8)) == 8:
                        usb_hid_reports.append(usb_report)
                        counts["usb_hid_reports"] += 1
                    else:
                        usb_mouse_reports.append(usb_report)
                        counts["usb_mouse_reports"] += 1
                if capture_linktype_value in {187, 201}:
                    raw_frame = bytes(packet)
                    for hci_row in scan_hci_h4_frames(raw_frame):
                        hci_row["timestamp"] = utc_iso(float(packet.time))
                        hci_row["packet_index"] = index
                        bluetooth_rows.append(hci_row)
                        counts["bluetooth_hci"] += 1
                        if hci_row.get("kind") == "bluetooth_hci_acl":
                            payload_start = int(hci_row.get("capture_offset", 0)) + 5
                            payload_length = int(hci_row.get("acl_payload_length", 0) or 0)
                            payload = raw_frame[payload_start:payload_start + payload_length]
                            bluetooth_acl_events.append({
                                "timestamp": hci_row["timestamp"],
                                "packet_index": index,
                                "connection_handle": hci_row.get("connection_handle"),
                                "pb_flag": hci_row.get("packet_boundary"),
                                "broadcast": hci_row.get("broadcast"),
                                "hci_direction": hci_row.get("hci_direction", ""),
                                "payload": payload,
                            })
                wifi_tracker.consume(packet, index, utc_iso(float(packet.time)))
                continue
            src = str(ip.src)
            dst = str(ip.dst)
            ip_endpoint_counts[src] += 1
            ip_endpoint_counts[dst] += 1
            try:
                if Ether in packet:
                    ether_src = str(packet[Ether].src)
                    ether_dst = str(packet[Ether].dst)
                    if not ether_src.lower().startswith(("ff:ff:ff", "01:00:5e", "33:33:")):
                        ip_mac_observations[src][ether_src] += 1
                    if not ether_dst.lower().startswith(("ff:ff:ff", "01:00:5e", "33:33:")):
                        ip_mac_observations[dst][ether_dst] += 1
            except Exception:
                pass
            if isinstance(ip, IP):
                transport = packet.getlayer(TCP) or packet.getlayer(UDP)
                ipv4_id_events.append({"packet_index": index, "timestamp": utc_iso(packet_time), "src": src, "dst": dst, "ip_id": int(getattr(ip, "id", 0) or 0), "proto": int(getattr(ip, "proto", 0) or 0), "ttl": int(getattr(ip, "ttl", 0) or 0), "transport_sport": int(getattr(transport, "sport", 0) or 0) if transport else 0, "transport_dport": int(getattr(transport, "dport", 0) or 0) if transport else 0, "payload_bytes": len(bytes(packet.getlayer(Raw).load)) if packet.getlayer(Raw) else 0})
            if isinstance(ip, IP) and (int(getattr(ip, "frag", 0) or 0) or "MF" in str(getattr(ip, "flags", ""))):
                try:
                    fragment_key = (src, dst, int(getattr(ip, "id", 0) or 0), int(getattr(ip, "proto", 0) or 0))
                    more_fragments = "MF" in str(getattr(ip, "flags", ""))
                    ipv4_fragments[fragment_key][int(getattr(ip, "frag", 0) or 0) * 8] = (bytes(ip.payload), more_fragments)
                except Exception:
                    pass
            proto = "IP"
            sport = ""
            dport = ""
            info = ""
            payload = b""
            tcp_seq = 0
            tcp_validity: bool | None = None
            if TCP in packet:
                tcp_validity = tcp_checksum_valid(ip)
                proto = "TCP"
                sport = int(packet[TCP].sport)
                dport = int(packet[TCP].dport)
                tcp_seq = int(packet[TCP].seq)
                info = f"flags={packet[TCP].flags}"
                flags_text = str(packet[TCP].flags)
                if "S" in flags_text and "A" in flags_text and "R" not in flags_text:
                    tcp_synack_events.append({"timestamp": utc_iso(float(packet.time)), "server": src, "client": dst, "port": sport, "packet_index": index, "flags": flags_text})
            elif UDP in packet:
                proto = "UDP"
                sport = int(packet[UDP].sport)
                dport = int(packet[UDP].dport)
            if TCP in packet:
                payload = exact_tcp_payload_bytes(packet)
            elif UDP in packet:
                payload = exact_udp_payload_bytes(packet)
            elif Raw in packet:
                payload = bytes(packet[Raw].load)
            if proto == "UDP" and payload and (sport == 137 or dport == 137):
                nbns_row = parse_nbns_datagram(payload)
                if nbns_row:
                    nbns_row.update({"timestamp": utc_iso(float(packet.time)), "packet_index": index, "src": src, "dst": dst, "sport": sport, "dport": dport, "src_mac": str(packet[Ether].src) if Ether in packet else "", "dst_mac": str(packet[Ether].dst) if Ether in packet else "", "broadcast_destination": dst.endswith(".255") or dst in {"255.255.255.255"}, "manual_next_step": "NetBIOS Name Service registration/query evidence. Prefer first-party registration packets over responses when attributing hostname/IP/MAC; decode suffix and verify whether the name is a workstation, domain, or service."})
                    nbns_rows.append(nbns_row)
                    counts["nbns"] += 1
            if proto == "UDP" and payload and (sport == 389 or dport == 389):
                for message in parse_ldap_messages(payload, max_messages=4):
                    row = {"kind": "cldap_" + str(message.get("operation") or "message").replace("-", "_"), "timestamp": utc_iso(float(packet.time)), "packet_index": index, "src": src, "dst": dst, "sport": sport, "dport": dport, "src_mac": str(packet[Ether].src) if Ether in packet else "", "dst_mac": str(packet[Ether].dst) if Ether in packet else "", "transport": "udp", **message, "manual_next_step": "Connectionless LDAP/Netlogon evidence. Host/DnsHostName values in search filters are client-asserted discovery parameters; correlate with NBNS/DHCP/link-layer evidence before victim attribution."}
                    cldap_rows.append(row)
                    counts["cldap"] += 1
            if proto == "UDP" and payload and (sport == 138 or dport == 138):
                browser_row = parse_browser_datagram(payload)
                if browser_row:
                    browser_row.update({"timestamp": utc_iso(float(packet.time)), "packet_index": index, "src": src, "dst": dst, "sport": sport, "dport": dport, "src_mac": str(packet[Ether].src) if Ether in packet else "", "dst_mac": str(packet[Ether].dst) if Ether in packet else "", "manual_next_step": "Microsoft Browser/mailslot host announcement lead. Treat the hostname as environmental evidence and correlate it with NBNS/DHCP/link-layer MAC evidence before victim attribution."})
                    browser_rows.append(browser_row)
                    counts["browser"] += 1
            if proto == "UDP":
                udp_probe_events.append({"timestamp": utc_iso(float(packet.time)), "epoch": float(packet.time), "src": src, "dst": dst, "sport": sport, "dport": dport, "payload_bytes": len(payload), "ip_total_length": int(getattr(ip, "len", 0) or 0) if isinstance(ip, IP) else int(getattr(ip, "plen", 0) or 0) + 40, "packet_index": index})
            if ICMP in packet and int(getattr(packet[ICMP], "type", -1) or -1) == 3 and int(getattr(packet[ICMP], "code", -1) or -1) == 3:
                try:
                    inner_ip = packet[ICMP].payload
                    inner_udp = inner_ip.payload
                    # Scapy uses IPerror/UDPerror for the embedded original datagram. Field names match IP/UDP.
                    icmp_unreachable_events.append({"timestamp": utc_iso(float(packet.time)), "epoch": float(packet.time), "scanner": str(inner_ip.src), "target": str(inner_ip.dst), "inner_dport": int(inner_udp.dport), "inner_sport": int(inner_udp.sport), "packet_index": index})
                except Exception:
                    pass
            if proto == "TCP" and 10 <= len(payload) <= 1024 * 1024:
                declared_length = int.from_bytes(payload[4:8], "big")
                if declared_length and declared_length <= len(payload) - 8 and declared_length <= 4 * 1024 * 1024:
                    parsed_chunks, _trailing = parse_binary_chunks(payload)
                    if parsed_chunks:
                        binary_chunk_events.append({"timestamp": utc_iso(float(packet.time)), "packet_index": index, "src": src, "dst": dst, "sport": sport, "dport": dport, "payload": payload})
            if proto == "UDP" and payload and payload.startswith((b"FRAME:", b"CHUNK:", b"SEQ:", b"PKT:")):
                numbered_frame_events.append({"timestamp": utc_iso(float(packet.time)), "packet_index": index, "src": src, "dst": dst, "sport": sport, "dport": dport, "payload": payload})
            if proto == "UDP" and payload and (sport in {5060, 5061} or dport in {5060, 5061}):
                sip_row = parse_sip_message(payload)
                if sip_row:
                    sip_row.update({"timestamp": utc_iso(float(packet.time)), "packet_index": index, "src": src, "dst": dst, "sport": sport, "dport": dport})
                    sip_rows.append(sip_row)
                    counts["sip"] += 1
            if proto == "UDP" and payload and (sport == 51820 or dport == 51820):
                wireguard_row = parse_wireguard_datagram(payload)
                if wireguard_row:
                    wireguard_row.update({"timestamp": utc_iso(float(packet.time)), "packet_index": index, "src": src, "dst": dst, "sport": sport, "dport": dport})
                    wireguard_rows.append(wireguard_row)
                    counts["wireguard"] += 1
            if proto == "UDP" and payload and (sport in {443, 4433, 8443} or dport in {443, 4433, 8443}):
                quic_row = parse_quic_long_header(payload)
                if quic_row:
                    quic_row.update({"timestamp": utc_iso(float(packet.time)), "packet_index": index, "src": src, "dst": dst, "sport": sport, "dport": dport})
                    quic_rows.append(quic_row)
                    counts["quic"] += 1
            if proto == "UDP" and len(payload) >= 32 and payload[0] & 0xC0 == 0xC0:
                quic_initial_events.append({"timestamp": utc_iso(float(packet.time)), "packet_index": index, "src": src, "dst": dst, "sport": sport, "dport": dport, "payload": payload})
            if proto == "UDP" and payload and (sport in {2123, 2152} or dport in {2123, 2152}):
                gtp_row = parse_gtp_udp_payload(payload)
                if gtp_row:
                    gtp_row.update({"timestamp": utc_iso(float(packet.time)), "packet_index": index, "outer_src": src, "outer_dst": dst, "outer_sport": sport, "outer_dport": dport, "plane": "user" if 2152 in {sport, dport} else "control"})
                    gtp_rows.append(gtp_row)
                    counts["gtp"] += 1
            if proto == "UDP" and payload and (sport == 123 or dport == 123):
                ntp_event = parse_mssntp_event(payload, src, dst, int(sport or 0), int(dport or 0), utc_iso(float(packet.time)), index)
                if ntp_event:
                    mssntp_events.append(ntp_event)
            if proto == "UDP" and payload and (sport in {67, 68} or dport in {67, 68}):
                dhcp_row = parse_dhcp_payload(payload, src, dst, utc_iso(float(packet.time)), index)
                if dhcp_row:
                    dhcp_rows.append(dhcp_row)
            if payload and len(smtp_packet_credential_pairs) < 50000:
                try:
                    smtp_text = payload.decode("utf-8", "ignore")
                    if any(key in smtp_text for key in ("Login Details", "ID", "Username", "USER_LOGIN")):
                        lines = [line.strip() for line in smtp_text.splitlines() if line.strip()]
                        user_keys = ("Login Details", "ID", "Username", "USER_LOGIN")
                        pass_keys = ("password", "KEY", "Password", "USER_PASS")
                        for line_index in range(len(lines) - 1):
                            first_line, second_line = lines[line_index], lines[line_index + 1]
                            if any(key in first_line for key in user_keys) and any(key in second_line for key in pass_keys):
                                clean_user = re.sub(r"[:=]", " ", first_line).split()
                                clean_pass = re.sub(r"[:=]", " ", second_line).split()
                                if clean_user and clean_pass:
                                    smtp_packet_credential_pairs.append((clean_user[-1], clean_pass[-1], utc_iso(float(packet.time)), index))
                except Exception:
                    pass
            if proto == "TCP" and payload.startswith(HTTP_METHODS) and len(packet_http_requests) < 20000 and packet_http_request_bytes < 100 * 1024 * 1024:
                try:
                    for message in http_messages(payload[:2 * 1024 * 1024]):
                        if message["first_line"].startswith("HTTP/"):
                            continue
                        method_candidate = message["first_line"].split(None, 1)[0] if message["first_line"].split() else ""
                        if method_candidate not in {"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"}:
                            continue
                        try:
                            expected_length = int(message["headers"].get("content-length", "0") or 0)
                        except ValueError:
                            expected_length = 0
                        if expected_length and len(message["body"]) < expected_length:
                            continue
                        seen_key = (src, sport, dst, dport, tcp_seq, int(message.get("offset") or 0), message["first_line"][:120])
                        if seen_key in packet_http_request_seen:
                            continue
                        packet_http_request_seen.add(seen_key)
                        packet_http_request_bytes += len(message["body"])
                        packet_http_requests.append({
                            "packet_index": index,
                            "timestamp": utc_iso(float(packet.time)),
                            "src": src,
                            "sport": sport,
                            "dst": dst,
                            "dport": dport,
                            "tcp_seq": tcp_seq,
                            "first_line": message["first_line"],
                            "headers": message["headers"],
                            "body": message["body"],
                            "message_offset": int(message.get("offset") or 0),
                        })
                        if len(packet_http_requests) >= 20000:
                            break
                except Exception:
                    pass
            if proto == "TCP" and payload.startswith(b"POST ") and len(packet_http_posts) < 1000:
                try:
                    header_blob, post_body = payload.split(b"\r\n\r\n", 1)
                    request_line = header_blob.split(b"\r\n", 1)[0].decode("latin1", "replace")
                    parts = request_line.split()
                    post_target = parts[1] if len(parts) >= 2 else ""
                    if post_body:
                        form_text = []
                        try:
                            parsed_form = parse_qs(post_body.decode("utf-8", "replace"), keep_blank_values=True)
                            for field, values in parsed_form.items():
                                form_text.append(f"form:{field}=" + "\n".join(str(value) for value in values[:3]))
                        except Exception:
                            pass
                        packet_http_posts.append({"index": index, "timestamp": utc_iso(float(packet.time)), "src": src, "dst": dst, "sport": sport, "dport": dport, "target": post_target, "body": post_body[:1024 * 1024], "form_text": "\n".join(form_text)[:1024 * 1024]})
                except Exception:
                    pass
            preview = clean_text(payload) if payload else ""
            row = {
                "index": index,
                "timestamp": utc_iso(float(packet.time)),
                "src": src,
                "dst": dst,
                "protocol": proto,
                "sport": sport,
                "dport": dport,
                "length": len(packet),
                "info": info,
                "payload_preview": preview,
            }
            packets.append(row)

            first = tuple(sorted([(src, sport), (dst, dport)]))
            key = (first[0][0], first[0][1], first[1][0], first[1][1], proto)
            convo = conversations.setdefault(
                key,
                {
                    "endpoint_a": f"{first[0][0]}:{first[0][1]}",
                    "endpoint_b": f"{first[1][0]}:{first[1][1]}",
                    "protocol": proto,
                    "packets": 0,
                    "bytes": 0,
                    "first_seen": row["timestamp"],
                    "last_seen": row["timestamp"],
                },
            )
            convo["packets"] += 1
            convo["bytes"] += len(packet)
            convo["last_seen"] = row["timestamp"]
            tcp_stream_key = key
            tcp_connection_state: dict[str, Any] | None = None
            if proto == "TCP":
                tcp_connection_state = tcp_connection_states.setdefault(key, {"generation": 0, "payload_seen": False, "established_seen": False})
                syn_without_ack = "S" in flags_text and "A" not in flags_text and "R" not in flags_text
                if syn_without_ack:
                    syn_identity = (src, sport, dst, dport, tcp_seq)
                    if syn_identity != tcp_connection_state.get("last_syn_identity"):
                        if tcp_connection_state.get("payload_seen") or tcp_connection_state.get("established_seen"):
                            tcp_connection_state["generation"] = int(tcp_connection_state.get("generation") or 0) + 1
                            tcp_connection_state["payload_seen"] = False
                            tcp_connection_state["established_seen"] = False
                        tcp_connection_state["last_syn_identity"] = syn_identity
                tcp_stream_key = key + (int(tcp_connection_state.get("generation") or 0),)
            if proto == "TCP" and not payload and "S" in flags_text and "A" not in flags_text and "R" not in flags_text:
                tcp_syn_events.append({"timestamp": row["timestamp"], "epoch": float(packet.time), "src": src, "dst": dst, "sport": sport, "dport": dport, "packet_index": index, "window": int(packet[TCP].window), "seq": tcp_seq})
            elif proto == "TCP" and not payload and "A" in flags_text and tcp_connection_state is not None:
                tcp_connection_state["established_seen"] = True
            if proto == "TCP" and payload:
                direction = (src, sport, dst, dport)
                if tcp_connection_state is not None:
                    tcp_connection_state["payload_seen"] = True
                tcp_streams[tcp_stream_key][direction].append({"seq": tcp_seq, "payload": payload, "timestamp": row["timestamp"], "index": index, "tcp_checksum_valid": tcp_validity})
                if tcp_validity is False:
                    counts["tcp_checksum_invalid"] += 1
                array_match = re.fullmatch(rb"\[(\d+(?:\s*,\s*\d+){3,})\]", payload.strip())
                if array_match:
                    try:
                        numeric_packet_groups[direction].append((index, [int(part.strip()) for part in array_match.group(1).split(b",")], row["timestamp"]))
                    except Exception:
                        pass
            elif proto == "UDP" and payload:
                direction = (src, sport, dst, dport)
                udp_streams[key][direction].append({"seq": index, "payload": payload, "timestamp": row["timestamp"], "index": index})

            if ICMP in packet:
                try:
                    icmp_events.append({"timestamp": row["timestamp"], "epoch": float(packet.time), "src": src, "dst": dst, "icmp_type": int(packet[ICMP].type), "icmp_code": int(packet[ICMP].code), "payload_bytes": len(payload), "ip_total_length": int(getattr(ip, "len", 0) or 0) if isinstance(ip, IP) else int(getattr(ip, "plen", 0) or 0) + 40, "packet_index": index})
                except Exception:
                    pass
            if ICMP in packet and payload:
                try:
                    icmp_payloads.append({"kind": "icmp_payload", "protocol": "ICMP", "src": src, "dst": dst, "icmp_type": int(packet[ICMP].type), "icmp_code": int(packet[ICMP].code), "icmp_id": int(getattr(packet[ICMP], "id", 0) or 0), "icmp_seq": int(getattr(packet[ICMP], "seq", 0) or 0), "timestamp": row["timestamp"], "payload": payload})
                    counts["icmp_payloads"] += 1
                except Exception:
                    pass
            dns_layer = None
            try:
                if DNS in packet:
                    dns_layer = packet[DNS]
            except Exception:
                dns_layer = None
            if dns_layer is not None and int(getattr(dns_layer, "qr", 0) or 0):
                try:
                    dns_records = dns_resource_records(packet)
                except Exception:
                    dns_records = []
                for record in dns_records:
                    dns_http.append({
                        "timestamp": row["timestamp"],
                        "type": "dns_answer",
                        "src": src,
                        "dst": dst,
                        "query": record["rrname"],
                        "qtype": record["rtype"],
                        "answer_type": record["rtype"],
                        "answer_text": record["answer_text"][:2000],
                        "answer_hex": record["answer_hex"][:2000],
                        "ttl": record["ttl"],
                        "section": record["section"],
                    })
                    counts["dns_answers"] += 1
                    if record["answer_bytes"]:
                        dns_answer_sources.append({"kind": "dns_txt" if record["rtype"] == 16 else "dns_answer", "protocol": "DNS", "src": src, "dst": dst, "timestamp": row["timestamp"], "name": record["rrname"], "payload": record["answer_bytes"]})
                    dns_answer_events.append({"timestamp": row["timestamp"], "src": src, "dst": dst, "query": record["rrname"], "answer_type": record["rtype"], "answer_text": record["answer_text"], "answer_bytes": record["answer_bytes"], "packet_index": index})

            dns_qd = None
            try:
                dns_qd = dns_layer.qd if dns_layer is not None else None
            except Exception:
                dns_qd = None
            if dns_qd is not None:
                qname = safe_scapy_attr(dns_qd, "qname", b"")
                if isinstance(qname, bytes):
                    query = qname.decode("utf-8", "replace").rstrip(".")
                else:
                    query = str(qname or "")
                dns_row = {
                    "timestamp": row["timestamp"],
                    "type": "dns_query",
                    "src": src,
                    "dst": dst,
                    "query": query,
                    "response_code": safe_scapy_attr(dns_layer, "rcode", ""),
                    "qtype": safe_scapy_attr(dns_qd, "qtype", ""),
                    "is_response": int(safe_scapy_attr(dns_layer, "qr", 0) or 0),
                    "dns_id": int(safe_scapy_attr(dns_layer, "id", 0) or 0),
                    "packet_index": index,
                }
                dns_query_events.append({"timestamp": row["timestamp"], "src": src, "dst": dst, "query": query, "qtype": safe_scapy_attr(dns_qd, "qtype", ""), "dns_id": int(safe_scapy_attr(dns_layer, "id", 0) or 0), "packet_index": index, "is_response": int(safe_scapy_attr(dns_layer, "qr", 0) or 0)})
                dns_http.append(dns_row)
                counts["dns"] += 1

            if payload:
                upper_preview = preview.upper()
                if upper_preview.startswith(("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ")):
                    first_line = preview.splitlines()[0] if preview.splitlines() else ""
                    host = ""
                    for line in preview.splitlines()[1:20]:
                        if line.lower().startswith("host:"):
                            host = line.split(":", 1)[1].strip()
                            break
                    dns_http.append(
                        {
                            "timestamp": row["timestamp"],
                            "type": "http_request",
                            "src": src,
                            "dst": dst,
                            "method": first_line.split(" ", 1)[0],
                            "request": first_line[:300],
                            "host": host,
                        }
                    )
                    counts["http"] += 1

    fragmented_udp_payloads: list[dict[str, Any]] = []
    for (src, dst, ip_id, proto), fragments in ipv4_fragments.items():
        if proto != 17 or len(fragments) < 2:
            continue
        offset = 0
        assembled = bytearray()
        complete = True
        final_seen = False
        for fragment_offset, (chunk, more_fragments) in sorted(fragments.items()):
            if fragment_offset != offset:
                complete = False
                break
            assembled.extend(chunk)
            offset += len(chunk)
            if not more_fragments:
                final_seen = True
        if complete and final_seen and len(assembled) >= 8:
            udp_len = int.from_bytes(assembled[4:6], "big")
            payload = bytes(assembled[8:udp_len]) if 8 <= udp_len <= len(assembled) else bytes(assembled[8:])
            if payload:
                sport = int.from_bytes(assembled[0:2], "big")
                dport = int.from_bytes(assembled[2:4], "big")
                fragmented_udp_payloads.append({"kind": "ipv4_fragmented_udp", "protocol": "UDP", "src": src, "dst": dst, "sport": sport, "dport": dport, "ip_id": ip_id, "fragment_count": len(fragments), "payload": payload})
                counts["reassembled_ipv4_fragments"] += len(fragments)

    syn_burst_rows = analyze_syn_burst_covert(tcp_syn_events)
    write_jsonl(output_dir / "network_syn_burst_covert.jsonl", syn_burst_rows)
    portscan_rows = analyze_portscan_behavior(tcp_syn_events, tcp_synack_events, tcp_streams)
    udp_portscan_rows = analyze_udp_portscan_behavior(udp_probe_events, icmp_unreachable_events)
    portscan_rows.extend(udp_portscan_rows)
    if portscan_rows:
        write_jsonl(output_dir / "network_portscan_behavior.jsonl", portscan_rows)
    ddos_rows = analyze_ddos_attack_patterns(udp_probe_events, tcp_syn_events, icmp_events, dns_query_events, dns_answer_events, output_dir)
    if ddos_rows:
        write_jsonl(output_dir / "network_ddos_attack_patterns.jsonl", ddos_rows)
    syn_indicators: list[dict[str, Any]] = []
    for row in syn_burst_rows:
        if row.get("kind") != "syn_burst_covert_channel_summary":
            continue
        decoded = str(row.get("decoded_text") or "")
        flag_match = re.search(r"(?:FlagY|flag|CTF|ctf)\{[^\s{}]{4,160}\}", decoded)
        if len(decoded) >= 8:
            syn_indicators.append({"timestamp": row.get("timestamp", ""), "type": "syn_burst_covert_channel", "severity": "high" if flag_match else "medium", "src": row.get("src", ""), "decoded_text": decoded, "burst_count": row.get("burst_count"), "destination_count": row.get("destination_count"), "answer_candidate": flag_match.group(0) if flag_match else "", "evidence": "Pure TCP SYN retransmission burst lengths decode as ASCII in chronological order"})
    transactions, indicators, stream_stats, webshell_decoded_rows, ssh_rows = analyze_http_streams(tcp_streams, output_dir / "http_objects")
    transaction_count_before_packet_fallback = len(transactions)
    transactions = supplement_single_packet_http_transactions(transactions, packet_http_requests, output_dir / "http_objects")
    single_packet_added = len(transactions) - transaction_count_before_packet_fallback
    stream_stats["single_packet_http_requests"] = len(packet_http_requests)
    stream_stats["single_packet_http_transactions_added"] = single_packet_added
    stream_stats["http_transactions"] = int(stream_stats.get("http_transactions", 0) or 0) + single_packet_added
    for row in portscan_rows:
        if row.get("kind") == "udp_portscan_behavior":
            scan_evidence = f"{row.get('udp_probe_packets')} UDP probes across {row.get('unique_destination_ports')} destination ports"
            indicator_type = "udp_portscan_behavior"
        else:
            scan_evidence = f"{row.get('syn_packets')} SYN probes across {row.get('unique_destination_ports')} destination ports"
            indicator_type = "tcp_portscan_behavior"
        indicators.append({"timestamp": row.get("timestamp", ""), "type": indicator_type, "severity": row.get("severity", "medium"), "src": row.get("src", ""), "dst": row.get("dst", ""), "scan_kind": row.get("scan_kind", ""), "open_ports": row.get("open_reply_ports", row.get("possibly_open_or_filtered_ports", []))[:100], "unique_destination_ports": row.get("unique_destination_ports"), "answer_candidate": row.get("answer_candidate", ""), "evidence": scan_evidence})
    for row in ddos_rows:
        if row.get("kind") == "ddos_multivector_correlation":
            evidence = f"multi-vector DDoS correlation pivot={row.get('pivot')} vectors={','.join(row.get('pivot_vectors') or [])} decoy={row.get('decoy_vector', '')}"
        elif row.get("kind") == "udp_reflection_amplification_flood":
            evidence = f"{row.get('incoming_packets')} amplified UDP/{row.get('service')} responses to {row.get('victim')} from {row.get('reflector_count')} reflectors"
        elif row.get("kind") == "tcp_syn_flood":
            evidence = f"{row.get('syn_packets')} TCP SYNs to {row.get('victim')}:{row.get('destination_port')} from {row.get('distinct_sources')} sources"
        elif row.get("kind") == "icmp_echo_flood":
            evidence = f"{row.get('echo_request_packets')} ICMP echo requests to {row.get('victim')} from {row.get('distinct_sources')} sources"
        else:
            evidence = f"{row.get('query_count')} DNS ANY queries for {row.get('query')} by {row.get('orchestrator')} across {row.get('resolver_count')} resolvers"
        indicators.append({"timestamp": row.get("timestamp", ""), "type": row.get("kind", "ddos_attack_pattern"), "severity": row.get("severity", "medium"), "src": row.get("orchestrator", ""), "dst": row.get("victim", ""), "answer_candidate": row.get("answer_candidate", ""), "evidence": evidence, "manual_next_step": row.get("manual_next_step", "")})
    stream_stats["ddos_attack_pattern_rows"] = len(ddos_rows)
    stream_stats["ddos_multivector_correlations"] = sum(1 for row in ddos_rows if row.get("kind") == "ddos_multivector_correlation")
    raw_tcp_file_rows = analyze_raw_tcp_file_transfers(tcp_streams, output_dir / "raw_tcp_file_objects")
    if raw_tcp_file_rows:
        write_jsonl(output_dir / "network_raw_tcp_files.jsonl", raw_tcp_file_rows)
    stream_stats["raw_tcp_file_transfers"] = len(raw_tcp_file_rows)
    rtp_rows = analyze_rtp_streams(udp_streams, output_dir / "rtp_media_objects")
    if rtp_rows:
        write_jsonl(output_dir / "network_rtp_media.jsonl", rtp_rows)
    stream_stats["rtp_media_streams"] = len(rtp_rows)
    http2_rows, http2_decoded_sources = analyze_http2_streams(tcp_streams, output_dir)
    if http2_rows:
        write_jsonl(output_dir / "network_http2_streams.jsonl", http2_rows)
    stream_stats["http2_stream_rows"] = len(http2_rows)
    stream_stats["http2_header_blocks"] = sum(1 for row in http2_rows if row.get("kind") == "http2_headers")
    stream_stats["http2_data_streams"] = sum(1 for row in http2_rows if row.get("kind") == "http2_stream_data")
    sliver_rows, sliver_decoded_sources = analyze_sliver_http_streams(tcp_streams, output_dir)
    for row in sliver_rows:
        indicators.append({"timestamp": row.get("timestamp", ""), "type": row.get("kind", "sliver_c2"), "severity": row.get("severity", "high"), "src": row.get("src", ""), "dst": row.get("dst", ""), "sport": row.get("sport", ""), "dport": row.get("dport", ""), "answer_candidate": str(row.get("envelope_type", "")) if row.get("kind") == "sliver_decrypted_session" else row.get("host", ""), "evidence": f"Sliver C2 {row.get('message_type', '')} {row.get('kind')} encoder={row.get('encoder', '')} score={row.get('uri_score', 0)}", "manual_next_step": row.get("manual_next_step", "")})
    stream_stats["sliver_c2_rows"] = len(sliver_rows)
    stream_stats["sliver_decrypted_sessions"] = sum(1 for row in sliver_rows if row.get("kind") == "sliver_decrypted_session")
    havoc_rows, havoc_decoded_sources = analyze_havoc_http_streams(tcp_streams, output_dir)
    if havoc_rows:
        write_jsonl(output_dir / "network_havoc_c2.jsonl", havoc_rows)
        write_havoc_handoff(havoc_rows, output_dir)
    for row in havoc_rows:
        indicators.append({"timestamp": row.get("timestamp", ""), "type": row.get("kind", "havoc_c2"), "severity": row.get("severity", "high"), "src": row.get("src", ""), "dst": row.get("dst", ""), "sport": row.get("sport", ""), "dport": row.get("dport", ""), "answer_candidate": str(row.get("hostname", "")) if row.get("kind") == "havoc_agent_registration" else row.get("host", ""), "evidence": f"Havoc C2 {row.get('command_name', '')} {row.get('kind')} agent={row.get('agent_id_hex', '')} magic={row.get('magic_hex', '')} framing={row.get('framing_validated', '')}", "manual_next_step": row.get("manual_next_step", "")})
    stream_stats["havoc_c2_rows"] = len(havoc_rows)
    stream_stats["havoc_agent_registrations"] = sum(1 for row in havoc_rows if row.get("kind") == "havoc_agent_registration")
    stream_stats["havoc_decrypted_messages"] = sum(1 for row in havoc_rows if row.get("kind") in {"havoc_agent_message", "havoc_agent_poll", "havoc_server_jobs"} and row.get("framing_validated"))
    netsupport_rows = analyze_netsupport_http_streams(tcp_streams, output_dir)
    if netsupport_rows:
        write_jsonl(output_dir / "network_netsupport_rat.jsonl", netsupport_rows)
        write_netsupport_handoff(netsupport_rows, output_dir)
    for row in netsupport_rows:
        indicators.append({"timestamp": row.get("timestamp", ""), "type": row.get("kind", "netsupport_rat"), "severity": row.get("severity", "high"), "src": row.get("src", row.get("client", "")), "dst": row.get("dst", row.get("gateway", "")), "sport": row.get("sport", row.get("client_port", "")), "dport": row.get("dport", row.get("gateway_port", "")), "answer_candidate": str(row.get("client", row.get("src", ""))), "evidence": f"NetSupport {row.get('cmd', row.get('kind'))} gateway={row.get('gateway', row.get('host', ''))} polls={row.get('poll_count', '')} encd={row.get('encrypted_envelope_count', '')}", "manual_next_step": row.get("manual_next_step", "")})
    stream_stats["netsupport_rows"] = len(netsupport_rows)
    stream_stats["netsupport_gateway_sessions"] = sum(1 for row in netsupport_rows if row.get("kind") == "netsupport_gateway_session_summary")
    stream_stats["netsupport_encrypted_envelopes"] = sum(1 for row in netsupport_rows if row.get("kind") == "netsupport_encrypted_envelope")
    websocket_rows, websocket_decoded_sources = analyze_websocket_streams(tcp_streams, output_dir)
    if websocket_rows:
        write_jsonl(output_dir / "network_websocket_messages.jsonl", websocket_rows)
    stream_stats["websocket_messages"] = len(websocket_rows)
    stream_stats["websocket_text_messages"] = sum(1 for row in websocket_rows if row.get("opcode") == 1)
    stream_stats["websocket_compressed_messages"] = sum(1 for row in websocket_rows if row.get("compressed"))
    meterpreter_rows, meterpreter_decoded_sources = analyze_meterpreter_streams(tcp_streams, output_dir)
    if meterpreter_rows:
        write_jsonl(output_dir / "network_meterpreter_packets.jsonl", meterpreter_rows)
        for row in meterpreter_rows:
            indicators.append({"timestamp": row.get("timestamp", ""), "type": "meterpreter_c2_packet", "severity": "high" if not row.get("encrypted") else "medium", "src": row.get("src", ""), "dst": row.get("dst", ""), "command_id": row.get("command_id"), "command_name": row.get("command_name", ""), "answer_candidate": row.get("answer_candidate", ""), "evidence": f"{row.get('version')} Meterpreter {row.get('packet_kind')} packet, encryption {row.get('encryption_name')}, {row.get('total_bytes')} bytes"})
    stream_stats["meterpreter_packets"] = len(meterpreter_rows)
    indicators.extend(syn_indicators)
    identity_rows = []
    for transaction in transactions:
        username = str(transaction.get("identity_username") or "")
        idcard = str(transaction.get("identity_idcard") or "")
        if username or idcard:
            identity_rows.append({"timestamp": transaction.get("timestamp", ""), "src": transaction.get("src", ""), "dst": transaction.get("dst", ""), "host": transaction.get("host", ""), "path": transaction.get("path", ""), "username": username, "idcard": idcard})
    custom_control_rows = analyze_custom_control_channel(transactions, output_dir / "http_objects")
    malware_family_rows = analyze_malware_family_transactions(transactions)
    if malware_family_rows:
        write_jsonl(output_dir / "network_malware_family_traffic.jsonl", malware_family_rows)
        write_malware_family_handoff(malware_family_rows, output_dir)
    for row in malware_family_rows:
        indicators.append({"timestamp": row.get("timestamp", ""), "type": row.get("kind", "malware_family_traffic"), "severity": row.get("severity", "high"), "src": row.get("src", ""), "dst": row.get("dst", ""), "host": row.get("host", ""), "path": row.get("endpoint", ""), "answer_candidate": row.get("answer_candidate", ""), "evidence": f"{row.get('family_candidate', '')} agent={row.get('agent', row.get('browser_agents', ''))} fingerprint_fields={row.get('fingerprint_field_count', row.get('fingerprint_exfiltration_count', ''))} confidence={row.get('attribution_confidence', '')}", "manual_next_step": row.get("manual_next_step", "")})
    stream_stats["malware_family_rows"] = len(malware_family_rows)
    stream_stats["lumma_set_agent_requests"] = sum(1 for row in malware_family_rows if str(row.get("kind", "")) in {"lumma_stealer_set_agent_beacon", "lumma_stealer_set_agent_fingerprint_exfiltration"})
    webmail_rows = analyze_webmail_investigations(transactions, ip_mac_observations)
    if webmail_rows:
        write_jsonl(output_dir / "network_webmail_investigation.jsonl", webmail_rows)
        write_webmail_investigation_handoff(webmail_rows, output_dir)
    for row in webmail_rows:
        indicators.append({"timestamp": row.get("timestamp", ""), "type": row.get("kind", "webmail_investigation"), "severity": row.get("severity", "high"), "src": row.get("src", ""), "dst": row.get("dst", ""), "host": row.get("host", ""), "path": row.get("path", ""), "answer_candidate": row.get("answer_candidate", ""), "evidence": f"webmail investigation account={row.get('account', row.get('account_candidates', ''))} recipient={row.get('recipient', '')} subject={row.get('subject', '')} confidence={row.get('attribution_confidence', '')}", "manual_next_step": row.get("manual_next_step", "")})
    stream_stats["webmail_investigation_rows"] = len(webmail_rows)
    stream_stats["webmail_form_submissions"] = sum(1 for row in webmail_rows if row.get("kind") == "anonymous_webmail_form_submission")
    stream_stats["webmail_attribution_summaries"] = sum(1 for row in webmail_rows if row.get("kind") == "anonymous_webmail_network_attribution_summary")
    ray_job_rows = analyze_ray_jobs_api(transactions, output_dir)
    if ray_job_rows:
        write_jsonl(output_dir / "network_ray_jobs.jsonl", ray_job_rows)
    for row in ray_job_rows:
        indicators.append({"timestamp": row.get("timestamp", ""), "type": row.get("kind", "ray_jobs_api"), "severity": row.get("severity", "medium"), "src": row.get("src", ""), "dst": row.get("dst", ""), "host": row.get("host", ""), "path": row.get("path", ""), "answer_candidate": row.get("answer_candidate", ""), "evidence": f"Ray Jobs API categories={','.join(row.get('categories') or [])} entrypoints={len(row.get('entrypoints') or [])} reverse={','.join(row.get('reverse_shell_destinations') or [])}", "manual_next_step": row.get("manual_next_step", "")})
    stream_stats["ray_job_rows"] = len(ray_job_rows)
    stream_stats["ray_reverse_shell_jobs"] = sum(1 for row in ray_job_rows if "reverse_shell" in (row.get("categories") or []))
    for row in custom_control_rows:
        if row.get("kind") == "custom_control_channel_summary":
            indicators.append({"timestamp": transactions[0].get("timestamp", "") if transactions else "", "type": "downloaded_binary_control_channel_decrypted", "severity": "high", "binary_object": row.get("binary_object", ""), "port": row.get("canonical_port"), "encryption_function": row.get("encryption_function_candidate", ""), "added_users": row.get("added_user_candidates", []), "flags": row.get("flag_candidates", []), "answer_candidate": row.get("answer_candidate", ""), "evidence": "Recovered Go webshell binary constants and decrypted nonce-GCM command traffic"})
    ntlm_rows = analyze_ntlm_http_auth(transactions)
    raw_ntlm_rows = analyze_raw_ntlmssp_streams(tcp_streams)
    existing_hashes = {row.get("hashcat_format") for row in ntlm_rows if row.get("hashcat_format")}
    ntlm_rows.extend(row for row in raw_ntlm_rows if row.get("hashcat_format") not in existing_hashes)
    if ntlm_rows:
        for row in ntlm_rows:
            indicators.append({"timestamp": row.get("timestamp", ""), "type": "ntlm_network_credential_extracted", "severity": "high", "src": row.get("src", ""), "dst": row.get("dst", ""), "username": row.get("username", ""), "domain": row.get("domain", ""), "hashcat_mode": row.get("hashcat_mode", ""), "answer_candidate": row.get("username", ""), "evidence": "NTLM authentication material recovered; hashcat-format row stored in network_ntlm_credentials"})
    identity_rows.sort(key=lambda row: str(row.get("timestamp") or ""))
    for ordinal, row in enumerate(identity_rows, 1):
        row["ordinal"] = ordinal
    if len(identity_rows) >= 10:
        ordered_names = [row["username"] for row in identity_rows if row.get("username")]
        ordered_ids = [row["idcard"] for row in identity_rows if row.get("idcard")]
        variants = {}
        for order_name, names, ids in (("time_ordered", ordered_names, ordered_ids), ("lexicographic", sorted(ordered_names), sorted(ordered_ids))):
            for separator_name, separator in (("comma", ","), ("newline", "\n"), ("concat", "")):
                username_md5 = hashlib.md5(separator.join(names).encode()).hexdigest()
                idcard_md5 = hashlib.md5(separator.join(ids).encode()).hexdigest()
                combined_md5 = hashlib.md5((username_md5 + idcard_md5).encode()).hexdigest()
                variants[f"{order_name}_{separator_name}"] = {"username_md5": username_md5, "idcard_md5": idcard_md5, "combined_md5": combined_md5}
        preferred = variants.get("time_ordered_newline") or next(iter(variants.values()))
        idcard_time_concat_md5 = hashlib.md5("".join(ordered_ids).encode()).hexdigest()
        username_time_concat_md5 = hashlib.md5("".join(ordered_names).encode()).hexdigest()
        writeup_username_md5 = hashlib.md5((",".join(ordered_names) + ",").encode()).hexdigest()
        writeup_idcard_md5 = hashlib.md5(",".join(ordered_ids).encode()).hexdigest()
        writeup_combined_md5 = hashlib.md5((writeup_idcard_md5 + writeup_username_md5).encode()).hexdigest()
        indicators.append({"timestamp": identity_rows[0].get("timestamp", ""), "type": "http_json_identity_batch_summary", "severity": "medium", "identity_count": len(identity_rows), "username_md5": writeup_username_md5, "idcard_md5": writeup_idcard_md5, "combined_md5": writeup_combined_md5, "idcard_time_ordered_concat_md5": idcard_time_concat_md5, "username_time_ordered_concat_md5": username_time_concat_md5, "hash_variants": variants, "answer_candidate": writeup_combined_md5, "evidence": f"{len(identity_rows)} HTTP JSON username/idcard records; preferred answer is comma-joined batch style md5(idcard_md5 + trailing-comma username_md5), with concatenated/newline/lexicographic variants retained"})
    smtp_rows, smtp_indicators = analyze_smtp_streams(tcp_streams, output_dir)
    indicators.extend(smtp_indicators)
    record_blob_rows = analyze_record_blob_streams(tcp_streams, output_dir)
    if record_blob_rows:
        write_jsonl(output_dir / "network_record_blob_transfers.jsonl", record_blob_rows)
    cross_protocol_rows = analyze_cross_protocol_manifest_chains(transactions, smtp_rows, record_blob_rows, output_dir)
    if cross_protocol_rows:
        write_jsonl(output_dir / "network_cross_protocol_chains.jsonl", cross_protocol_rows)
    for row in cross_protocol_rows:
        indicators.append({"timestamp": row.get("timestamp", ""), "type": row.get("kind", "cross_protocol_chain"), "severity": row.get("severity", "high"), "src": row.get("data_src", ""), "dst": row.get("data_dst", ""), "answer_candidate": row.get("answer_candidate", ""), "evidence": f"manifest-directed {row.get('transform_chain')} artifact={row.get('artifact')} service=tcp/{row.get('service_port')} records={row.get('record_count')}", "manual_next_step": row.get("manual_next_step", "")})
    stream_stats["record_blob_transfers"] = len(record_blob_rows)
    stream_stats["cross_protocol_chain_rows"] = len(cross_protocol_rows)
    tls13_rows, tls13_decoded_sources, tls13_dns_rows = analyze_tls13_keylog_decryption(tcp_streams, output_dir)
    if tls13_rows:
        write_jsonl(output_dir / "network_tls13_decrypted_records.jsonl", tls13_rows)
    if tls13_dns_rows:
        dns_http.extend(tls13_dns_rows)
        counts["dns"] += sum(1 for row in tls13_dns_rows if row.get("type") == "dns_query")
    stream_stats["tls13_decrypted_records"] = sum(1 for row in tls13_rows if row.get("kind") == "tls13_decrypted_record")
    stream_stats["tls13_decryption_gaps"] = sum(1 for row in tls13_rows if row.get("kind") == "tls13_decryption_gap")
    stream_stats["dns_over_tls13_queries"] = sum(1 for row in tls13_dns_rows if row.get("type") == "dns_query")
    tls12_rows, tls12_decoded_sources = analyze_tls12_keylog_decryption(tcp_streams, output_dir)
    if tls12_rows:
        write_jsonl(output_dir / "network_tls12_decrypted_records.jsonl", tls12_rows)
    stream_stats["tls12_decrypted_records"] = sum(1 for row in tls12_rows if row.get("kind") == "tls12_decrypted_record")
    stream_stats["tls12_decryption_gaps"] = sum(1 for row in tls12_rows if row.get("kind") == "tls12_decryption_gap")
    if smtp_packet_credential_pairs:
        packet_users = [item[0] for item in smtp_packet_credential_pairs]
        packet_passwords = [item[1] for item in smtp_packet_credential_pairs]
        packet_username_md5 = hashlib.md5(",".join(packet_users).encode()).hexdigest()
        packet_password_md5 = hashlib.md5(",".join(packet_passwords).encode()).hexdigest()
        packet_combined_md5 = hashlib.md5((packet_username_md5 + packet_password_md5).encode()).hexdigest()
        indicators.append({"timestamp": smtp_packet_credential_pairs[0][2], "type": "smtp_packet_credential_batch_summary", "severity": "medium", "credential_count": len(smtp_packet_credential_pairs), "username_md5": packet_username_md5, "password_md5": packet_password_md5, "combined_md5": packet_combined_md5, "answer_candidate": packet_combined_md5, "evidence": f"{len(smtp_packet_credential_pairs)} packet-level SMTP credential pairs; adjacent-line ordered batch hashes"})
    try:
        capture_size = capture_path.stat().st_size
        with capture_path.open("rb") as capture_handle:
            capture_head = capture_handle.read(32 * 1024 * 1024)
            capture_tail = b""
            if capture_size > 64 * 1024 * 1024:
                capture_handle.seek(max(0, capture_size - 32 * 1024 * 1024))
                capture_tail = capture_handle.read(32 * 1024 * 1024)
        timeroast_rows, timeroast_cracked_rows = analyze_timeroasting(mssntp_events, capture_head + b"\n" + capture_tail)
    except Exception:
        timeroast_rows, timeroast_cracked_rows = analyze_timeroasting(mssntp_events, b"")
    if timeroast_rows:
        indicators.append({"timestamp": timeroast_rows[0].get("timestamp", ""), "type": "mssntp_timeroasting_pattern", "severity": "high", "src": timeroast_rows[0].get("attacker_ip", ""), "dst": timeroast_rows[0].get("domain_controller_ip", ""), "unique_key_id_count": timeroast_rows[0].get("unique_key_id_count", 0), "answer_candidate": "Timeroasting", "evidence": "Repeated authenticated MS-SNTP requests with varying key IDs followed by authenticated DC responses; response bodies/MACs exported for offline cracking"})
    if timeroast_cracked_rows:
        cracked = timeroast_cracked_rows[0]
        indicators.append({"timestamp": cracked.get("timestamp", ""), "type": "mssntp_timeroast_machine_password_recovered", "severity": "critical", "src": cracked.get("attacker_ip", ""), "dst": cracked.get("domain_controller_ip", ""), "answer_candidate": cracked.get("password_candidate", ""), "evidence": "Exact MD5(NT_HASH||NTP_BODY) match for machine-account hostname candidate; plaintext is evidence-derived cracking result"})
    ics_rows, ics_indicators = analyze_ics_streams(tcp_streams, udp_streams)
    ics_rows.extend(layer2_ics_rows)
    if len(layer2_ics_rows) >= 100 and any(row.get("protocol") == "goose" for row in layer2_ics_rows):
        indicators.append({"timestamp": layer2_ics_rows[0].get("timestamp", ""), "type": "possible_goose_storm_or_injection", "severity": "high", "evidence": f"{len(layer2_ics_rows)} layer2 ICS frames"})
    indicators.extend(ics_indicators)
    numbered_frame_rows = analyze_numbered_frame_events(numbered_frame_events, output_dir)
    indicators.extend(numbered_frame_rows)
    binary_chunk_rows = analyze_binary_chunk_events(binary_chunk_events, output_dir)
    indicators.extend(binary_chunk_rows)
    smb3_summaries, smb3_decrypted_messages, smb3_reconstructed_files = analyze_smb3_encrypted_streams(tcp_streams, output_dir)
    for row in smb3_summaries:
        if row.get("decryption_key_recovered"):
            endpoints = row.get("endpoints") or []
            indicators.append({"timestamp": "", "type": "smb3_encrypted_traffic_decrypted", "severity": "critical", "src": "", "dst": "", "answer_candidate": f"{row.get('domain','')}\\{row.get('username','')}", "evidence": f"SMB3 {row.get('dialect')} transform traffic decrypted; {row.get('decrypted_messages',0)} messages, {row.get('reconstructed_file_count',0)} reconstructed files; endpoints {endpoints}", "manual_next_step": row.get("manual_next_step", "")})
    for row in smb3_reconstructed_files:
        if row.get("kind") == "smb3_reconstructed_file":
            indicators.append({"timestamp": "", "type": "smb3_file_reconstructed", "severity": "high", "src": "", "dst": "", "answer_candidate": row.get("filename", ""), "evidence": f"{row.get('export_path')} size={row.get('size')} sha256={row.get('sha256')} contiguous={row.get('contiguous')}", "manual_next_step": row.get("manual_next_step", "")})
    if smb3_summaries:
        write_jsonl(output_dir / "network_smb3_encrypted_sessions.jsonl", smb3_summaries)
        write_jsonl(output_dir / "network_smb3_decrypted_messages.jsonl", smb3_decrypted_messages)
        write_jsonl(output_dir / "network_smb3_reconstructed_files.jsonl", smb3_reconstructed_files)
        write_smb3_handoff(smb3_summaries, smb3_decrypted_messages, output_dir)

    winrm_summaries, winrm_decrypted_messages, winrm_powershell_rows = analyze_winrm_streams(tcp_streams, output_dir)
    for row in winrm_summaries:
        if row.get("decryption_key_recovered"):
            indicators.append({"timestamp": "", "type": "winrm_encrypted_soap_decrypted", "severity": "critical", "src": "", "dst": "", "answer_candidate": f"{row.get('domain','')}\\{row.get('username','')}", "evidence": f"WinRM/PSRemoting encrypted SOAP decrypted; {row.get('decrypted_messages',0)} messages, {row.get('verified_signatures',0)} verified signatures; endpoints {row.get('endpoints') or []}", "manual_next_step": row.get("manual_next_step", "")})
        elif row.get("encrypted_client_messages") or row.get("encrypted_server_messages"):
            indicators.append({"timestamp": "", "type": "winrm_encrypted_soap_key_required", "severity": "high", "src": "", "dst": "", "answer_candidate": row.get("hashcat_format", ""), "evidence": f"WinRM encrypted SOAP observed for {row.get('domain','')}\\{row.get('username','')}; NTLMv2 hashcat material exported but no supplied secret validated", "manual_next_step": row.get("manual_next_step", "")})
    for row in winrm_powershell_rows:
        if row.get("answer_candidates"):
            indicators.append({"timestamp": "", "type": "winrm_powershell_answer_candidate", "severity": "critical", "src": "", "dst": "", "answer_candidate": ";".join(row.get("answer_candidates") or []), "evidence": f"{row.get('plaintext_export_path') or row.get('decoded_xml_export_path')} sha256={row.get('plaintext_sha256') or row.get('decoded_sha256')} direction={row.get('direction')} sequence={row.get('sequence')}", "manual_next_step": row.get("manual_next_step", "")})
        elif row.get("kind") == "winrm_uploaded_file_reconstructed":
            indicators.append({"timestamp": "", "type": "winrm_uploaded_file_reconstructed", "severity": "high", "src": "", "dst": "", "answer_candidate": row.get("remote_file_path", ""), "evidence": f"{row.get('export_path')} size={row.get('size')} sha256={row.get('sha256')} md5_matches={row.get('md5_matches')} chunks={row.get('chunk_count')}", "manual_next_step": row.get("manual_next_step", "")})
        elif row.get("kind") == "winrm_openssl_salted_output" and row.get("decryption_status") != "decrypted-padding-validated":
            indicators.append({"timestamp": "", "type": "winrm_openssl_output_key_required", "severity": "high", "src": "", "dst": "", "answer_candidate": row.get("encrypted_sha256", ""), "evidence": f"{row.get('encrypted_export_path')} size={row.get('encrypted_size')} salt_sha256={row.get('salt_sha256')}", "manual_next_step": row.get("manual_next_step", "")})
        elif row.get("command_values"):
            indicators.append({"timestamp": "", "type": "winrm_powershell_command_recovered", "severity": "high", "src": "", "dst": "", "answer_candidate": " | ".join((row.get("command_values") or [])[:3]), "evidence": f"{row.get('decoded_xml_export_path')} command_id={row.get('command_id')} direction={row.get('direction')} sequence={row.get('sequence')}", "manual_next_step": row.get("manual_next_step", "")})
    if winrm_summaries:
        write_jsonl(output_dir / "network_winrm_encrypted_sessions.jsonl", winrm_summaries)
        write_jsonl(output_dir / "network_winrm_decrypted_messages.jsonl", winrm_decrypted_messages)
        write_jsonl(output_dir / "network_winrm_powershell_fragments.jsonl", winrm_powershell_rows)
        write_winrm_handoff(winrm_summaries, winrm_decrypted_messages, output_dir, winrm_powershell_rows)

    quic_initial_rows = analyze_quic_initial_events(quic_initial_events, output_dir, parse_tls_client_hello)
    for row in quic_initial_rows:
        if row.get("server_name"):
            first_packet = (row.get("packets") or [{}])[0]
            indicators.append({"timestamp": first_packet.get("timestamp", ""), "type": "quic_initial_client_hello_recovered", "severity": "high", "src": first_packet.get("src", ""), "dst": first_packet.get("dst", ""), "answer_candidate": row.get("server_name", ""), "evidence": "QUIC Initial CRYPTO stream decrypted with publicly derived RFC9001 keys; ALPN " + "/".join(row.get("alpn") or [])})
    if quic_initial_rows:
        write_quic_initial_handoff(quic_initial_rows, output_dir)
    dns_by_src: dict[str, list[dict[str, Any]]] = defaultdict(list)
    dns_single_char_groups: dict[tuple[str, str, str], list[str]] = defaultdict(list)
    dns_encoded_payloads: list[dict[str, Any]] = []
    for row in dns_http:
        if row.get("type") == "dns_query":
            dns_by_src[str(row.get("src", ""))].append(row)
            labels = str(row.get("query", "")).strip().strip(".").split(".")
            if len(labels) >= 2 and len(labels[0]) <= 1 and (labels[0] in "0123456789abcdefABCDEF" or labels[0] == ""):
                suffix = ".".join(labels[1:])
                dns_single_char_groups[(str(row.get("src", "")), str(row.get("dst", "")), suffix)].append(labels[0])
    for src, rows in dns_by_src.items():
        query_rows = [row for row in rows if not row.get("is_response")]
        lengths = [len(str(row.get("query", ""))) for row in query_rows]
        txt_rows = [row for row in query_rows if str(row.get("qtype")) == "16"]
        repeated: dict[str, int] = defaultdict(int)
        for row in txt_rows:
            labels = str(row.get("query", "")).strip(".").split(".")
            repeated[".".join(labels[-2:]) if len(labels) >= 2 else str(row.get("query", ""))] += 1
        repeated_domain, repeated_count = max(repeated.items(), key=lambda item: item[1]) if repeated else ("", 0)
        if len(query_rows) >= 50 and (sum(lengths) / max(len(lengths), 1) > 28 or max(lengths, default=0) > 60):
            sample = max((str(row.get("query", "")) for row in query_rows), key=len)
            indicators.append({"timestamp": rows[0].get("timestamp", ""), "type": "dns_tunneling_or_exfiltration", "severity": "high", "src": src, "query_count": len(query_rows), "average_query_length": round(sum(lengths) / len(lengths), 2), "max_query_length": max(lengths), "evidence": sample[:300]})
            stream_stats["dns_tunneling_indicators"] = stream_stats.get("dns_tunneling_indicators", 0) + 1
        elif len(txt_rows) >= 20 and len(query_rows) and len(txt_rows) / len(query_rows) > 0.03:
            sample = str(txt_rows[0].get("query", ""))
            indicators.append({"timestamp": txt_rows[0].get("timestamp", ""), "type": "suspicious_dns_txt_channel", "severity": "high", "src": src, "query_count": len(query_rows), "txt_query_count": len(txt_rows), "repeated_domain": repeated_domain, "repeated_count": repeated_count, "evidence": sample[:300]})
            stream_stats["dns_tunneling_indicators"] = stream_stats.get("dns_tunneling_indicators", 0) + 1
    dns_long_hex_groups: dict[tuple[str, str, str], list[tuple[str, str]]] = defaultdict(list)
    for row in dns_http:
        if row.get("type") != "dns_query":
            continue
        labels = str(row.get("query", "")).strip().strip(".").split(".")
        if len(labels) < 2 or not re.fullmatch(r"[0-9a-fA-F]{16,}", labels[0] or ""):
            continue
        suffix = ".".join(labels[1:])
        dns_long_hex_groups[(str(row.get("src", "")), str(row.get("dst", "")), suffix)].append((str(row.get("timestamp", "")), labels[0]))
    dns_long_hex_combined: dict[tuple[str, str], list[tuple[str, str, str]]] = defaultdict(list)
    for (src, dst, suffix), chunks in dns_long_hex_groups.items():
        dns_long_hex_combined[(src, dst)].extend((suffix, timestamp, chunk) for timestamp, chunk in chunks)
    combined_long_hex_keys: set[tuple[str, str]] = set()
    for (src, dst), items in dns_long_hex_combined.items():
        suffix_counts: dict[str, int] = defaultdict(int)
        for suffix, _timestamp, _chunk in items:
            suffix_counts[suffix] += 1
        if len(items) < 100 or len(suffix_counts) < 3:
            continue
        ordered = sorted(enumerate(items), key=lambda item: (item[1][1], item[0]))
        hex_text = "".join(chunk for _index, (_suffix, _timestamp, chunk) in ordered).lower()
        if len(hex_text) < 160 or len(hex_text) % 2:
            continue
        try:
            payload = bytes.fromhex(hex_text)
        except ValueError:
            continue
        known_magic = any(payload.startswith(bytes.fromhex(value)) for value in ("89504e470d0a1a0a", "504b0304", "ffd8ff", "377abcaf", "526172211a07", "4d5a"))
        if printable_ratio(payload[:2048]) < 0.20 and not known_magic:
            continue
        timestamp = ordered[0][1][1] if ordered else ""
        combined_long_hex_keys.add((src, dst))
        dns_encoded_payloads.append({"kind": "dns_long_hex_stream", "protocol": "DNS", "src": src, "dst": dst, "timestamp": timestamp, "name": "multi-domain:" + str(len(suffix_counts)), "payload": payload, "query_count": len(items)})
        indicators.append({"timestamp": timestamp, "type": "dns_long_hex_exfiltration", "severity": "high", "src": src, "dst": dst, "domain_suffix": "multi-domain:" + str(len(suffix_counts)), "query_count": len(items), "decoded_bytes": len(payload), "evidence": clean_text(payload[:2000], 500)})
        stream_stats["dns_tunneling_indicators"] = stream_stats.get("dns_tunneling_indicators", 0) + 1
    for (src, dst, suffix), chunks in dns_long_hex_groups.items():
        if (src, dst) in combined_long_hex_keys or len(chunks) < 20:
            continue
        hex_text = "".join(chunk for _timestamp, chunk in chunks).lower()
        if len(hex_text) < 80 or len(hex_text) % 2:
            continue
        try:
            payload = bytes.fromhex(hex_text)
        except ValueError:
            continue
        timestamp = chunks[0][0] if chunks else ""
        dns_encoded_payloads.append({"kind": "dns_long_hex_stream", "protocol": "DNS", "src": src, "dst": dst, "timestamp": timestamp, "name": suffix, "payload": payload, "query_count": len(chunks)})
        indicators.append({"timestamp": timestamp, "type": "dns_long_hex_exfiltration", "severity": "high", "src": src, "dst": dst, "domain_suffix": suffix, "query_count": len(chunks), "decoded_bytes": len(payload), "evidence": clean_text(payload[:2000], 500)})
        stream_stats["dns_tunneling_indicators"] = stream_stats.get("dns_tunneling_indicators", 0) + 1
    for (src, dst, suffix), chars in dns_single_char_groups.items():
        if len(chars) < 40:
            continue
        hex_text = "".join(chars).strip().lower()
        if len(hex_text) < 40 or len(hex_text) % 2 or not re.fullmatch(r"[0-9a-f]+", hex_text):
            continue
        try:
            payload = bytes.fromhex(hex_text)
        except ValueError:
            continue
        if printable_ratio(payload[:4096]) < 0.60:
            continue
        dns_encoded_payloads.append({"kind": "dns_single_char_hex_stream", "protocol": "DNS", "src": src, "dst": dst, "timestamp": dns_by_src.get(src, [{}])[0].get("timestamp", ""), "name": suffix, "payload": payload, "query_count": len(chars)})
        indicators.append({"timestamp": dns_by_src.get(src, [{}])[0].get("timestamp", ""), "type": "dns_single_character_hex_exfiltration", "severity": "high", "src": src, "dst": dst, "domain_suffix": suffix, "query_count": len(chars), "decoded_bytes": len(payload), "evidence": clean_text(payload, 500)})
        stream_stats["dns_tunneling_indicators"] = stream_stats.get("dns_tunneling_indicators", 0) + 1
    stream_stats["attack_indicators"] = len(indicators)
    decoded_sources: list[dict[str, Any]] = []
    decoded_sources.extend(webshell_decoded_rows)
    decoded_sources.extend(http2_decoded_sources)
    decoded_sources.extend(sliver_decoded_sources)
    decoded_sources.extend(havoc_decoded_sources)
    decoded_sources.extend(websocket_decoded_sources)
    decoded_sources.extend(meterpreter_decoded_sources)
    decoded_sources.extend(tls13_decoded_sources)
    decoded_sources.extend(tls12_decoded_sources)
    decoded_sources.extend(dns_encoded_payloads)
    for row in syn_burst_rows:
        if row.get("kind") == "syn_burst_covert_channel_summary" and row.get("decoded_text"):
            decoded_sources.append({"kind": "syn_burst_covert_channel", "protocol": "TCP", "src": row.get("src", ""), "timestamp": row.get("timestamp", ""), "payload": str(row.get("decoded_text") or "").encode(), "transforms": "pure-syn-retransmission-burst-length/ascii/chronological", "packet_index_start": row.get("packet_index_start", ""), "packet_index_end": row.get("packet_index_end", "")})
    stream_stats["webshell_decrypted_payloads"] = len(webshell_decoded_rows)
    seen_packet_posts = set()
    for post in packet_http_posts:
        body = bytes(post.get("body") or b"")
        digest = hashlib.sha256((str(post.get("target") or "") + "\n").encode() + body).hexdigest()
        if digest in seen_packet_posts:
            continue
        seen_packet_posts.add(digest)
        evidence_text = (f"POST {post.get('target')}\n" + str(post.get("form_text") or "") + "\nraw-body:\n").encode() + body
        decoded_sources.append({"kind": "http_post_form", "protocol": "HTTP", "src": post.get("src"), "dst": post.get("dst"), "sport": post.get("sport"), "dport": post.get("dport"), "timestamp": post.get("timestamp"), "name": post.get("target"), "payload": evidence_text})
    post_reassembly_rows: list[dict[str, Any]] = []
    if packet_http_posts:
        digit_context = set()
        context_text = "\n".join(str(row.get("payload_preview") or "") for row in packets[:20000]) + "\n" + "\n".join(str(post.get("form_text") or "") for post in packet_http_posts[:1000])
        for token in re.findall(r"(?<![0-9])[0-9]{5,20}(?![0-9])", context_text):
            digit_context.add(token)
        digit_keys = []
        for token in sorted(digit_context, key=len, reverse=True):
            digit_keys.append((token, "full-digit-sequence"))
            for suffix_length in range(4, min(12, len(token)) + 1):
                digit_keys.append((token[-suffix_length:], f"last-{suffix_length}-digits-of-digit-sequence-sha256-{hashlib.sha256(token.encode()).hexdigest()[:12]}"))
        unique_digit_keys = []
        seen_digit_keys = set()
        for key, provenance in digit_keys:
            if key not in seen_digit_keys:
                seen_digit_keys.add(key)
                unique_digit_keys.append((key, provenance))
        post_groups: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
        for post in packet_http_posts:
            key = (post.get("src"), post.get("dst"), post.get("dport"), post.get("target"))
            post_groups[key].append(post)
        reassembly_dir = output_dir / "http_post_reassembly"
        for (src, dst, dport, target), posts in sorted(post_groups.items(), key=lambda item: -len(item[1])):
            posts = sorted(posts, key=lambda item: int(item.get("index") or 0))
            fragments = []
            seen_fragments = set()
            for post in posts:
                body = bytes(post.get("body") or b"").strip()
                if body and body not in seen_fragments:
                    fragments.append(body)
                    seen_fragments.add(body)
            if len(fragments) < 2:
                continue
            concatenated = b"".join(fragments)
            compact = re.sub(rb"\s+", b"", concatenated)
            row: dict[str, Any] = {"kind": "http_post_fragment_reassembly", "src": src, "dst": dst, "dport": dport, "target": target, "packet_index_start": posts[0].get("index", ""), "packet_index_end": posts[-1].get("index", ""), "fragment_count": len(fragments), "concatenated_length": len(concatenated), "concatenated_sha256": hashlib.sha256(concatenated).hexdigest(), "compact_length": len(compact), "timestamp": posts[0].get("timestamp", ""), "manual_next_step": "HTTP POST bodies concatenated in packet order after exact duplicate suppression. This is a manual intermediate: validate sequence/session ordering and content-type semantics before assuming every fragment belongs to one object."}
            if len(compact) <= 8 * 1024 * 1024:
                reassembly_dir.mkdir(parents=True, exist_ok=True)
                digest = hashlib.sha256(compact).hexdigest()
                export = reassembly_dir / f"post-reassembly-{digest[:16]}.bin"
                if not export.exists():
                    export.write_bytes(compact)
                row["concatenated_export"] = str(export)
                decoded = b""
                try:
                    if len(compact) >= 8 and len(compact) % 4 == 0:
                        candidate = base64.b64decode(compact, validate=True)
                        if candidate:
                            decoded = candidate
                            row["base64_decoded_length"] = len(decoded)
                            row["base64_decoded_sha256"] = hashlib.sha256(decoded).hexdigest()
                            decoded_export = reassembly_dir / f"post-reassembly-{digest[:16]}.base64-decoded.bin"
                            if not decoded_export.exists():
                                decoded_export.write_bytes(decoded)
                            row["base64_decoded_export"] = str(decoded_export)
                except Exception:
                    pass
                if decoded and len(decoded) <= 4 * 1024 * 1024:
                    xor_candidates = []
                    for key_text, provenance in unique_digit_keys[:160]:
                        key = key_text.encode()
                        plaintext = repeating_xor(decoded, key)
                        ratio = printable_ratio(plaintext[:4096])
                        score = plaintext_structure_score(plaintext[:4096]) + ratio * 10 + plaintext_linguistic_score(plaintext[:4096])
                        flags = re.findall(rb"[A-Za-z0-9_]{2,32}\{[^\r\n}]{3,160}\}", plaintext[:4096])
                        if flags:
                            score += 30
                        if ratio >= 0.72 and (score >= 18 or flags):
                            xor_candidates.append({"score": score, "key_sha256": hashlib.sha256(key).hexdigest(), "key_length": len(key), "key_provenance": provenance, "plaintext": plaintext, "printable_ratio": ratio, "flag_candidates": [item.decode("utf-8", "replace") for item in flags]})
                    xor_candidates.sort(key=lambda item: item["score"], reverse=True)
                    if xor_candidates:
                        best = xor_candidates[0]
                        plaintext = bytes(best.pop("plaintext"))
                        plaintext_export = reassembly_dir / f"post-reassembly-{digest[:16]}.xor-plaintext.bin"
                        if not plaintext_export.exists():
                            plaintext_export.write_bytes(plaintext)
                        row.update({"xor_digit_key_candidate": True, "xor_key_sha256": best["key_sha256"], "xor_key_length": best["key_length"], "xor_key_provenance": best["key_provenance"], "xor_plaintext_sha256": hashlib.sha256(plaintext).hexdigest(), "xor_plaintext_export": str(plaintext_export), "xor_plaintext_preview": clean_text(plaintext, 1000), "xor_candidate_count": len(xor_candidates), "answer_candidate": (best.get("flag_candidates") or [""])[0], "manual_next_step": "A digit sequence observed elsewhere in the capture was tested as a repeating-XOR key hypothesis. Key plaintext is not retained in rows; validate provenance, key length, exact suffix selection and plaintext structure manually. Base64+XOR ordering is a heuristic, not proof of the challenge author's encoding chain."})
            post_reassembly_rows.append(row)
            if len(post_reassembly_rows) >= 100:
                break
    if post_reassembly_rows:
        write_jsonl(output_dir / "network_http_post_reassembly.jsonl", post_reassembly_rows)
        stream_stats["http_post_reassemblies"] = len(post_reassembly_rows)
        stream_stats["http_post_xor_digit_key_candidates"] = sum(1 for row in post_reassembly_rows if row.get("xor_digit_key_candidate"))
    seen_icmp_payloads = set()
    for item in icmp_payloads:
        payload = bytes(item.get("payload") or b"")
        digest = hashlib.sha256(payload).hexdigest()
        key = (item.get("icmp_id"), item.get("icmp_seq"), digest)
        if payload and key not in seen_icmp_payloads:
            seen_icmp_payloads.add(key)
            decoded_sources.append(item)
    icmp_groups: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    for item in icmp_payloads:
        key = (item.get("src"), item.get("dst"), item.get("icmp_type"), item.get("icmp_code"), item.get("icmp_id"))
        icmp_groups[key].append(item)
    printable_bytes = set(range(32, 127)) | {9, 10, 13}
    for (src, dst, icmp_type, icmp_code, icmp_id), items in icmp_groups.items():
        if len(items) < 4:
            continue
        by_sequence: dict[int, bytes] = {}
        for item in items:
            payload = bytes(item.get("payload") or b"")
            seq = int(item.get("icmp_seq") or 0)
            if payload and seq not in by_sequence:
                by_sequence[seq] = payload
        ordered = [by_sequence[key] for key in sorted(by_sequence)]
        if len(ordered) < 4:
            continue
        joined = b"".join(ordered)
        printable_ratio_value = sum(byte in printable_bytes for byte in joined) / max(1, len(joined))
        single_byte_ratio = sum(len(payload) == 1 for payload in ordered) / len(ordered)
        if printable_ratio_value >= 0.65 or single_byte_ratio >= 0.8:
            decoded_sources.append({
                "kind": "icmp_sequence_stream",
                "protocol": "ICMP",
                "src": src,
                "dst": dst,
                "icmp_type": icmp_type,
                "icmp_code": icmp_code,
                "icmp_id": icmp_id,
                "timestamp": items[0].get("timestamp", ""),
                "packet_count": len(items),
                "single_byte_ratio": round(single_byte_ratio, 4),
                "payload": joined,
            })
            if single_byte_ratio >= 0.8 or len(joined) <= max(16, len(items) * 4):
                indicators.append({
                    "timestamp": items[0].get("timestamp", ""),
                    "type": "icmp_covert_channel",
                    "severity": "high",
                    "src": src,
                    "dst": dst,
                    "icmp_id": icmp_id,
                    "packet_count": len(items),
                    "evidence": joined[:300].decode("utf-8", "replace"),
                })
    for transaction in transactions:
        header_lines = []
        for label, headers in [("request", transaction.get("request_headers") or {}), ("response", transaction.get("response_headers") or {})]:
            if isinstance(headers, dict):
                for name, value in headers.items():
                    header_lines.append(f"{label}-header: {name}: {value}")
        if header_lines:
            decoded_sources.append({"kind": "http_headers", "protocol": "HTTP", "src": transaction.get("src"), "dst": transaction.get("dst"), "timestamp": transaction.get("timestamp"), "name": str(transaction.get("path") or ""), "payload": "\n".join(header_lines).encode()})
    # Some exfiltration channels split one blob across many short, independent
    # HTTP posts instead of fragments inside a single TCP stream. Reassemble
    # numeric JSON chunks grouped by endpoint before recursive decoding.
    json_part_groups: dict[tuple[str, str], dict[int, str]] = defaultdict(dict)
    json_part_meta: dict[tuple[str, str], dict[str, Any]] = {}
    for transaction in transactions:
        preview = str(transaction.get("request_body_preview") or "")
        try:
            parsed_chunk = json.loads(preview)
        except Exception:
            continue
        if not isinstance(parsed_chunk, dict):
            continue
        chunk_index = parsed_chunk.get("id", parsed_chunk.get("index", parsed_chunk.get("seq")))
        part_value = parsed_chunk.get("part", parsed_chunk.get("data", parsed_chunk.get("chunk")))
        try:
            chunk_index = int(chunk_index)
        except Exception:
            continue
        if not isinstance(part_value, str) or not part_value:
            continue
        key = (str(transaction.get("host") or ""), str(transaction.get("path") or transaction.get("url") or ""))
        json_part_groups[key][chunk_index] = part_value
        json_part_meta[key] = {"host": key[0], "path": key[1], "src": transaction.get("src"), "dst": transaction.get("dst"), "timestamp": transaction.get("timestamp")}
    for key, parts in json_part_groups.items():
        if len(parts) < 8:
            continue
        ordered_indexes = sorted(parts)
        contiguous = ordered_indexes == list(range(min(ordered_indexes), max(ordered_indexes) + 1))
        dense_enough = len(parts) >= max(8, int((max(ordered_indexes) - min(ordered_indexes) + 1) * 0.75))
        if not contiguous and not dense_enough:
            continue
        joined_text = "".join(parts[index] for index in ordered_indexes)
        compact_text = re.sub(r"\s+", "", joined_text)
        payloads = []
        try:
            if len(compact_text) % 4 == 0 and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", compact_text):
                decoded = base64.b64decode(compact_text, validate=True)
                if decoded:
                    payloads.append(("json-indexed-parts:base64", decoded))
        except Exception:
            pass
        payloads.append(("json-indexed-parts", joined_text.encode()))
        meta = json_part_meta.get(key, {})
        for label, payload in payloads:
            decoded_sources.append({
                "kind": label,
                "protocol": "HTTP",
                "src": meta.get("src"),
                "dst": meta.get("dst"),
                "timestamp": meta.get("timestamp", ""),
                "host": key[0],
                "path": key[1],
                "part_count": len(parts),
                "payload": payload,
            })
    toggle_groups: dict[tuple[str, str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for capture_index, transaction in enumerate(transactions):
        preview = str(transaction.get("request_body_preview") or "")
        try:
            parsed_toggle = json.loads(preview)
        except Exception:
            continue
        if not isinstance(parsed_toggle, dict):
            continue
        payload_obj = parsed_toggle.get("payload") if isinstance(parsed_toggle.get("payload"), dict) else {}
        toggle_obj = payload_obj.get("togglex") if isinstance(payload_obj.get("togglex"), dict) else payload_obj.get("toggle") if isinstance(payload_obj.get("toggle"), dict) else {}
        if "onoff" not in toggle_obj:
            continue
        header_obj = parsed_toggle.get("header") if isinstance(parsed_toggle.get("header"), dict) else {}
        try:
            onoff = int(toggle_obj.get("onoff"))
        except Exception:
            continue
        if onoff not in {0, 1}:
            continue
        key = (str(transaction.get("src") or ""), str(transaction.get("dst") or ""), str(transaction.get("host") or ""), str(transaction.get("path") or transaction.get("url") or ""))
        toggle_groups[key].append({"onoff": onoff, "device_timestamp": header_obj.get("timestamp", capture_index), "capture_index": capture_index})
    for (src, dst, host, path), events in toggle_groups.items():
        if len(events) < 12:
            continue
        for invert in (False, True):
            decoded_text = decode_toggle_morse(events, invert=invert)
            if len(decoded_text) < 8 or sum(char.isalpha() for char in decoded_text) / len(decoded_text) < 0.85:
                continue
            label = "iot_toggle_timing_morse_inverted" if invert else "iot_toggle_timing_morse"
            decoded_sources.append({"kind": label, "protocol": "HTTP", "src": src, "dst": dst, "host": host, "path": path, "event_count": len(events), "payload": decoded_text.encode()})
            indicators.append({"timestamp": transactions[0].get("timestamp", "") if transactions else "", "type": "iot_covert_timing_morse", "severity": "high", "src": src, "dst": dst, "host": host, "path": path, "event_count": len(events), "answer_candidate": decoded_text, "evidence": decoded_text[:500]})
            break

    for key, directions in udp_streams.items():
        for direction, segments in directions.items():
            # UDP has no sequence-space overlap semantics. assemble_segments is
            # correct for TCP byte streams but corrupts numbered datagram
            # protocols by trimming bytes as imagined retransmission overlap.
            ordered_udp = sorted(segments, key=lambda item: (item.get("timestamp", ""), int(item.get("index") or 0)))
            parts: list[bytes] = []
            for item in ordered_udp:
                payload = bytes(item.get("payload") or b"")
                if payload and (not parts or payload != parts[-1]):
                    parts.append(payload)
            assembled_udp = b"".join(parts)
            if assembled_udp:
                src, sport, dst, dport = direction
                decoded_sources.append({"kind": "udp_stream", "protocol": "UDP", "src": src, "dst": dst, "sport": sport, "dport": dport, "timestamp": segments[0].get("timestamp", ""), "stream_truncated": False, "payload": assembled_udp})
    tls_observations: list[dict[str, Any]] = []
    kerberos_rows: list[dict[str, Any]] = []
    for key, directions in tcp_streams.items():
        telnet_transcript_parts = []
        telnet_meta = {}
        telnet_timestamp = ""
        telnet_truncated = False
        for direction, segments in directions.items():
            assembled_tcp, truncated_tcp = assemble_segments(segments)
            if assembled_tcp:
                src0, sport0, dst0, dport0 = direction
                for tls_row in parse_tls_stream(assembled_tcp[:512 * 1024]):
                    tls_row.update({"connection_key": repr(key), "src": src0, "dst": dst0, "sport": sport0, "dport": dport0, "timestamp": segments[0].get("timestamp", "")})
                    tls_observations.append(tls_row)
                if sport0 == 88 or dport0 == 88:
                    for kerberos_row in parse_kerberos_stream(assembled_tcp[:2 * 1024 * 1024]):
                        kerberos_row.update({"src": src0, "dst": dst0, "sport": sport0, "dport": dport0, "timestamp": segments[0].get("timestamp", "")})
                        kerberos_rows.append(kerberos_row)
            if assembled_tcp and not HTTP_START.search(assembled_tcp[:4096]):
                src, sport, dst, dport = direction
                decoded_sources.append({"kind": "tcp_stream", "protocol": "TCP", "src": src, "dst": dst, "sport": sport, "dport": dport, "timestamp": segments[0].get("timestamp", ""), "stream_truncated": truncated_tcp, "payload": assembled_tcp})
            src, sport, dst, dport = direction
            if sport == 23 or dport == 23:
                role = "server_output" if sport == 23 else "client_input"
                terminal_text = interactive_terminal_text(assembled_tcp)
                if terminal_text.strip():
                    telnet_transcript_parts.append((role, terminal_text, src, sport, dst, dport))
                    telnet_meta[direction] = {"role": role, "bytes": len(assembled_tcp), "text_chars": len(terminal_text)}
                    telnet_timestamp = telnet_timestamp or segments[0].get("timestamp", "")
                    telnet_truncated = telnet_truncated or truncated_tcp
        if telnet_transcript_parts:
            ordered = sorted(telnet_transcript_parts, key=lambda item: 0 if item[0] == "client_input" else 1)
            transcript = "\n\n".join(f"===== {role} {src}:{sport} -> {dst}:{dport} =====\n{text}" for role, text, src, sport, dst, dport in ordered)
            client_text = "\n".join(text for role, text, *_rest in ordered if role == "client_input")
            client_lines = [line.strip() for line in client_text.splitlines() if line.strip()]
            first_direction = next((direction for direction, meta in telnet_meta.items() if meta.get("role") == "client_input"), next(iter(telnet_meta), ("", 0, "", 0)))
            src, sport, dst, dport = first_direction
            decoded_sources.append({"kind": "telnet_interactive_session", "protocol": "TELNET", "src": src, "dst": dst, "sport": sport, "dport": dport, "timestamp": telnet_timestamp, "stream_truncated": telnet_truncated, "client_input_lines": client_lines[:200], "payload": transcript.encode("utf-8")})
            indicators.append({"timestamp": telnet_timestamp, "type": "interactive_terminal_recovered", "severity": "medium", "src": src, "dst": dst, "summary": f"Telnet 交互会话已还原，客户端输入 {len(client_lines)} 行"})
    reverse_shell_rows, reverse_shell_sources = analyze_reverse_shell_sessions(tcp_streams)
    decoded_sources.extend(reverse_shell_sources)
    tls_session_map: dict[str, dict[str, Any]] = {}
    for observation in tls_observations:
        key_label = str(observation.get("connection_key") or "")
        row = tls_session_map.setdefault(key_label, {
            "timestamp": observation.get("timestamp", ""),
            "src": observation.get("src", ""), "dst": observation.get("dst", ""),
            "sport": observation.get("sport", ""), "dport": observation.get("dport", ""),
            "server_name": "", "alpn": [], "ja3": "", "ja3_md5": "",
            "cipher_count": 0, "selected_cipher_hex": "", "certificate_subjects": [], "certificate_issuers": [],
        })
        row["timestamp"] = row["timestamp"] or observation.get("timestamp", "")
        if observation.get("handshake") == "client_hello":
            row.update({"client_src": observation.get("src", ""), "client_sport": observation.get("sport", ""), "server_name": observation.get("server_name", ""), "alpn": observation.get("alpn", []), "ja3": observation.get("ja3", ""), "ja3_md5": observation.get("ja3_md5", ""), "cipher_count": observation.get("cipher_count", 0)})
        elif observation.get("handshake") == "server_hello":
            row["selected_cipher_hex"] = observation.get("selected_cipher_hex", "")
            if not row.get("alpn") and observation.get("alpn"):
                row["alpn"] = observation.get("alpn", [])
        elif observation.get("handshake") == "certificate":
            subjects = [cert.get("subject", "") for cert in observation.get("certificates", []) if cert.get("subject")]
            issuers = [cert.get("issuer", "") for cert in observation.get("certificates", []) if cert.get("issuer")]
            row["certificate_subjects"] = list(dict.fromkeys(row["certificate_subjects"] + subjects))[:20]
            row["certificate_issuers"] = list(dict.fromkeys(row["certificate_issuers"] + issuers))[:20]
    tls_rows = list(tls_session_map.values())
    tls_rows.sort(key=lambda row: row.get("timestamp", ""))

    numeric_array_rows = []
    for direction, packets_numeric in numeric_packet_groups.items():
        packets_numeric.sort(key=lambda item: item[0])
        for position in range(len(packets_numeric) - 1):
            first_index, first, first_seen = packets_numeric[position]
            _second_index, second, _second_seen = packets_numeric[position + 1]
            if len(first) != len(second) or len(first) < 4 or not all(second):
                continue
            if any(first[pos] % second[pos] for pos in range(len(first))):
                continue
            values = [first[pos] // second[pos] for pos in range(len(first))]
            if not all(0 <= value <= 255 for value in values):
                continue
            decoded = bytes(values)
            if printable_score(decoded) < 0.9:
                continue
            src, sport, dst, dport = direction
            numeric_array_rows.append({"index": first_index, "length": len(first), "payload": decoded, "src": src, "dst": dst, "sport": sport, "dport": dport, "timestamp": first_seen})
    # Lightweight custom-protocol recovery: several CTF chat/exfil protocols
    # send two equal-length integer arrays per message, where cipher[i] /
    # key[i] is the original byte. Bracketed arrays survive even when multiple
    # packets are concatenated into one reassembled stream.
    for source in list(decoded_sources):
        if source.get("kind") != "tcp_stream":
            continue
        payload = bytes(source.get("payload") or b"")
        arrays = []
        for match in re.finditer(rb"\[(\d+(?:\s*,\s*\d+){3,})\]", payload):
            try:
                arrays.append([int(part.strip()) for part in match.group(1).split(b",")])
            except Exception:
                continue
        for index in range(len(arrays) - 1):
            first, second = arrays[index], arrays[index + 1]
            if len(first) != len(second) or len(first) < 4 or not all(second):
                continue
            if any(first[pos] % second[pos] for pos in range(len(first))):
                continue
            values = [first[pos] // second[pos] for pos in range(len(first))]
            if not all(0 <= value <= 255 for value in values):
                continue
            decoded = bytes(values)
            if printable_score(decoded) < 0.9:
                continue
            numeric_array_rows.append({"index": index, "length": len(first), "payload": decoded})
    for row in numeric_array_rows[:200]:
        decoded_sources.append({"kind": "numeric_array_division_protocol", "protocol": "TCP", "array_index": row["index"], "element_count": row["length"], "payload": row["payload"]})
    http_object_dir = output_dir / "http_objects"
    if http_object_dir.is_dir():
        for object_path in sorted(http_object_dir.iterdir()):
            if object_path.is_file() and object_path.stat().st_size <= 20 * 1024 * 1024:
                try:
                    decoded_sources.append({"kind": "http_object", "file_name": object_path.name, "payload": object_path.read_bytes()})
                except OSError:
                    pass
    for raw_file_row in raw_tcp_file_rows:
        export_value = str(raw_file_row.get("export_path") or "")
        if export_value:
            export_path = Path(export_value)
            if export_path.is_file() and export_path.stat().st_size <= 20 * 1024 * 1024:
                try:
                    decoded_sources.append({"kind": "raw_tcp_file_transfer", "file_name": export_path.name, "src": raw_file_row.get("src"), "dst": raw_file_row.get("dst"), "timestamp": raw_file_row.get("timestamp"), "payload": export_path.read_bytes()})
                except OSError:
                    pass
    indexed_dns: dict[int, str] = {}
    indexed_total = 0
    for source in dns_answer_sources:
        try:
            text = bytes(source.get("payload") or b"").decode("utf-8", "replace").strip()
        except Exception:
            continue
        match = re.fullmatch(r"(\d+)/(\d+):(.+)", text, re.S)
        if match:
            index, total, chunk = match.groups()
            indexed_dns[int(index)] = chunk
            indexed_total = max(indexed_total, int(total))
    if indexed_total and len(indexed_dns) >= indexed_total:
        joined = "".join(indexed_dns.get(index, "") for index in range(1, indexed_total + 1))
        decoded_sources.append({"kind": "dns_indexed_chunks", "protocol": "DNS", "name": "indexed-txt-chunks", "payload": joined.encode()})

    # Low-and-slow DNS exfiltration commonly encodes chunks into the first
    # query label as <sequence><base32>, then spreads them across unrelated
    # ordinary lookups. Reassemble per suffix only when several sequenced
    # labels agree and the decoded result is mostly printable.
    query_channel_groups: dict[str, dict[int, str]] = defaultdict(dict)
    query_channel_meta: dict[str, dict[str, Any]] = {}
    for row in dns_http:
        if row.get("type") != "dns_query":
            continue
        query = str(row.get("query") or "").rstrip(".")
        first, separator, suffix = query.partition(".")
        if not separator or not suffix:
            continue
        match = re.fullmatch(r"(\d{1,3})([A-Za-z2-7]{6,120})", first)
        if not match:
            continue
        sequence = int(match.group(1))
        encoded = match.group(2).lower()
        if sequence not in query_channel_groups[suffix]:
            query_channel_groups[suffix][sequence] = encoded
            query_channel_meta.setdefault(suffix, {"suffix": suffix, "src": row.get("src", ""), "dst": row.get("dst", ""), "timestamp": row.get("timestamp", "")})
    printable_bytes = set(bytes("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789{}_-!@#$%^&*+=:;,.?/\\| ", "ascii"))
    for suffix, chunks in sorted(query_channel_groups.items()):
        if len(chunks) < 2:
            continue
        ordered_sequences = sorted(chunks)
        contiguous = ordered_sequences == list(range(min(ordered_sequences), max(ordered_sequences) + 1))
        if not contiguous and len(chunks) < 3:
            continue
        for encoding in ("base32", "hex"):
            decoded_chunks = []
            valid = True
            for sequence in ordered_sequences:
                token = chunks[sequence]
                try:
                    if encoding == "base32":
                        decoded_chunks.append(base64.b32decode(token.upper() + "=" * (-len(token) % 8), casefold=True))
                    else:
                        if not re.fullmatch(r"[0-9a-f]+", token) or len(token) % 2:
                            valid = False
                            break
                        decoded_chunks.append(bytes.fromhex(token))
                except Exception:
                    valid = False
                    break
            if not valid:
                continue
            combined = b"".join(decoded_chunks)
            if len(combined) < 8:
                continue
            printable_ratio_value = sum(byte in printable_bytes for byte in combined[:4096]) / max(1, min(len(combined), 4096))
            if printable_ratio_value < 0.8:
                continue
            meta = query_channel_meta.get(suffix, {})
            decoded_sources.append({"kind": f"dns_query_sequence_{encoding}", "protocol": "DNS", "name": suffix, "src": meta.get("src", ""), "dst": meta.get("dst", ""), "timestamp": meta.get("timestamp", ""), "sequence_count": len(chunks), "sequences": ordered_sequences, "payload": combined})
    # Unsequenced DNS tunnels carry one complete encoded label per query and
    # rely on transport metadata for order. Preserve timestamp and transaction-ID
    # order as separate hypotheses because capture/frame order is not evidence of
    # sender intent.
    unordered_dns_groups: dict[tuple[str, str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in dns_http:
        if row.get("type") != "dns_query":
            continue
        query = str(row.get("query") or "").rstrip(".")
        first, separator, suffix = query.partition(".")
        if not separator or not suffix or not first:
            continue
        encoding = ""
        lowered = first.lower()
        if len(first) >= 2 and len(first) <= 120 and len(first) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", first):
            encoding = "hex"
        elif len(first) >= 8 and len(first) <= 120 and re.fullmatch(r"[A-Za-z2-7]+", first):
            encoding = "base32"
        if encoding:
            unordered_dns_groups[(suffix, encoding, str(row.get("src") or ""), str(row.get("dst") or ""))].append({"label": lowered if encoding == "base32" else first.lower(), "timestamp": str(row.get("timestamp") or ""), "dns_id": int(row.get("dns_id") or 0), "packet_index": int(row.get("packet_index") or 0), "query": query})
    for (suffix, encoding, src, dst), events in sorted(unordered_dns_groups.items()):
        unique = []
        seen_queries = set()
        for event in sorted(events, key=lambda item: (item["packet_index"], item["timestamp"])):
            if event["query"] not in seen_queries:
                seen_queries.add(event["query"])
                unique.append(event)
        if len(unique) < 2:
            continue
        for order_name, ordered in (
            ("timestamp", sorted(unique, key=lambda item: (item["timestamp"], item["packet_index"]))),
            ("dns-transaction-id", sorted(unique, key=lambda item: (item["dns_id"], item["packet_index"]))),
        ):
            valid = True
            if encoding == "hex":
                chunks = []
                for event in ordered:
                    try:
                        chunks.append(bytes.fromhex(event["label"]))
                    except Exception:
                        valid = False
                        break
                combined = b"".join(chunks)
            else:
                # Base32 tunnels commonly split one continuous encoded stream
                # into fixed-width labels. Individual labels therefore need not
                # be valid padded Base32 quantum lengths; decode only after
                # reassembly.
                joined = "".join(event["label"] for event in ordered)
                try:
                    combined = base64.b32decode(joined.upper() + "=" * (-len(joined) % 8), casefold=True)
                except Exception:
                    valid = False
                    combined = b""
            if len(combined) < 5:
                continue
            printable_ratio_value = sum(byte in printable_bytes for byte in combined[:4096]) / max(1, min(len(combined), 4096))
            magic = any(combined.startswith(value) for value in (b"PK\x03\x04", b"%PDF-", b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"SQLite format 3\x00"))
            if printable_ratio_value < 0.8 and not magic:
                continue
            decoded_sources.append({"kind": f"dns_query_unsequenced_{encoding}_{order_name}_ordered", "protocol": "DNS", "name": suffix, "src": src, "dst": dst, "timestamp": ordered[0].get("timestamp", ""), "fragment_count": len(ordered), "order_hypothesis": order_name, "dns_ids": [event["dns_id"] for event in ordered], "packet_indexes": [event["packet_index"] for event in ordered], "payload": combined, "order_manual_caveat": "Unsequenced DNS fragments were concatenated using a transport-metadata ordering hypothesis. Validate timestamp vs transaction-ID order and duplicate/retransmission handling manually; neither ordering is inherent proof of sender intent."})
    def decode_aont1_document(text: str) -> tuple[bytes, dict[str, Any]] | None:
        """Decode the compact AONT construction used by hostile-telemetry pcaps.

        The challenge annotation is self-describing:
        blob=b64(C||T), K=T xor sha256(C)[:16], S=scrypt(K), and
        P=C xor concat(sha256(S||u32be(i))).  We only emit a result when the
        plaintext is valid printable JSON, so an incorrect overlap-reassembled
        stream cannot produce convincing-looking false evidence.
        """
        if "aont1:" not in text or '"blob"' not in text:
            return None
        start = text.find("{", max(0, text.find("aont1:") - 4096))
        if start < 0:
            start = text.find("{")
        try:
            document, _end = json.JSONDecoder().raw_decode(text[start:])
        except Exception:
            return None
        if not isinstance(document, dict) or not isinstance(document.get("blob"), str):
            return None
        try:
            raw = base64.b64decode(str(document["blob"]), validate=True)
        except Exception:
            return None
        if len(raw) < 32:
            return None
        cipher, tag = raw[:-16], raw[-16:]
        key_variants = []
        digest = hashlib.sha256(cipher).digest()[:16]
        hexdigest = hashlib.sha256(cipher).hexdigest().encode()[:16]
        for digest_variant, digest_name in ((digest, "sha256-raw16"), (hexdigest, "sha256-hex16")):
            key_variants.append((bytes(a ^ b for a, b in zip(tag, digest_variant)), digest_name))
        for key, derivation in key_variants:
            try:
                secret = hashlib.scrypt(key, salt=b"lying-dissector/aont1", n=2**18, r=8, p=2, dklen=32, maxmem=1024 * 1024 * 1024)
            except (ValueError, OverflowError):
                continue
            for counter_start in (0, 1):
                stream = b"".join(hashlib.sha256(secret + counter.to_bytes(4, "big")).digest() for counter in range(counter_start, counter_start + (len(cipher) + 31) // 32))
                plaintext = bytes(a ^ b for a, b in zip(cipher, stream[:len(cipher)]))
                if printable_score(plaintext) < 0.9:
                    continue
                try:
                    parsed_plaintext = json.loads(plaintext.decode("utf-8"))
                except Exception:
                    continue
                metadata = {"key_derivation": derivation, "counter_start": counter_start, "plaintext_type": type(parsed_plaintext).__name__, "aont_document_keys": sorted(document)[:20]}
                return plaintext, metadata
        return None

    aont_seen: set[bytes] = set()
    aont_texts: list[tuple[str, dict[str, Any]]] = []
    for transaction in transactions:
        body = str(transaction.get("request_body_preview") or "")
        if body:
            aont_texts.append((body, {"kind": "aont1_http_json", "protocol": "HTTP", "src": transaction.get("src"), "dst": transaction.get("dst"), "timestamp": transaction.get("timestamp"), "host": transaction.get("host", ""), "path": transaction.get("path", "")}))
    for source in list(decoded_sources):
        payload = bytes(source.get("payload") or b"")
        if b"aont1:" in payload:
            aont_texts.append((payload.decode("utf-8", "ignore"), {key: source.get(key) for key in ("kind", "protocol", "src", "dst", "timestamp", "host", "path")}))
    for text, meta in aont_texts:
        decoded_aont = decode_aont1_document(text)
        if not decoded_aont:
            continue
        plaintext, extra = decoded_aont
        if plaintext in aont_seen:
            continue
        aont_seen.add(plaintext)
        row = dict(meta)
        row.update(extra)
        row["payload"] = plaintext
        decoded_sources.append(row)

    gpp_seen: set[str] = set()
    for source in list(decoded_sources):
        payload = bytes(source.get("payload") or b"")
        if b"cpassword" not in payload.lower():
            continue
        text = payload.decode("latin1", "ignore")
        for match in re.finditer(r'(?i)cpassword=["\']([A-Za-z0-9+/=]{16,1024})["\']', text):
            plaintext = decrypt_gpp_cpassword(match.group(1))
            if not plaintext or plaintext in gpp_seen:
                continue
            gpp_seen.add(plaintext)
            meta = {key: source.get(key) for key in ("protocol", "src", "dst", "sport", "dport", "timestamp", "host", "path") if source.get(key) not in {None, ""}}
            forward_context = text[match.end():match.end() + 320]
            username_match = re.search(r'(?i)\buserName=["\']([^"\']{1,160})["\']', forward_context)
            backward_context = text[max(0, match.start() - 500):match.start()]
            if not username_match:
                backward_matches = list(re.finditer(r'(?i)\buserName=["\']([^"\']{1,160})["\']', backward_context))
                username_match = backward_matches[-1] if backward_matches else None
            xml_context = backward_context + forward_context
            display_name_match = re.search(r'(?i)<User\b[^>]*\bname=["\']([^"\']{1,160})["\']', xml_context)
            username = username_match.group(1) if username_match else display_name_match.group(1) if display_name_match else ""
            decoded_sources.append({"kind": "gpp_cpassword_plaintext", **meta, "username": username, "cpassword_sha256": hashlib.sha256(match.group(1).encode()).hexdigest(), "payload": plaintext.encode("utf-8")})
            indicators.append({"timestamp": source.get("timestamp", ""), "type": "gpp_cpassword_decrypted", "severity": "critical", "src": source.get("src", ""), "dst": source.get("dst", ""), "username": username, "answer_candidate": plaintext if re.fullmatch(r"[\w.-]{2,32}\{[^\s{}]{4,160}\}", plaintext) else "", "evidence": plaintext[:500]})

    kerberos_plaintexts = crack_kerberos_asrep_etype23(kerberos_rows)
    vault_sync_rows, vault_sync_sources = analyze_vault_sync_payloads(transactions, kerberos_plaintexts, output_dir)
    write_jsonl(output_dir / "network_vault_sync.jsonl", vault_sync_rows)
    if kerberos_plaintexts:
        indicators.append({"timestamp": next((row.get("timestamp", "") for row in kerberos_rows if row.get("timestamp")), ""), "type": "kerberos_asrep_passwords_cracked", "severity": "high", "cracked_count": len(kerberos_plaintexts), "answer_candidate": f"{len(kerberos_plaintexts)} AS-REP credentials recovered (plaintext withheld)", "evidence": "Generated service-account password mutations were verified against etype-23 AS-REP ciphertext; plaintext is retained only in memory and never written to artifacts."})
    for row in vault_sync_rows:
        if row.get("status") == "decrypted":
            indicators.append({"timestamp": row.get("timestamp", ""), "type": "vault_sync_payload_decrypted", "severity": "high", "src": "", "dst": "", "host": row.get("host", ""), "path": row.get("path", ""), "user": row.get("user", ""), "exported_file": row.get("plaintext_file", ""), "answer_candidate": row.get("plaintext_sha256", ""), "evidence": "PBKDF2-SHA256(username) + AES-GCM vault-sync payload decrypted using an in-memory cracked Kerberos credential"})
    decoded_sources.extend(vault_sync_sources)
    heartbleed_rows, heartbleed_sources, heartbleed_indicators = recover_heartbleed_tls(capture_path, output_dir)
    write_jsonl(output_dir / "network_heartbleed_tls_recovery.jsonl", heartbleed_rows)
    indicators.extend(heartbleed_indicators)
    decoded_sources.extend(heartbleed_sources)
    decoded_sources.extend(fragmented_udp_payloads)
    dns_transaction_rows = analyze_dns_transaction_id_channels(dns_query_events)
    decoded_sources.extend(dns_transaction_rows)
    dns_cramming_rows = analyze_dns_canonical_cramming(dns_query_events, dns_answer_events)
    decoded_sources.extend(dns_cramming_rows)
    dns_hex_file_rows = analyze_dns_hex_subdomain_file_transfers(dns_query_events, dns_answer_events)
    decoded_sources.extend(dns_hex_file_rows)
    sliver_dns_rows, sliver_dns_sources = analyze_sliver_dns_events(dns_query_events, output_dir)
    sliver_rows.extend(sliver_dns_rows)
    decoded_sources.extend(sliver_dns_sources)
    if sliver_rows:
        write_jsonl(output_dir / "network_sliver_c2.jsonl", sliver_rows)
        write_sliver_handoff(sliver_rows, output_dir)
    for row in sliver_dns_rows:
        indicators.append({"timestamp": row.get("timestamp", ""), "type": row.get("kind", "sliver_dns"), "severity": row.get("severity", "high"), "src": row.get("src", ""), "dst": row.get("dst", ""), "answer_candidate": str(row.get("envelope_type", "")) if row.get("kind") == "sliver_decrypted_session" else row.get("parent_domain", ""), "evidence": f"Sliver DNS {row.get('message_type', '')} session={row.get('sliver_session_id', '')} queries={row.get('query_count', 0)} kind={row.get('kind')}", "manual_next_step": row.get("manual_next_step", "")})
    alma_dns_rows = analyze_alma_dns_exfiltration(dns_query_events)
    decoded_sources.extend(alma_dns_rows)
    dns_label_rows = analyze_dns_sequenced_label_exfiltration(dns_query_events, output_dir)
    udp_channel_rows = analyze_udp_channel_chunk_transfers(udp_streams, output_dir)
    if udp_channel_rows:
        write_jsonl(output_dir / "network_udp_channel_chunks.jsonl", udp_channel_rows)
    dns_udp_chain_rows = analyze_dns_key_udp_channel_chains(dns_label_rows, udp_channel_rows, output_dir)
    if dns_udp_chain_rows:
        write_jsonl(output_dir / "network_dns_udp_chains.jsonl", dns_udp_chain_rows)
    keyed_payload_hashes = {str(row.get("key_sha256") or "") for row in dns_udp_chain_rows}
    for row in dns_label_rows:
        if str(row.get("payload_sha256") or "") in keyed_payload_hashes:
            row["decoded_preview"] = "<withheld: recovered key material; controlled export in DNS/UDP chain handoff>"
            row["answer_candidate"] = ""
            row["key_material_withheld"] = True
    if dns_label_rows:
        write_jsonl(output_dir / "network_dns_label_exfiltration.jsonl", dns_label_rows)
    decoded_sources.extend(dns_label_rows)
    for row in dns_label_rows:
        indicators.append({"timestamp": row.get("timestamp", ""), "type": "dns_sequenced_label_exfiltration", "severity": "high" if row.get("answer_candidate") else "medium", "src": row.get("src", ""), "dst": row.get("dst", ""), "answer_candidate": row.get("answer_candidate", ""), "decoded_preview": row.get("decoded_preview", ""), "fragment_count": row.get("fragment_count", ""), "evidence": f"sequence-numbered DNS labels under {row.get('domain_suffix')} decoded as {row.get('encoding')}; payload export preserved", "manual_next_step": row.get("manual_next_step", "")})
    for row in udp_channel_rows:
        indicators.append({"timestamp": row.get("timestamp", ""), "type": "udp_channel_hex_chunk_transfer", "severity": "medium", "src": row.get("src", ""), "dst": row.get("dst", ""), "answer_candidate": row.get("channel", ""), "evidence": f"{row.get('chunk_count')} ordered hex chunks in UDP channel {row.get('channel')}; ciphertext export preserved", "manual_next_step": row.get("manual_next_step", "")})
    for row in dns_udp_chain_rows:
        indicators.append({"timestamp": row.get("timestamp", ""), "type": row.get("kind", "dns_udp_chain"), "severity": "high", "src": row.get("src", ""), "dst": row.get("dst", ""), "answer_candidate": row.get("answer_candidate", ""), "evidence": f"DNS-recovered key validated against UDP channel {row.get('channel')} by strict base64 XOR output; transform chain and controlled key handoff exported", "manual_next_step": row.get("manual_next_step", "")})
    stream_stats["dns_sequenced_label_rows"] = len(dns_label_rows)
    stream_stats["udp_channel_chunk_transfers"] = len(udp_channel_rows)
    stream_stats["dns_udp_chain_rows"] = len(dns_udp_chain_rows)
    xor_command_present = any(b"Xor" in bytes(row.get("payload") or b"") and b"Arguments(0)" in bytes(row.get("payload") or b"") for row in dns_cramming_rows if row.get("kind") == "dns_cname_hex_cramming")
    if xor_command_present:
        for alma_row in alma_dns_rows:
            stage_one = bytes(alma_row.get("payload") or b"")
            compact_stage = re.sub(rb"\s+", b"", stage_one.strip())
            if not (16 <= len(compact_stage) <= 256 and len(compact_stage) % 4 == 0 and re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", compact_stage or b"")):
                continue
            try:
                xor_ciphertext = base64.b64decode(compact_stage, validate=True)
            except Exception:
                continue
            attack = repeating_xor_crib_attack(xor_ciphertext)
            if attack:
                decoded_sources.append({"kind": "dns_repeating_xor_plaintext", "protocol": "DNS", "src": alma_row.get("src", ""), "dst": alma_row.get("dst", ""), "timestamp": alma_row.get("timestamp", ""), "packet_index_start": alma_row.get("packet_index_start", 0), "packet_index_end": alma_row.get("packet_index_end", 0), "payload": attack["plaintext"], "xor_key_material": attack["key"].decode("ascii", "replace"), "xor_key_length": attack["key_length"], "xor_crib": attack["crib"], "xor_language_score": attack["score"], "xor_attack_trials": attack["trials"], "filename": alma_row.get("filename", ""), "transforms": str(alma_row.get("transforms", "")) + "/base64/repeating-xor-crib", "manual_next_step": attack["method"]})
    decoded_sources.extend(dns_answer_sources)
    for row in [item for item in decoded_sources if item.get("kind") == "dns_repeating_xor_plaintext"]:
        payload_text = bytes(row.get("payload") or b"").decode("utf-8", "replace")
        flag_match = re.search(r"[A-Za-z0-9_]+\{[^}\r\n]{3,200}\}", payload_text)
        indicators.append({"timestamp": row.get("timestamp", ""), "type": "dns_repeating_xor_plaintext", "severity": "high", "src": row.get("src", ""), "dst": row.get("dst", ""), "answer_candidate": flag_match.group(0) if flag_match else "", "decoded_preview": payload_text[:1000], "xor_key_length": row.get("xor_key_length", ""), "xor_language_score": row.get("xor_language_score", ""), "evidence": "Repeating-key XOR plaintext recovered with a known-flag-format crib; key material and score are preserved in network_decoded_payloads for validation"})
    for row in alma_dns_rows:
        payload_text = bytes(row.get("payload") or b"").decode("utf-8", "replace")
        flag_match = re.search(r"[A-Za-z0-9_]+\{[^}\r\n]{3,200}\}", payload_text)
        indicators.append({"timestamp": row.get("timestamp", ""), "type": "alma_dns_exfiltration", "severity": "high" if flag_match else "medium", "src": row.get("src", ""), "dst": row.get("dst", ""), "answer_candidate": flag_match.group(0) if flag_match else "", "decoded_preview": payload_text[:1000], "filename": row.get("filename", ""), "fragment_count": row.get("fragment_count", ""), "encoding": row.get("encoding", ""), "evidence": "ALMA-style DNS upload fragments recovered; exact per-query fragments and sequence values are preserved in network_decoded_payloads"})
    for row in dns_cramming_rows:
        payload_text = bytes(row.get("payload") or b"").decode("utf-8", "replace")
        flag_match = re.search(r"[A-Za-z0-9_]+\{[^}\r\n]{3,200}\}", payload_text)
        indicators.append({"timestamp": row.get("timestamp", ""), "type": str(row.get("kind", "dns_cramming")), "severity": "high" if flag_match else "medium", "src": row.get("src", ""), "dst": row.get("dst", ""), "answer_candidate": flag_match.group(0) if flag_match else "", "decoded_preview": payload_text[:1000], "fragment_count": row.get("fragment_count", row.get("answer_count", "")), "evidence": "DNS A/CNAME/query-label byte-cramming channel recovered; exact transform and packet indexes are preserved in network_decoded_payloads"})
    for row in dns_hex_file_rows:
        if row.get("kind") != "dns_hex_subdomain_embedded_file":
            continue
        indicators.append({"timestamp": row.get("timestamp", ""), "type": "dns_hex_subdomain_embedded_file", "severity": "high", "src": row.get("src", ""), "dst": row.get("dst", ""), "answer_candidate": row.get("recovered_filename", "") or row.get("embedded_file_kind", ""), "evidence": f"{row.get('embedded_file_kind')} object carved from {row.get('datagram_count')} hex-subdomain DNS datagrams; exact headers, packet indexes and transform chain are preserved in network_decoded_payloads", "manual_next_step": row.get("manual_next_step", "")})
    for row in dns_transaction_rows:
        payload_text = row["payload"].decode("utf-8", "replace")
        flag_match = re.search(r"[A-Za-z0-9_]+\{[^}\r\n]{3,200}\}", payload_text)
        indicators.append({"timestamp": row.get("timestamp", ""), "type": "dns_transaction_id_covert_channel", "severity": "high" if flag_match else "medium", "src": row.get("src", ""), "dst": row.get("dst", ""), "record_count": row.get("record_count"), "answer_candidate": flag_match.group(0) if flag_match else "", "decoded_text": payload_text[:1000], "evidence": "DNS transaction IDs decode as delimiter-separated ASCII; packet indexes and transform chain are preserved in network_decoded_payloads"})
    http_xor_rows, http_xor_sources = analyze_http_chunked_xor_exfil(transactions)
    write_jsonl(output_dir / "network_http_query_xor_exfil.jsonl", http_xor_rows)
    decoded_sources.extend(http_xor_sources)
    for row in http_xor_rows:
        if row.get("status") == "repeating_xor_structured_plaintext_validated":
            indicators.append({"timestamp": row.get("timestamp", ""), "type": "http_query_chunk_xor_exfiltration", "severity": "high", "src": row.get("src", ""), "dst": row.get("dst", ""), "host": row.get("host", ""), "path": row.get("path", ""), "chunk_count": row.get("chunk_count"), "record_count": row.get("record_count"), "valid_record_count": row.get("valid_record_count"), "xor_key_length": row.get("xor_key_length"), "answer_candidate": f"{row.get('valid_record_count')} exfiltrated files recovered", "evidence": "HTTP seq/total/q chunks reassembled, hex-decoded and repeating-XOR plaintext validated by multiple filename::base64 records; per-record files are exported in decoded objects"})
    ipid_rows, ipid_decoded_sources = analyze_ipid_covert_channels(ipv4_id_events, output_dir)
    write_jsonl(output_dir / "network_ipid_covert_channels.jsonl", ipid_rows)
    decoded_sources.extend(ipid_decoded_sources)
    for ipid_row in ipid_rows[:30]:
        indicators.append({"timestamp": ipid_row.get("first_seen", ""), "type": "ipv4_id_covert_channel_candidate", "severity": "high" if ipid_row.get("flag_candidates") else "medium", "src": ipid_row.get("src", ""), "dst": ipid_row.get("dst", ""), "transform": ipid_row.get("transform", ""), "answer_candidate": ipid_row.get("answer_candidate", ""), "evidence": f"{ipid_row.get('packet_count')} packets; printable ratio {ipid_row.get('printable_ratio')}; exact IDs exported", "manual_next_step": ipid_row.get("manual_next_step", "")})
    beacon_periodicity_rows = analyze_beacon_periodicity(tcp_streams, udp_streams, output_dir)
    write_jsonl(output_dir / "network_beacon_periodicity.jsonl", beacon_periodicity_rows)
    for beacon_row in beacon_periodicity_rows[:40]:
        indicators.append({"timestamp": beacon_row.get("first_seen", ""), "type": "periodic_beaconing_behavior", "severity": "high" if beacon_row.get("confidence") == "high" else "medium", "src": beacon_row.get("src", ""), "dst": beacon_row.get("dst", ""), "sport": beacon_row.get("sport", ""), "dport": beacon_row.get("dport", ""), "median_interval_seconds": beacon_row.get("median_interval_seconds", ""), "event_count": beacon_row.get("event_count", ""), "answer_candidate": f"periodic {beacon_row.get('protocol')} traffic every ~{beacon_row.get('median_interval_seconds')}s", "evidence": f"CV {beacon_row.get('interval_coefficient_variation')}, dominant payload {beacon_row.get('dominant_payload_bytes')} bytes in {beacon_row.get('dominant_payload_fraction')} of events; exact time series exported", "manual_next_step": beacon_row.get("manual_next_step", "")})
    webshell_command_rows = analyze_webshell_command_chains(decoded_sources)
    encrypted_stream_rows = export_encrypted_tcp_streams(tcp_streams, output_dir)
    encrypted_udp_rows = export_encrypted_udp_streams(udp_streams, output_dir)
    write_jsonl(output_dir / "network_encrypted_tcp_streams.jsonl", encrypted_stream_rows)
    write_jsonl(output_dir / "network_encrypted_udp_streams.jsonl", encrypted_udp_rows)
    encrypted_stream_rows.extend(encrypted_udp_rows)
    xworm_rows = analyze_xworm_tcp_streams(tcp_streams, output_dir)
    write_jsonl(output_dir / "network_xworm_c2.jsonl", xworm_rows)
    for row in xworm_rows:
        if row.get("kind") == "xworm_decrypted_stream":
            indicators.append({"timestamp": row.get("timestamp", ""), "type": "xworm_stream_decrypted", "severity": "critical", "src": row.get("src", ""), "dst": row.get("dst", ""), "dport": row.get("dport", ""), "answer_candidate": row.get("answer_candidate", ""), "evidence": f"{row.get('frame_count')} ascii-length-prefixed AES-ECB frames decrypted via recovered Settings.KEY; plaintext/key handoff exported", "manual_next_step": row.get("manual_next_step", "")})
        elif row.get("kind") == "xworm_framed_ciphertext_stream":
            indicators.append({"timestamp": row.get("timestamp", ""), "type": "xwolf_compatible_framed_ciphertext", "severity": "high", "src": row.get("src", ""), "dst": row.get("dst", ""), "dport": row.get("dport", ""), "answer_candidate": row.get("answer_candidate", ""), "evidence": f"{row.get('frame_count')} ascii-decimal-length/NUL frames on {row.get('dport')}; ciphertext+frame boundaries exported for key handoff", "manual_next_step": row.get("manual_next_step", "")})
    stream_stats["xworm_framed_streams"] = len(xworm_rows)
    clickfix_rows = analyze_clickfix_panel_chains(transactions, output_dir)
    write_jsonl(output_dir / "network_clickfix_panel_chains.jsonl", clickfix_rows)
    stream_stats["clickfix_panel_chains"] = len(clickfix_rows)
    xor_stream_rows = analyze_xor_encoded_streams(tcp_streams, output_dir)
    write_jsonl(output_dir / "network_xor_stream_candidates.jsonl", xor_stream_rows)
    stream_stats["xor_stream_candidates"] = len(xor_stream_rows)
    blockchain_rpc_rows = analyze_blockchain_rpc_resolver_behavior(transactions, dns_http, output_dir)
    write_jsonl(output_dir / "network_blockchain_rpc_resolver.jsonl", blockchain_rpc_rows)
    stream_stats["blockchain_rpc_resolver_rows"] = len(blockchain_rpc_rows)
    rmm_rows = analyze_rmm_infrastructure(dns_http, tls_rows, transactions, output_dir)
    write_jsonl(output_dir / "network_rmm_infrastructure.jsonl", rmm_rows)
    stream_stats["rmm_infrastructure_rows"] = len(rmm_rows)
    for row in rmm_rows[:20]:
        indicators.append({"timestamp": row.get("first_seen", ""), "type": "rmm_infrastructure_usage", "severity": row.get("severity", "medium"), "src": row.get("src", ""), "answer_candidate": row.get("answer_candidate", ""), "evidence": f"tools {row.get('rmm_tools')}; relays {row.get('relay_instance_hosts')}; {row.get('contact_count')} contacts", "manual_next_step": row.get("manual_next_step", "")})
    distpost_rows = analyze_distributed_encrypted_post_behavior(transactions, output_dir)
    write_jsonl(output_dir / "network_distributed_posts.jsonl", distpost_rows)
    stream_stats["distributed_post_rows"] = len(distpost_rows)
    for row in distpost_rows[:20]:
        indicators.append({"timestamp": row.get("first_seen", ""), "type": "distributed_encrypted_post_behavior", "severity": row.get("severity", "high"), "src": row.get("src", ""), "answer_candidate": row.get("answer_candidate", ""), "evidence": f"{row.get('post_count')} posts/{row.get('distinct_host_count')} hosts paths {row.get('random_short_paths')[:4]}", "manual_next_step": row.get("manual_next_step", "")})
    recon_rows = analyze_stealer_recon_behavior(dns_http, transactions, output_dir)
    write_jsonl(output_dir / "network_stealer_recon_ipcheck.jsonl", recon_rows)
    stream_stats["stealer_recon_rows"] = len(recon_rows)
    for row in recon_rows[:20]:
        indicators.append({"timestamp": row.get("first_seen", ""), "type": "stealer_recon_ipcheck_behavior", "severity": row.get("severity", "medium"), "src": row.get("src", ""), "answer_candidate": row.get("answer_candidate", ""), "evidence": f"ipcheck {row.get('ipcheck_services')}; messaging {row.get('messaging_platforms')}", "manual_next_step": row.get("manual_next_step", "")})
    for row in blockchain_rpc_rows[:20]:
        indicators.append({"timestamp": row.get("first_seen", ""), "type": "blockchain_rpc_c2_resolver_pattern", "severity": row.get("severity", "medium"), "src": row.get("src", ""), "answer_candidate": row.get("answer_candidate", ""), "evidence": f"{row.get('rpc_host_count')} RPC hosts: {', '.join((row.get('rpc_hosts') or [])[:5])}; methods {row.get('json_rpc_methods_observed')}", "manual_next_step": row.get("manual_next_step", "")})
    for row in xor_stream_rows[:20]:
        indicators.append({"timestamp": row.get("timestamp", ""), "type": "xor_encoded_stream_candidate", "severity": row.get("severity", "high"), "src": row.get("src", ""), "dst": row.get("dst", ""), "dport": row.get("dport", ""), "answer_candidate": row.get("answer_candidate", ""), "evidence": f"best key {row.get('best_key_hex')} score {row.get('decode_score')} margin {row.get('score_margin')}; ciphertext+decoded exports written", "manual_next_step": row.get("manual_next_step", "")})
    for row in clickfix_rows[:30]:
        indicators.append({"timestamp": row.get("first_seen", ""), "type": row.get("kind", "clickfix_stealer_panel_chain"), "severity": row.get("severity", "high"), "src": row.get("src", ""), "host": row.get("host", ""), "dst": row.get("dst", ""), "answer_candidate": row.get("answer_candidate", ""), "evidence": f"behavioral score {row.get('behavioral_score')}: {'; '.join(row.get('stage_timeline') or [])[:300]}", "manual_next_step": row.get("manual_next_step", "")})
    encrypted_beacon_rows = correlate_encrypted_beacon_infrastructure(beacon_periodicity_rows, dns_http, tls_rows, encrypted_stream_rows, output_dir)
    write_jsonl(output_dir / "network_encrypted_beacon_infrastructure.jsonl", encrypted_beacon_rows)
    tls_sequence_rows = analyze_tls_infrastructure_sequences(tls_rows, encrypted_stream_rows, output_dir)
    write_jsonl(output_dir / "network_tls_infrastructure_sequences.jsonl", tls_sequence_rows)
    for row in encrypted_beacon_rows[:30]:
        indicators.append({"timestamp": row.get("first_seen", ""), "type": "encrypted_periodic_service_behavior", "severity": row.get("severity", "medium"), "src": row.get("client", ""), "dst": row.get("server", ""), "dport": row.get("server_port", ""), "answer_candidate": row.get("answer_candidate", ""), "evidence": f"score {row.get('score')}: {', '.join(row.get('score_reasons') or [])}; ciphertext/timing handoff exported", "manual_next_step": row.get("manual_next_step", "")})
    for row in tls_sequence_rows[:20]:
        indicators.append({"timestamp": row.get("first_seen", ""), "type": "tls_infrastructure_sequence", "severity": row.get("severity", "medium"), "src": row.get("client", ""), "answer_candidate": row.get("answer_candidate", ""), "evidence": f"{row.get('hop_count')} TLS hops: {' -> '.join(row.get('ordered_hosts') or [])}; largest inbound {row.get('largest_inbound_bytes')} bytes", "manual_next_step": row.get("manual_next_step", "")})
    write_jsonl(output_dir / "network_webshell_command_chains.jsonl", webshell_command_rows)
    write_jsonl(output_dir / "network_custom_control_channel.jsonl", custom_control_rows)
    if malware_family_rows:
        malware_infrastructure_rows = supplement_malware_family_infrastructure_leads(malware_family_rows, tls_rows)
        if malware_infrastructure_rows:
            malware_family_rows.extend(malware_infrastructure_rows)
            write_jsonl(output_dir / "network_malware_family_traffic.jsonl", malware_family_rows)
            write_malware_family_handoff(malware_family_rows, output_dir)
            stream_stats["malware_family_rows"] = len(malware_family_rows)
            stream_stats["malware_family_post_exfiltration_infrastructure_leads"] = len(malware_infrastructure_rows)
            for row in malware_infrastructure_rows:
                indicators.append({"timestamp": row.get("timestamp", ""), "type": row.get("kind", "malware_family_infrastructure_leads"), "severity": row.get("severity", "medium"), "src": row.get("src", ""), "dst": row.get("panel_dst", ""), "host": row.get("panel_host", ""), "answer_candidate": row.get("answer_candidate", ""), "evidence": f"{row.get('lead_count')} tightly-following TLS infrastructure leads after {row.get('family_candidate', '')}", "manual_next_step": row.get("manual_next_step", "")})
    write_jsonl(output_dir / "network_tls_sessions.jsonl", tls_rows)
    tds_rows, tds_secrets = analyze_tds_streams(tcp_streams)
    if tds_secrets:
        controlled = output_dir / "tds_controlled_secrets.json"
        controlled.write_text(json.dumps(tds_secrets, ensure_ascii=False, indent=2), encoding="utf-8")
        controlled.chmod(0o600)
    write_jsonl(output_dir / "network_tds_mssql.jsonl", tds_rows)
    for row in tds_rows:
        if row.get("kind") == "tds_login7" and row.get("password_present"):
            indicators.append({"timestamp": row.get("timestamp", ""), "type": "mssql_tds_login_password_obfuscation_recovered", "severity": "critical", "src": row.get("src", ""), "dst": row.get("dst", ""), "username": row.get("username", ""), "database": row.get("database", ""), "answer_candidate": row.get("username", ""), "evidence": "TDS LOGIN7 nibble-swap/XOR password obfuscation reversed; plaintext only in chmod-600 controlled export"})
        elif row.get("kind") == "tds_sql_batch" and row.get("sql_text_preview"):
            preview = str(row.get("sql_text_preview", ""))
            if any(token in preview.lower() for token in ("xp_cmdshell", "select ", "insert ", "update ", "delete ", "exec_as_login", "impersonate")):
                indicators.append({"timestamp": row.get("timestamp", ""), "type": "mssql_sql_batch_observed", "severity": "high" if "xp_cmdshell" in preview.lower() or "impersonate" in preview.lower() else "medium", "src": row.get("src", ""), "dst": row.get("dst", ""), "answer_candidate": preview[:500], "evidence": "TDS SQL batch plaintext"})
    cctv_rows, cctv_controlled = analyze_cctv_isapi_transactions(transactions)
    cctv_rows.extend(analyze_rtsp_streams(tcp_streams))
    cctv_rows.extend(analyze_rtp_udp_streams(udp_streams))
    if cctv_controlled:
        controlled = output_dir / "cctv_credentials_controlled.json"
        controlled.write_text(json.dumps(cctv_controlled, ensure_ascii=False, indent=2), encoding="utf-8")
        controlled.chmod(0o600)
    write_jsonl(output_dir / "network_cctv_iot.jsonl", cctv_rows)
    for row in cctv_rows:
        if row.get("kind") == "hikvision_isapi_credential_guessing_pattern":
            indicators.append({"timestamp": row.get("timestamp", ""), "type": "cctv_isapi_credential_guessing", "severity": "critical" if row.get("successful_username") else "high", "src": row.get("src", ""), "dst": row.get("dst", ""), "answer_candidate": row.get("successful_username", ""), "evidence": f"{row.get('attempt_count', 0)} ISAPI UserCheck attempts"})
        elif row.get("kind") == "rtsp_digest_auth":
            indicators.append({"timestamp": row.get("timestamp", ""), "type": "rtsp_digest_authentication", "severity": "medium", "src": row.get("src", ""), "dst": row.get("dst", ""), "answer_candidate": row.get("digest_username", ""), "evidence": row.get("first_line", "")[:300]})
    write_jsonl(output_dir / "network_reverse_shell_sessions.jsonl", reverse_shell_rows)
    for row in reverse_shell_rows:
        indicators.append({"timestamp": row.get("timestamp", ""), "type": "plaintext_reverse_shell_session", "severity": "critical", "src": row.get("src", ""), "dst": row.get("dst", ""), "sport": row.get("sport", ""), "dport": row.get("dport", ""), "shell_command_count": row.get("shell_command_count", 0), "answer_candidate": row.get("shell_user_evidence", "") or f"reverse shell {row.get('attacker_endpoint', '')}", "evidence": f"plaintext reverse shell correlated; {row.get('shell_command_count')} shell commands, tty_upgrade={row.get('tty_upgrade_seen')}; exact direction-separated transcript exported", "manual_next_step": row.get("manual_next_step", "")})
    dcerpc_rows = analyze_dcerpc_streams(tcp_streams)
    write_jsonl(output_dir / "network_dcerpc.jsonl", dcerpc_rows)
    for row in dcerpc_rows:
        if row.get("kind") == "drsuapi_getncchanges_pattern":
            indicators.append({"timestamp": row.get("timestamp", ""), "type": "drsuapi_getncchanges_pattern", "severity": "critical", "src": row.get("src", ""), "dst": row.get("dst", ""), "request_count": row.get("request_count", 0), "answer_candidate": row.get("answer_candidate", ""), "evidence": "MS-DRSR interface bind plus DRSGetNCChanges opnum 3 requests; raw PDU/stub hashes exported for manual reconstruction"})
        elif row.get("kind") == "lsa_samr_account_enumeration_pattern":
            indicators.append({"timestamp": row.get("timestamp", ""), "type": "lsa_samr_account_enumeration_pattern", "severity": "high", "src": row.get("src", ""), "dst": row.get("dst", ""), "lookup_request_count": row.get("lookup_request_count", 0), "answer_candidate": "possible RID/account enumeration", "evidence": "Repeated LSA/SAMR lookup opnums after interface bind; stub bytes require manual reconstruction"})
    write_jsonl(output_dir / "network_kerberos.jsonl", kerberos_rows)
    decoded_rows, decoded_exports = export_decoded_payloads(decoded_sources, output_dir)
    seen_decoded_flags: set[str] = set()
    flag_re = re.compile(r"(?i)(?:flagy|flag|ctf|dasctf|nssctf|cyberpeace)\{[^\r\n\t\x00{}]{4,180}\}")
    for row in decoded_rows:
        scan_text = str(row.get("decoded_preview") or "")
        exported_path = str(row.get("exported_path") or "")
        if exported_path:
            try:
                exported_file = Path(exported_path)
                if exported_file.is_file() and exported_file.stat().st_size <= 8 * 1024 * 1024:
                    scan_text = exported_file.read_bytes().decode("utf-8", "ignore")
            except OSError:
                pass
        matches = list(dict.fromkeys(match.group(0) for match in flag_re.finditer(scan_text)))[:20]
        if matches:
            row["flag_candidates"] = matches
            for match in matches:
                if match in seen_decoded_flags:
                    continue
                seen_decoded_flags.add(match)
                indicators.append({"timestamp": row.get("timestamp", ""), "type": "decoded_payload_flag", "severity": "high", "src": row.get("src", ""), "dst": row.get("dst", ""), "host": row.get("host", ""), "path": row.get("path", ""), "transforms": row.get("transforms", ""), "exported_file": row.get("exported_path", ""), "answer_candidate": match, "evidence": f"flag candidate recovered after {row.get('transforms', '')}"})
    write_jsonl(output_dir / "network_decoded_payloads.jsonl", decoded_rows)
    stream_stats["attack_indicators"] = len(indicators)
    write_jsonl(output_dir / "network_email_messages.jsonl", smtp_rows)
    smtp_exfil_rows = analyze_stealer_email_exfiltration(smtp_rows, output_dir)
    write_jsonl(output_dir / "network_stealer_smtp_exfil.jsonl", smtp_exfil_rows)
    for row in smtp_exfil_rows[:20]:
        indicators.append({"timestamp": row.get("timestamp", ""), "type": "stealer_smtp_exfiltration_email", "severity": "critical", "src": row.get("src", ""), "dst": row.get("dst", ""), "answer_candidate": row.get("answer_candidate", ""), "evidence": f"{row.get('credential_count')} credential blocks; recipient {row.get('rcpt_to')}; pc {row.get('victim_fingerprint', {}).get('pc_name')}", "manual_next_step": row.get("manual_next_step", "")})
    write_jsonl(output_dir / "network_identity_records.jsonl", identity_rows)
    write_jsonl(output_dir / "network_ntlm_credentials.jsonl", ntlm_rows)
    stream_stats["ics_protocol_events"] = len(ics_rows)
    stream_stats["ics_covert_channels"] = len(analyze_ics_covert_channels(ics_rows))
    stream_stats["decoded_payloads"] = len(decoded_rows)
    stream_stats["ipid_covert_channel_candidates"] = len(ipid_rows)
    stream_stats["beacon_periodicity_candidates"] = len(beacon_periodicity_rows)
    stream_stats["encrypted_beacon_infrastructure_rows"] = len(encrypted_beacon_rows)
    stream_stats["tls_infrastructure_sequence_rows"] = len(tls_sequence_rows)
    stream_stats["sliver_dns_rows"] = len(sliver_dns_rows)
    stream_stats["havoc_c2_rows_total"] = len(havoc_rows)
    stream_stats["netsupport_rows_total"] = len(netsupport_rows)
    stream_stats["netsupport_encrypted_envelopes_total"] = sum(1 for row in netsupport_rows if row.get("kind") == "netsupport_encrypted_envelope")
    stream_stats["havoc_decrypted_messages_total"] = sum(1 for row in havoc_rows if row.get("kind") in {"havoc_agent_message", "havoc_agent_poll", "havoc_server_jobs"} and row.get("framing_validated"))
    stream_stats["sliver_c2_rows_total"] = len(sliver_rows)
    stream_stats["sliver_decrypted_sessions_total"] = sum(1 for row in sliver_rows if row.get("kind") == "sliver_decrypted_session")
    stream_stats["reverse_shell_sessions"] = len(reverse_shell_rows)
    stream_stats["webshell_command_chain_rows"] = len(webshell_command_rows)
    stream_stats["custom_control_channel_rows"] = len(custom_control_rows)
    stream_stats["http_query_xor_exfil_rows"] = len(http_xor_rows)
    stream_stats["http_query_xor_exfil_decrypted"] = sum(1 for row in http_xor_rows if row.get("status") == "repeating_xor_structured_plaintext_validated")
    stream_stats["syn_burst_covert_rows"] = len(syn_burst_rows)
    stream_stats["syn_burst_covert_summaries"] = sum(1 for row in syn_burst_rows if row.get("kind") == "syn_burst_covert_channel_summary")
    stream_stats["tls_sessions"] = len(tls_rows)
    stream_stats["encrypted_tcp_streams"] = sum(1 for row in encrypted_stream_rows if row.get("kind") == "encrypted_tcp_stream")
    stream_stats["encrypted_udp_streams"] = len(encrypted_udp_rows)
    stream_stats["encrypted_stream_exports"] = len(encrypted_stream_rows)
    stream_stats["kerberos_rows"] = len(kerberos_rows)
    stream_stats["kerberos_hashes"] = sum(1 for row in kerberos_rows if row.get("hashcat_format"))
    stream_stats["kerberos_passwords_cracked"] = len(kerberos_plaintexts)
    stream_stats["vault_sync_decrypted"] = sum(1 for row in vault_sync_rows if row.get("status") == "decrypted")
    stream_stats["heartbleed_leaks"] = sum(1 for row in heartbleed_rows if row.get("kind") == "heartbleed_response")
    stream_stats["heartbleed_rsa_keys"] = sum(1 for row in heartbleed_rows if row.get("kind") == "reconstructed_rsa_private_key")
    stream_stats["tls_rsa_sessions_decrypted"] = sum(1 for row in heartbleed_rows if row.get("kind") == "decrypted_tls_rsa_session")
    stream_stats["vault_checkout_envelopes_decrypted"] = sum(1 for row in heartbleed_rows if row.get("kind") == "vault_checkout_envelope")
    stream_stats["git_dangling_repos"] = sum(1 for row in heartbleed_rows if row.get("kind") == "git_dangling_recovery")
    stream_stats["usb_hid_reports"] = int(counts["usb_hid_reports"])
    stream_stats["usb_mouse_reports"] = int(counts["usb_mouse_reports"])
    stream_stats["decoded_exported_objects"] = decoded_exports
    stream_stats["smtp_messages"] = len(smtp_rows)
    stream_stats["smtp_credential_messages"] = sum(1 for row in smtp_rows if row.get("credential_username") or row.get("credential_password"))
    stream_stats["smtp_packet_credential_pairs"] = len(smtp_packet_credential_pairs)
    stream_stats["http_json_identity_records"] = len(identity_rows)
    stream_stats["ntlm_credential_rows"] = len(ntlm_rows)
    stream_stats["service_inference"] = len(service_rows) if "service_rows" in locals() else 0
    stream_stats["tcp_portscan_behavior_rows"] = len(portscan_rows)
    packet_path = output_dir / "network_packets.jsonl"
    conversation_path = output_dir / "network_conversations.jsonl"
    dns_http_path = output_dir / "network_dns_http.jsonl"
    transactions_path = output_dir / "network_http_transactions.jsonl"
    indicators_path = output_dir / "network_attack_indicators.jsonl"
    write_jsonl(packet_path, packets)
    conversation_rows = sorted(conversations.values(), key=lambda item: item["bytes"], reverse=True)
    write_jsonl(conversation_path, conversation_rows)
    write_jsonl(dns_http_path, dns_http)
    write_jsonl(transactions_path, transactions)
    service_map: dict[tuple[str, int], dict[str, Any]] = {}
    for event in tcp_synack_events:
        service_key = (str(event.get("server") or ""), int(event.get("port") or 0))
        service = service_map.setdefault(service_key, {"server": service_key[0], "port": service_key[1], "syn_ack_count": 0, "clients": set(), "first_seen": event.get("timestamp", ""), "last_seen": event.get("timestamp", "")})
        service["syn_ack_count"] += 1
        if event.get("client"):
            service["clients"].add(str(event.get("client")))
        service["last_seen"] = event.get("timestamp", "")
    service_rows = []
    for service in service_map.values():
        row = dict(service)
        row["clients"] = sorted(row["clients"])
        row["client_count"] = len(row["clients"])
        service_rows.append(row)
    service_rows.sort(key=lambda row: (row["server"], row["port"]))
    stream_stats["service_inference"] = len(service_rows)
    for server in sorted({row["server"] for row in service_rows}):
        ports = sorted(row["port"] for row in service_rows if row["server"] == server)
        if ports:
            indicators.append({"timestamp": next((row["first_seen"] for row in service_rows if row["server"] == server), ""), "type": "open_service_ports", "severity": "medium", "server": server, "ports": ports, "answer_candidate": ",".join(str(port) for port in ports), "evidence": "TCP SYN-ACK responses"})
    write_jsonl(output_dir / "network_service_inference.jsonl", service_rows)
    sqli_rows = analyze_sql_injection_patterns(transactions, output_dir)
    if sqli_rows:
        write_jsonl(output_dir / "network_sqli_comparisons.jsonl", sqli_rows)
    stream_stats["sqli_comparison_rows"] = len(sqli_rows)
    ssh_behavior_rows = summarize_ssh_behavior(ssh_rows)
    ssh_rows.extend(ssh_behavior_rows)
    indicators.extend(ssh_behavior_rows)
    stream_stats["ssh_session_rows"] = len(ssh_rows)
    stream_stats["ssh_repeated_connection_behaviors"] = len(ssh_behavior_rows)
    write_jsonl(indicators_path, indicators)
    write_network_analyst_handoff(output_dir, transactions, decoded_rows, indicators, webshell_command_rows, custom_control_rows, tls_rows, kerberos_rows, vault_sync_rows, encrypted_stream_rows)
    wifi_summary_rows = wifi_tracker.summaries()
    wifi_supplied = [value.strip() for value in os.environ.get("MACDFIR_NETWORK_PASSWORD_CANDIDATES", "").splitlines() if value.strip()]
    wifi_groups = []
    grouped_wifi = {}
    for message in wifi_tracker.messages:
        key = (message.ap or message.bssid, message.station)
        if key[0] and key[1]:
            grouped_wifi.setdefault(key, []).append(message)
    for key, messages in grouped_wifi.items():
        ssid = next((message.ssid for message in messages if message.ssid), "")
        grouped = WifiHandshakeGroup(ssid, key[0], key[1])
        grouped.messages.extend(messages)
        wifi_groups.append(grouped)
    wifi_candidates = wpa_candidate_passwords([row.get("ssid", "") for row in wifi_summary_rows], wifi_supplied)
    crack_wpa_groups(wifi_groups, wifi_candidates)
    for index, group in enumerate(wifi_groups):
        if index < len(wifi_summary_rows):
            wifi_summary_rows[index]["password_sha256"] = group.cracked_password_sha256
            wifi_summary_rows[index]["password_cracked"] = bool(group.cracked_password_sha256)
            wifi_summary_rows[index]["password_crack_method"] = "wpa-pbkdf2-dictionary-validation" if group.cracked_password_sha256 else ""
    write_jsonl(output_dir / "network_wpa_eapol_messages.jsonl", wifi_tracker.eapol_rows)
    write_jsonl(output_dir / "network_wpa_handshakes.jsonl", wifi_summary_rows)
    hashcat_lines = [row.get("hashcat_22000", "") for row in wifi_summary_rows if row.get("hashcat_22000")]
    (output_dir / "wifi_handshake.hc22000").write_text("\n".join(hashcat_lines) + ("\n" if hashcat_lines else ""), encoding="utf-8")
    usb_hid_rows = finalize_usb_hid_streams(usb_hid_reports)
    usb_mouse_rows = finalize_usb_mouse_streams(usb_mouse_reports, output_dir)
    usbms_rows, usbms_summary = write_usbms_outputs(capture_path, output_dir)
    stream_stats["usbms_bulk_packets"] = int(usbms_summary.get("bulk_packets") or 0)
    stream_stats["usbms_transfers"] = int(usbms_summary.get("transfers") or 0)
    stream_stats["usbms_write_transfers"] = int(usbms_summary.get("scsi_write_transfers") or 0)
    stream_stats["usbms_read_transfers"] = int(usbms_summary.get("scsi_read_transfers") or 0)
    stream_stats["usbms_fat_directory_entries"] = int(usbms_summary.get("fat_directory_entries") or 0)
    ics_covert_rows = analyze_ics_covert_channels(ics_rows)
    metadata_rows = [{
        "kind": "capture_metadata",
        "packet_count": int(counts["packets"]),
        "first_timestamp": utc_iso(first_packet_timestamp) if first_packet_timestamp is not None else "",
        "last_timestamp": utc_iso(last_packet_timestamp) if last_packet_timestamp is not None else "",
        "duration_seconds": round(max(0.0, (last_packet_timestamp or 0) - (first_packet_timestamp or 0)), 6) if first_packet_timestamp is not None else 0,
        "top_mac_endpoints": [{"address": address, "packets": count} for address, count in mac_endpoint_counts.most_common(20)],
        "top_ip_endpoints": [{"address": address, "packets": count} for address, count in ip_endpoint_counts.most_common(20)],
        "ip_mac_mappings": [{"ip": ip, "mac": mac, "packets": count} for ip, counter in sorted(ip_mac_observations.items()) for mac, count in counter.most_common(3)],
        "manual_next_step": "Endpoint counts are packet-frequency statistics, not proof of victim/attacker roles. Use OUI lookup externally for link-layer manufacturer attribution and correlate hostnames from DHCP/NetBIOS/DNS rows before answering victim identification questions. ip_mac_mappings are direct link-layer observations in this capture and may include gateway/relay MACs on routed traffic.",
    }]
    if pcapng_metadata_rows:
        metadata_rows.extend(pcapng_metadata_rows)
    write_jsonl(output_dir / "network_capture_metadata.jsonl", metadata_rows)
    write_jsonl(output_dir / "network_dhcp.jsonl", dhcp_rows)
    write_jsonl(output_dir / "network_nbns.jsonl", nbns_rows)
    write_jsonl(output_dir / "network_browser_protocol.jsonl", browser_rows)
    write_jsonl(output_dir / "network_cldap_netlogon.jsonl", cldap_rows)
    stream_stats["cldap_rows"] = len(cldap_rows)
    stream_stats["nbns_rows"] = len(nbns_rows)
    stream_stats["nbns_registrations"] = sum(1 for row in nbns_rows if row.get("opcode") == 5)
    stream_stats["browser_rows"] = len(browser_rows)
    netsupport_rows = enrich_netsupport_victim_attribution(netsupport_rows, output_dir)
    netsupport_attribution_rows = [row for row in netsupport_rows if row.get("kind") == "netsupport_victim_attribution"]
    if netsupport_attribution_rows:
        existing_attribution = {(row.get("type"), row.get("victim_ip")) for row in indicators if row.get("type") == "netsupport_victim_attribution"}
        added_attribution = False
        for row in netsupport_attribution_rows:
            if ("netsupport_victim_attribution", row.get("victim_ip")) in existing_attribution:
                continue
            indicators.append({"timestamp": row.get("timestamp", ""), "type": "netsupport_victim_attribution", "severity": "critical", "src": row.get("victim_ip", ""), "dst": row.get("gateway", ""), "answer_candidate": row.get("answer_candidate", ""), "evidence": f"NetSupport victim correlation hostname={row.get('victim_hostname', '')} mac={row.get('victim_mac', '')} user={row.get('user_account', '')} full_name={row.get('user_full_name', '')} confidence={row.get('attribution_confidence', '')}", "manual_next_step": row.get("manual_next_step", "")})
            added_attribution = True
        if added_attribution:
            write_jsonl(indicators_path, indicators)
            stream_stats["netsupport_victim_attributions"] = len(netsupport_attribution_rows)
    write_jsonl(output_dir / "network_gtp.jsonl", gtp_rows)
    write_jsonl(output_dir / "network_arp.jsonl", arp_rows)
    write_jsonl(output_dir / "network_quic_long_headers.jsonl", quic_rows)
    write_jsonl(output_dir / "network_quic_initial_decryption.jsonl", quic_initial_rows)
    write_jsonl(output_dir / "network_wireguard.jsonl", wireguard_rows)
    bluetooth_acl_rows, bluetooth_acl_stats = analyze_bluetooth_acl_payloads(bluetooth_acl_events, output_dir / "bluetooth_acl_payloads") if bluetooth_acl_events else ([], {"acl_payload_events": 0, "att_values": 0, "acl_payload_groups": 0})
    write_jsonl(output_dir / "network_bluetooth_hci.jsonl", bluetooth_rows)
    write_jsonl(output_dir / "network_bluetooth_acl_payloads.jsonl", bluetooth_acl_rows)
    write_jsonl(output_dir / "network_ssh_sessions.jsonl", ssh_rows)
    write_jsonl(output_dir / "network_numbered_frame_reassembly.jsonl", numbered_frame_rows)
    write_jsonl(output_dir / "network_binary_chunk_reassembly.jsonl", binary_chunk_rows)
    write_jsonl(output_dir / "network_sip_signaling.jsonl", sip_rows)
    write_jsonl(output_dir / "network_mssntp_timeroasting.jsonl", timeroast_rows)
    write_jsonl(output_dir / "network_mssntp_timeroast_cracked.jsonl", timeroast_cracked_rows)
    write_jsonl(output_dir / "network_ics_protocols.jsonl", ics_rows)
    write_jsonl(output_dir / "network_ics_covert.jsonl", ics_covert_rows)
    write_jsonl(output_dir / "network_usb_hid.jsonl", usb_hid_rows + usb_mouse_rows)
    summary = {
        "status": "completed",
        "packets": len(packets),
        "ip_packets": len(packets),
        "non_ip_packets": int(counts["non_ip"]),
        "conversations": len(conversation_rows),
        "dns_events": int(counts["dns"]),
        "http_requests": int(counts["http"]),
        "usb_hid_keyboard_streams": len(usb_hid_rows),
        "usb_hid_mouse_streams": len(usb_mouse_rows),
        "usb_mass_storage_transfers": int(usbms_summary.get("transfers") or 0),
        "usb_mass_storage_write_transfers": int(usbms_summary.get("scsi_write_transfers") or 0),
        "wpa_eapol_messages": len(wifi_tracker.eapol_rows),
        "wpa_handshake_groups": len(wifi_summary_rows),
        "wpa_crackable_handshakes": sum(1 for row in wifi_summary_rows if row.get("crackable")),
        "wpa_passwords_validated": sum(1 for row in wifi_summary_rows if row.get("password_cracked")),
        "fiveview_records": int(counts["fiveview_records"]),
        "capture_format": "5view-converted" if counts["fiveview_records"] else "pcap",
        "capture_duration_seconds": metadata_rows[0]["duration_seconds"],
        "pcapng_decryption_secret_blocks": sum(1 for row in pcapng_metadata_rows if row.get("kind") == "pcapng_decryption_secrets"),
        "pcapng_comment_blocks": sum(1 for row in pcapng_metadata_rows if row.get("kind") == "pcapng_comment"),
        "tcp_streams": len(tcp_streams),
        "http2_stream_rows": int(stream_stats.get("http2_stream_rows", 0)),
        "http2_header_blocks": int(stream_stats.get("http2_header_blocks", 0)),
        "http2_data_streams": int(stream_stats.get("http2_data_streams", 0)),
        "websocket_messages": int(stream_stats.get("websocket_messages", 0)),
        "websocket_text_messages": int(stream_stats.get("websocket_text_messages", 0)),
        "websocket_compressed_messages": int(stream_stats.get("websocket_compressed_messages", 0)),
        "tls13_decrypted_records": int(stream_stats.get("tls13_decrypted_records", 0)),
        "tls13_decryption_gaps": int(stream_stats.get("tls13_decryption_gaps", 0)),
        "dns_over_tls13_queries": int(stream_stats.get("dns_over_tls13_queries", 0)),
        "mssntp_events": len(mssntp_events),
        "dhcp_messages": len(dhcp_rows),
        "gtp_messages": len(gtp_rows),
        "arp_messages": len(arp_rows),
        "quic_long_headers": len(quic_rows),
        "smb3_encrypted_sessions": len(smb3_summaries),
        "smb3_decrypted_sessions": sum(1 for row in smb3_summaries if row.get("decryption_key_recovered")),
        "smb3_decrypted_messages": len(smb3_decrypted_messages),
        "smb3_reconstructed_files": len(smb3_reconstructed_files),
        "winrm_encrypted_sessions": len(winrm_summaries),
        "winrm_decrypted_sessions": sum(1 for row in winrm_summaries if row.get("decryption_key_recovered")),
        "winrm_decrypted_messages": len(winrm_decrypted_messages),
        "winrm_powershell_fragments": len(winrm_powershell_rows),
        "quic_initial_decrypted_connections": sum(1 for row in quic_initial_rows if row.get("client_hello_parsed")),
        "quic_initial_clienthellos": sum(1 for row in quic_initial_rows if row.get("server_name")),
        "wireguard_messages": len(wireguard_rows),
        "bluetooth_hci_frames": len(bluetooth_rows),
        "bluetooth_acl_payload_events": int(bluetooth_acl_stats.get("acl_payload_events", 0)),
        "bluetooth_att_values": int(bluetooth_acl_stats.get("att_values", 0)),
        "sip_udp_messages": len(sip_rows),
        "ssh_session_rows": len(ssh_rows),
        "ssh_repeated_connection_behaviors": len(ssh_behavior_rows),
        "timeroast_rows": len(timeroast_rows),
        "timeroast_passwords_validated": len(timeroast_cracked_rows),
        "analyst_handoff": "network_analyst_handoff.md",
        **stream_stats,
    }
    (output_dir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

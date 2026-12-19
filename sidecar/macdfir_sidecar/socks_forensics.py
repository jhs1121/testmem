from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

SOCKS5_METHODS = {0: "no-authentication", 1: "gssapi", 2: "username-password"}
SOCKS5_COMMANDS = {1: "connect", 2: "bind", 3: "udp-associate"}
SOCKS5_REPLIES = {0: "succeeded", 1: "general-server-failure", 2: "connection-not-allowed", 3: "network-unreachable", 4: "host-unreachable", 5: "connection-refused", 6: "ttl-expired", 7: "command-not-supported", 8: "address-type-not-supported"}


def printable_strings(data: bytes, minimum: int = 4, limit: int = 40) -> list[str]:
    return [m.group(0).decode("ascii", "replace") for m in re.finditer(rb"[ -~]{%d,}" % minimum, data)][:limit]


def parse_address(data: bytes, offset: int) -> tuple[dict[str, Any], int] | None:
    if offset >= len(data):
        return None
    atyp = data[offset]
    offset += 1
    if atyp == 1:
        if offset + 4 > len(data):
            return None
        host = ".".join(str(x) for x in data[offset:offset + 4])
        offset += 4
        name = "ipv4"
    elif atyp == 3:
        if offset >= len(data):
            return None
        length = data[offset]
        offset += 1
        if offset + length > len(data):
            return None
        host = data[offset:offset + length].decode("utf-8", "replace")
        offset += length
        name = "domain"
    elif atyp == 4:
        if offset + 16 > len(data):
            return None
        parts = [data[offset + i:offset + i + 2].hex() for i in range(0, 16, 2)]
        host = ":".join(parts)
        offset += 16
        name = "ipv6"
    else:
        return None
    if offset + 2 > len(data):
        return None
    port = int.from_bytes(data[offset:offset + 2], "big")
    offset += 2
    return {"address_type": atyp, "address_type_name": name, "host": host, "port": port}, offset


def parse_socks5_client(data: bytes) -> dict[str, Any] | None:
    if len(data) < 3 or data[0] != 5 or not (1 <= data[1] <= 12) or len(data) < 2 + data[1]:
        return None
    nmethods = data[1]
    methods = data[2:2 + nmethods]
    if not any(method in SOCKS5_METHODS for method in methods):
        return None
    cursor = 2 + nmethods
    row: dict[str, Any] = {
        "kind": "socks5_client_greeting",
        "version": 5,
        "methods_offered": [SOCKS5_METHODS.get(x, f"method-{x}") for x in methods],
        "methods_offered_ids": list(methods),
    }
    # RFC1929 username/password subnegotiation is client-side. Password bytes are
    # fingerprinted only; the original stream export remains authoritative evidence.
    if cursor + 2 <= len(data) and data[cursor] == 1:
        ulen_pos = cursor + 1
        ulen = data[ulen_pos]
        user_start = ulen_pos + 1
        user_end = user_start + ulen
        if user_end < len(data):
            plen = data[user_end]
            pass_start = user_end + 1
            pass_end = pass_start + plen
            if pass_end <= len(data):
                username = data[user_start:user_end].decode("utf-8", "replace")
                password = data[pass_start:pass_end]
                row["auth_username"] = username
                row["auth_password_sha256"] = hashlib.sha256(password).hexdigest()
                row["auth_password_length"] = len(password)
                row["auth_method"] = "username-password"
                cursor = pass_end
    if cursor + 4 <= len(data) and data[cursor] == 5 and data[cursor + 1] in SOCKS5_COMMANDS and data[cursor + 2] == 0:
        parsed = parse_address(data, cursor + 3)
        if parsed:
            address, end = parsed
            row.update({
                "kind": "socks5_client_request",
                "command_id": data[cursor + 1],
                "command": SOCKS5_COMMANDS[data[cursor + 1]],
                "target_host": address["host"],
                "target_port": address["port"],
                "target_address_type": address["address_type_name"],
                "request_end_offset": end,
                "payload_offset": end,
                "payload_length": max(0, len(data) - end),
                "payload_sha256": hashlib.sha256(data[end:]).hexdigest() if end < len(data) else "",
            })
    return row


def parse_socks5_server(data: bytes) -> dict[str, Any] | None:
    if len(data) < 4 or data[0] != 5 or data[1] not in SOCKS5_METHODS or data[1] == 1:
        return None
    row: dict[str, Any] = {"kind": "socks5_server_method_selection", "version": 5, "selected_method_id": data[1], "selected_method": SOCKS5_METHODS.get(data[1], f"method-{data[1]}")}
    cursor = 2
    if row["selected_method_id"] == 2 and cursor + 2 <= len(data) and data[cursor] == 1:
        row["auth_status"] = data[cursor + 1]
        row["auth_success"] = data[cursor + 1] == 0
        cursor += 2
    if cursor + 4 <= len(data) and data[cursor] == 5 and data[cursor + 2] == 0:
        reply = data[cursor + 1]
        parsed = parse_address(data, cursor + 3)
        if parsed:
            address, end = parsed
            row.update({
                "kind": "socks5_server_reply",
                "reply_code": reply,
                "reply": SOCKS5_REPLIES.get(reply, f"reply-{reply}"),
                "connect_success": reply == 0,
                "bind_host": address["host"],
                "bind_port": address["port"],
                "bind_address_type": address["address_type_name"],
                "reply_end_offset": end,
                "payload_offset": end,
                "payload_length": max(0, len(data) - end),
                "payload_sha256": hashlib.sha256(data[end:]).hexdigest() if end < len(data) else "",
            })
    return row


def parse_socks4_client(data: bytes) -> dict[str, Any] | None:
    if len(data) < 9 or data[0] != 4 or data[1] not in {1, 2}:
        return None
    port = int.from_bytes(data[2:4], "big")
    ip = ".".join(str(x) for x in data[4:8])
    cursor = 8
    user_end = data.find(b"\x00", cursor, min(len(data), cursor + 512))
    if user_end < 0:
        return None
    username = data[cursor:user_end].decode("utf-8", "replace")
    cursor = user_end + 1
    host = ip
    address_type = "ipv4"
    # SOCKS4a uses intentionally invalid 0.0.0.x addresses followed by a domain.
    if data[4:7] == b"\x00\x00\x00" and data[7] != 0:
        domain_end = data.find(b"\x00", cursor, min(len(data), cursor + 512))
        if domain_end >= 0:
            host = data[cursor:domain_end].decode("utf-8", "replace")
            cursor = domain_end + 1
            address_type = "domain"
    return {"kind": "socks4_client_request", "version": 4, "command_id": data[1], "command": "connect" if data[1] == 1 else "bind", "username": username, "target_host": host, "target_port": port, "target_address_type": address_type, "request_end_offset": cursor, "payload_offset": cursor, "payload_length": max(0, len(data) - cursor), "payload_sha256": hashlib.sha256(data[cursor:]).hexdigest() if cursor < len(data) else ""}


def parse_socks4_server(data: bytes) -> dict[str, Any] | None:
    if len(data) < 8 or data[0] != 0:
        return None
    code = data[1]
    if code not in {90, 91, 92, 93}:
        return None
    return {"kind": "socks4_server_reply", "version": 4, "reply_code": code, "reply": "granted" if code == 90 else "rejected-or-failed", "connect_success": code == 90, "bind_port": int.from_bytes(data[2:4], "big"), "bind_host": ".".join(str(x) for x in data[4:8]), "reply_end_offset": 8, "payload_offset": 8, "payload_length": max(0, len(data) - 8), "payload_sha256": hashlib.sha256(data[8:]).hexdigest() if len(data) > 8 else ""}


def parse_socks_direction(data: bytes) -> dict[str, Any] | None:
    candidates = [parse_socks5_client(data), parse_socks5_server(data), parse_socks4_client(data), parse_socks4_server(data)]
    candidates = [candidate for candidate in candidates if candidate]
    if not candidates:
        return None

    def priority(row: dict[str, Any]) -> int:
        kind = str(row.get("kind") or "")
        if kind.endswith("server_reply") or kind.endswith("client_request"):
            return 4
        if kind.endswith("server_method_selection"):
            return 2
        return 1

    return max(candidates, key=priority)


def analyze_socks_streams(assembled: dict[tuple[Any, ...], tuple[bytes, bool, str]], object_dir: Path | None = None) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    parsed_directions: dict[tuple[Any, ...], dict[str, Any]] = {}
    export_dir = object_dir / "socks_payloads" if object_dir is not None else None
    for direction, (data, truncated, first_seen) in assembled.items():
        parsed = parse_socks_direction(data[:20 * 1024 * 1024])
        if not parsed:
            continue
        src, sport, dst, dport = direction
        parsed_directions[direction] = parsed
        row = {
            **parsed,
            "type": parsed["kind"],
            "severity": "high" if parsed.get("auth_password_sha256") else "medium",
            "timestamp": first_seen,
            "src": src,
            "sport": sport,
            "dst": dst,
            "dport": dport,
            "stream_truncated": truncated,
            "manual_next_step": "SOCKS handshake metadata is parsed from the reassembled stream. A CONNECT target is a requested destination, not proof of a successful tunnel unless paired with a successful server reply; inspect payload exports after the handshake for the encapsulated protocol.",
        }
        payload_offset = int(parsed.get("payload_offset") or 0)
        payload = data[payload_offset:] if payload_offset and payload_offset < len(data) else b""
        if payload and export_dir is not None:
            export_dir.mkdir(parents=True, exist_ok=True)
            digest = hashlib.sha256(payload).hexdigest()
            suffix = "server" if "server" in parsed["kind"] else "client"
            export_path = export_dir / f"{src}_{sport}-{dst}_{dport}-{suffix}-{digest[:12]}.bin"
            try:
                export_path.write_bytes(payload[:20 * 1024 * 1024])
                row["payload_export_path"] = str(export_path)
                row["payload_printable_strings"] = printable_strings(payload[:1024 * 1024])
                row["payload_magic"] = next((name for magic, name in [(b"HTTP/", "http-response"), (b"SSH-", "ssh"), (b"PK\x03\x04", "zip"), (b"MZ", "pe"), (b"\x7fELF", "elf"), (b"\x16\x03", "tls-record")] if payload.startswith(magic)), "")
            except OSError:
                pass
        rows.append(row)

    summaries = []
    seen_pairs = set()
    for direction, parsed in parsed_directions.items():
        reverse = (direction[2], direction[3], direction[0], direction[1])
        pair_key = tuple(sorted((direction, reverse)))
        if pair_key in seen_pairs:
            continue
        seen_pairs.add(pair_key)
        forward = parsed_directions.get(direction) or {}
        backward = parsed_directions.get(reverse) or {}
        request = forward if "client_request" in str(forward.get("kind")) else backward if "client_request" in str(backward.get("kind")) else None
        reply = forward if "server_reply" in str(forward.get("kind")) else backward if "server_reply" in str(backward.get("kind")) else None
        if not request:
            continue
        src, sport, dst, dport = direction if request is forward else reverse
        summary = {
            "kind": "socks_tunnel_summary",
            "type": "socks_tunnel_summary",
            "severity": "high" if reply and reply.get("connect_success") else "medium",
            "src": src,
            "sport": sport,
            "dst": dst,
            "dport": dport,
            "socks_version": request.get("version"),
            "command": request.get("command"),
            "target_host": request.get("target_host"),
            "target_port": request.get("target_port"),
            "target_address_type": request.get("target_address_type"),
            "auth_username": request.get("auth_username", ""),
            "auth_password_sha256": request.get("auth_password_sha256", ""),
            "reply": reply.get("reply") if reply else "",
            "connect_success": bool(reply and reply.get("connect_success")),
            "answer_candidate": f"{request.get('target_host')}:{request.get('target_port')}",
            "manual_next_step": "Tunnel endpoint reconstructed from SOCKS control metadata. Success requires the paired server reply; even then, target reachability does not identify the encapsulated application protocol. Continue with payload export hashes/magic/printable strings and endpoint threat context.",
        }
        summaries.append(summary)
    rows.extend(summaries)
    return rows

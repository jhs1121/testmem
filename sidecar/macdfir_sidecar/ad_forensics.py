from __future__ import annotations

import hashlib
import re
import struct
from pathlib import Path
from typing import Any


def left_rotate(value: int, count: int) -> int:
    return ((value << count) | (value >> (32 - count))) & 0xFFFFFFFF


def md4(data: bytes) -> bytes:
    """Pure-Python MD4 for forensic hash verification where OpenSSL disables MD4."""
    original_bit_len = len(data) * 8
    data += b"\x80"
    while len(data) % 64 != 56:
        data += b"\x00"
    data += struct.pack("<Q", original_bit_len)
    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    for offset in range(0, len(data), 64):
        words = struct.unpack("<16I", data[offset:offset + 64])
        aa, bb, cc, dd = a, b, c, d
        def f(x: int, y: int, z: int) -> int:
            return (x & y) | (~x & z)
        def g(x: int, y: int, z: int) -> int:
            return (x & y) | (x & z) | (y & z)
        def h(x: int, y: int, z: int) -> int:
            return x ^ y ^ z
        for index, shift in ((0, 3), (1, 7), (2, 11), (3, 19), (4, 3), (5, 7), (6, 11), (7, 19), (8, 3), (9, 7), (10, 11), (11, 19), (12, 3), (13, 7), (14, 11), (15, 19)):
            if index % 4 == 0:
                a = left_rotate((a + f(b, c, d) + words[index]) & 0xFFFFFFFF, shift)
            elif index % 4 == 1:
                d = left_rotate((d + f(a, b, c) + words[index]) & 0xFFFFFFFF, shift)
            elif index % 4 == 2:
                c = left_rotate((c + f(d, a, b) + words[index]) & 0xFFFFFFFF, shift)
            else:
                b = left_rotate((b + f(c, d, a) + words[index]) & 0xFFFFFFFF, shift)
        # Round 2, scheduled in groups of four as specified by RFC 1320.
        sequence = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15]
        for step, index in enumerate(sequence):
            shift = (3, 5, 9, 13)[step % 4]
            if step % 4 == 0:
                a = left_rotate((a + g(b, c, d) + words[index] + 0x5A827999) & 0xFFFFFFFF, shift)
            elif step % 4 == 1:
                d = left_rotate((d + g(a, b, c) + words[index] + 0x5A827999) & 0xFFFFFFFF, shift)
            elif step % 4 == 2:
                c = left_rotate((c + g(d, a, b) + words[index] + 0x5A827999) & 0xFFFFFFFF, shift)
            else:
                b = left_rotate((b + g(c, d, a) + words[index] + 0x5A827999) & 0xFFFFFFFF, shift)
        sequence = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15]
        for step, index in enumerate(sequence):
            shift = (3, 9, 11, 15)[step % 4]
            if step % 4 == 0:
                a = left_rotate((a + h(b, c, d) + words[index] + 0x6ED9EBA1) & 0xFFFFFFFF, shift)
            elif step % 4 == 1:
                d = left_rotate((d + h(a, b, c) + words[index] + 0x6ED9EBA1) & 0xFFFFFFFF, shift)
            elif step % 4 == 2:
                c = left_rotate((c + h(d, a, b) + words[index] + 0x6ED9EBA1) & 0xFFFFFFFF, shift)
            else:
                b = left_rotate((b + h(c, d, a) + words[index] + 0x6ED9EBA1) & 0xFFFFFFFF, shift)
        a = (a + aa) & 0xFFFFFFFF
        b = (b + bb) & 0xFFFFFFFF
        c = (c + cc) & 0xFFFFFFFF
        d = (d + dd) & 0xFFFFFFFF
    return struct.pack("<4I", a, b, c, d)


def nt_hash(password: str) -> bytes:
    return md4(password.encode("utf-16-le"))


def parse_mssntp_event(payload: bytes, src: str, dst: str, sport: int, dport: int, timestamp: str, packet_index: int) -> dict[str, Any] | None:
    if len(payload) < 68 or len(payload) > 128:
        return None
    first = payload[0]
    mode = first & 7
    if mode not in {3, 4}:
        return None
    body = payload[:48]
    key_id = int.from_bytes(payload[-20:-16], "big")
    mac = payload[-16:]
    if not key_id:
        return None
    return {
        "kind": "mssntp_authenticated_ntp",
        "mode": "client" if mode == 3 else "server" if mode == 4 else str(mode),
        "src": src,
        "dst": dst,
        "sport": sport,
        "dport": dport,
        "timestamp": timestamp,
        "packet_index": packet_index,
        "key_id": key_id,
        "rid_candidate": key_id,
        "ntp_body_sha256": hashlib.sha256(body).hexdigest(),
        "ntp_body_hex": body.hex(),
        "mac_hex": mac.hex(),
    }


def extract_hostname_candidates(blob: bytes, max_candidates: int = 500) -> list[str]:
    candidates: list[str] = []
    def add(value: str) -> None:
        value = value.strip().strip("$").lower()
        if 3 <= len(value) <= 15 and re.fullmatch(r"[a-z][a-z0-9-]*[a-z0-9]", value) and value not in candidates:
            candidates.append(value)
    for match in re.finditer(rb"(?<![A-Za-z0-9])[A-Za-z][A-Za-z0-9-]{2,15}\$?(?![A-Za-z0-9])", blob):
        token = match.group(0).decode("ascii", "ignore")
        if re.search(r"\d", token) or token.endswith("$"):
            add(token)
    utf16_pattern = rb"((?:[A-Za-z0-9-]\x00){3,16})"
    for match in re.finditer(utf16_pattern, blob):
        try:
            token = match.group(1).decode("utf-16-le", "ignore").strip("$")
        except Exception:
            continue
        if re.search(r"\d", token) or match.group(1).endswith(b"$\x00"):
            add(token)
    return candidates[:max_candidates]


def analyze_timeroasting(events: list[dict[str, Any]], capture_blob: bytes = b"", max_rows: int = 1000) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    clients: dict[tuple[str, str], list[dict[str, Any]]] = {}
    servers: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for event in events:
        if event.get("mode") == "client":
            clients.setdefault((event["src"], event["dst"]), []).append(event)
        elif event.get("mode") == "server":
            servers.setdefault((event["src"], event["dst"]), []).append(event)
    rows: list[dict[str, Any]] = []
    cracked: list[dict[str, Any]] = []
    hostname_candidates = extract_hostname_candidates(capture_blob) if capture_blob else []
    for (client, server), client_events in sorted(clients.items()):
        reverse = servers.get((server, client), [])
        unique_keys = {int(item.get("key_id") or 0) for item in client_events}
        if len(unique_keys) < 5 or not reverse:
            continue
        summary = {
            "kind": "mssntp_timeroasting_pattern",
            "attacker_ip": client,
            "domain_controller_ip": server,
            "request_count": len(client_events),
            "response_count": len(reverse),
            "unique_key_id_count": len(unique_keys),
            "rid_min": min(unique_keys),
            "rid_max": max(unique_keys),
            "attack_name": "Timeroasting",
            "manual_next_step": "Authenticated MS-SNTP responses are exported with key IDs, exact 48-byte NTP bodies and MACs. Crack offline as MD5(NT_hash || ntp_body); computer-account candidates can be derived from LSARPC/AD enumeration rows. Do not treat the traffic pattern alone as proof of password recovery.",
        }
        rows.append(summary)
        for response in reverse[:max_rows]:
            row = dict(response)
            row["kind"] = "mssntp_timeroast_response"
            row["attack_name"] = "Timeroasting"
            row["attacker_ip"] = client
            row["domain_controller_ip"] = server
            row["crack_format"] = "md5(nt_hash(utf16le(password)) + ntp_body_hex)"
            body = bytes.fromhex(str(row.get("ntp_body_hex") or ""))
            mac = str(row.get("mac_hex") or "")
            hits = []
            for candidate in hostname_candidates:
                digest = hashlib.md5(nt_hash(candidate) + body).hexdigest()
                if digest == mac:
                    hits.append(candidate)
                    cracked_row = dict(row)
                    cracked_row.update({"kind": "mssntp_timeroast_cracked_machine_account", "password_candidate": candidate, "password_sha256": hashlib.sha256(candidate.encode()).hexdigest(), "verification": "exact MD5(NT_HASH||NTP_BODY) match"})
                    cracked.append(cracked_row)
                    break
            row["hostname_candidates_tested"] = len(hostname_candidates)
            row["password_recovered"] = bool(hits)
            if hits:
                row["password_sha256"] = hashlib.sha256(hits[0].encode()).hexdigest()
            rows.append(row)
    return rows[:max_rows], cracked[:100]

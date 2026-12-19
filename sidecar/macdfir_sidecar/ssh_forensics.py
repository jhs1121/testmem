"""SSH protocol metadata extraction from reassembled TCP streams."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

BANNER_RE = re.compile(rb"^(SSH-(?:1\.99|2\.0|1\.5)-[^\r\n]{0,200})(?:\r?\n)")
WEAK_KEX = {"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1"}
WEAK_CIPHERS = {"3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc", "blowfish-cbc", "arcfour", "arcfour128", "arcfour256", "none"}
WEAK_MACS = {"hmac-md5", "hmac-md5-96", "hmac-sha1-96", "none"}
WEAK_HOSTKEY = {"ssh-dss"}


def clean_ascii(data: bytes, limit: int = 500) -> str:
    return data[:limit].decode("utf-8", "replace")


def read_name_list(payload: bytes, offset: int) -> tuple[list[str], int] | None:
    if offset + 4 > len(payload):
        return None
    length = int.from_bytes(payload[offset:offset + 4], "big")
    offset += 4
    if length > 8192 or offset + length > len(payload):
        return None
    values = payload[offset:offset + length].decode("ascii", "replace").split(",") if length else []
    return values, offset + length


def parse_kexinit(payload: bytes) -> dict[str, Any] | None:
    if len(payload) < 17 or payload[0] != 20:
        return None
    names = [
        "kex_algorithms", "server_host_key_algorithms", "encryption_algorithms_client_to_server",
        "encryption_algorithms_server_to_client", "mac_algorithms_client_to_server",
        "mac_algorithms_server_to_client", "compression_algorithms_client_to_server",
        "compression_algorithms_server_to_client", "languages_client_to_server", "languages_server_to_client",
    ]
    result: dict[str, Any] = {}
    offset = 17
    for name in names:
        item = read_name_list(payload, offset)
        if item is None:
            return None
        values, offset = item
        result[name] = values
    weak = set(result.get("kex_algorithms", [])) & WEAK_KEX
    weak |= set(result.get("encryption_algorithms_client_to_server", [])) & WEAK_CIPHERS
    weak |= set(result.get("encryption_algorithms_server_to_client", [])) & WEAK_CIPHERS
    weak |= set(result.get("mac_algorithms_client_to_server", [])) & WEAK_MACS
    weak |= set(result.get("mac_algorithms_server_to_client", [])) & WEAK_MACS
    weak |= set(result.get("server_host_key_algorithms", [])) & WEAK_HOSTKEY
    result["weak_algorithm_candidates"] = sorted(weak)
    return result


def parse_ssh_stream(data: bytes) -> dict[str, Any]:
    result: dict[str, Any] = {"banner": "", "kexinit": None, "packet_count": 0, "message_types": {}, "parse_error": ""}
    match = BANNER_RE.match(data[:512])
    if not match:
        return result
    banner = match.group(1).decode("ascii", "replace")
    result["banner"] = banner
    parts = banner.split("-", 2)
    if len(parts) >= 3:
        result["protocol"] = parts[1]
        software = parts[2].split(None, 1)[0]
        result["software"] = software
        if " " in parts[2]:
            result["comments"] = parts[2].split(None, 1)[1][:160]
    pos = match.end()
    message_types: dict[int, int] = {}
    while pos + 5 <= len(data) and result["packet_count"] < 30:
        packet_length = int.from_bytes(data[pos:pos + 4], "big")
        if packet_length < 5 or packet_length > 65535 or pos + 4 + packet_length > len(data):
            if not result["packet_count"]:
                result["parse_error"] = "no complete SSH binary packet after banner"
            break
        if (packet_length + 4) % 8:
            # Pre-encryption packets are block aligned.  Misalignment here means
            # this stream is already encrypted/truncated, so stop without claiming semantics.
            result["parse_error"] = "unaligned or encrypted packet boundary"
            break
        padding_length = data[pos + 4]
        payload_length = packet_length - padding_length - 1
        if payload_length <= 0 or pos + 5 + payload_length > len(data):
            result["parse_error"] = "invalid padding/payload length"
            break
        payload = data[pos + 5:pos + 5 + payload_length]
        message_type = payload[0]
        message_types[message_type] = message_types.get(message_type, 0) + 1
        if message_type == 20 and result["kexinit"] is None:
            result["kexinit"] = parse_kexinit(payload)
        result["packet_count"] += 1
        pos += 4 + packet_length
        if message_type == 21:  # NEWKEYS: subsequent packets are encrypted.
            result["encrypted_after_newkeys"] = True
            break
    result["message_types"] = {str(key): value for key, value in sorted(message_types.items())}
    result["binary_offset"] = pos
    return result


def endpoint_role(direction: tuple[Any, ...]) -> str:
    _src, sport, _dst, dport = direction
    if int(sport or 0) == 22:
        return "server-to-client"
    if int(dport or 0) == 22:
        return "client-to-server"
    return "unknown"


def analyze_ssh_streams(assembled: dict[tuple[Any, ...], tuple[bytes, bool, str]], object_dir: Path | None = None) -> list[dict[str, Any]]:
    ssh_directions = {direction: value for direction, value in assembled.items() if int(direction[1] or 0) == 22 or int(direction[3] or 0) == 22 or bytes(value[0]).startswith(b"SSH-")}
    if not ssh_directions:
        return []
    parsed: dict[tuple[Any, ...], dict[str, Any]] = {}
    for direction, (data, truncated, first_seen) in ssh_directions.items():
        parsed[direction] = parse_ssh_stream(data)
    rows: list[dict[str, Any]] = []
    session: dict[str, Any] = {"type": "ssh_session_metadata", "severity": "medium", "kind": "ssh_session_metadata"}
    first_seen = ""
    total_plaintext_packets = 0
    weak_algorithms: set[str] = set()
    for direction, meta in parsed.items():
        src, sport, dst, dport = direction
        data, truncated, stream_first_seen = ssh_directions[direction]
        first_seen = first_seen or stream_first_seen
        role = endpoint_role(direction)
        total_plaintext_packets += int(meta.get("packet_count") or 0)
        if role.startswith("server"):
            session["server"] = src
            session["server_port"] = sport
            session["client"] = dst
            session["client_port"] = dport
            session["server_banner"] = meta.get("banner", "")
            session["server_software"] = meta.get("software", "")
        elif role.startswith("client"):
            session["client"] = src
            session["client_port"] = sport
            session["server"] = dst
            session["server_port"] = dport
            session["client_banner"] = meta.get("banner", "")
            session["client_software"] = meta.get("software", "")
        kex = meta.get("kexinit") or {}
        if kex:
            weak_algorithms.update(kex.get("weak_algorithm_candidates") or [])
            rows.append({
                "type": "ssh_kexinit", "severity": "medium", "kind": "ssh_kexinit", "timestamp": stream_first_seen,
                "src": src, "sport": sport, "dst": dst, "dport": dport, "direction": role,
                "kex_algorithms": kex.get("kex_algorithms", [])[:20], "server_host_key_algorithms": kex.get("server_host_key_algorithms", [])[:20],
                "encryption_client_to_server": kex.get("encryption_algorithms_client_to_server", [])[:20],
                "encryption_server_to_client": kex.get("encryption_server_to_client", [])[:20],
                "mac_client_to_server": kex.get("mac_algorithms_client_to_server", [])[:20],
                "mac_server_to_client": kex.get("mac_algorithms_server_to_client", [])[:20],
                "weak_algorithm_candidates": kex.get("weak_algorithm_candidates", []),
                "manual_next_step": "SSH KEXINIT algorithms are plaintext metadata. Session content after NEWKEYS is encrypted; do not infer commands, passwords or successful login from these rows. Use banners, connection counts and endpoint behavior for attribution questions.",
            })
    if not any(key in session for key in ("server", "client")):
        directions = sorted(ssh_directions)
        if directions:
            src, sport, dst, dport = directions[0]
            session.update({"client": src, "client_port": sport, "server": dst, "server_port": dport})
    session.update({
        "timestamp": first_seen,
        "plaintext_ssh_packets": total_plaintext_packets,
        "weak_algorithm_candidates": sorted(weak_algorithms),
        "manual_next_step": "SSH session banners/KEX metadata extracted. Encrypted session contents are not decrypted or reconstructed; correlate repeated short-lived connections for brute-force behavior and inspect endpoint auth.log for authentication outcomes.",
    })
    if session.get("server_banner") or session.get("client_banner") or rows:
        rows.insert(0, session)
    if object_dir is not None:
        stream_dir = object_dir / "ssh_streams"
        for direction, (data, truncated, stream_first_seen) in ssh_directions.items():
            if not data:
                continue
            src, sport, dst, dport = direction
            stream_dir.mkdir(parents=True, exist_ok=True)
            digest = hashlib.sha256(data).hexdigest()
            target = stream_dir / f"ssh-{src}-{sport}-to-{dst}-{dport}-{digest[:12]}.bin"
            if not target.exists():
                target.write_bytes(data)
            rows.append({
                "type": "ssh_raw_stream_export", "severity": "medium", "kind": "ssh_raw_stream_export", "timestamp": stream_first_seen,
                "src": src, "sport": sport, "dst": dst, "dport": dport, "export_path": str(target), "sha256": digest,
                "stream_bytes": len(data), "truncated": bool(truncated),
                "manual_next_step": "Raw reassembled SSH stream exported for manual validation. It includes plaintext banners/KEX followed by encrypted records; do not treat encrypted bytes as recoverable plaintext without independently proven key material.",
            })
    return rows


def summarize_ssh_behavior(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str], int] = {}
    timestamps: dict[tuple[str, str], list[str]] = {}
    for row in rows:
        if row.get("kind") != "ssh_session_metadata":
            continue
        key = (str(row.get("client") or ""), str(row.get("server") or ""))
        if not all(key):
            continue
        groups[key] = groups.get(key, 0) + 1
        timestamps.setdefault(key, []).append(str(row.get("timestamp") or ""))
    output = []
    for (client, server), count in sorted(groups.items()):
        if count >= 5:
            output.append({
                "type": "ssh_repeated_connection_behavior", "severity": "high", "kind": "ssh_repeated_connection_behavior",
                "client": client, "server": server, "connection_count": count, "first_seen": min(timestamps[(client, server)]), "last_seen": max(timestamps[(client, server)]),
                "answer_candidate": f"{client} initiated {count} SSH connections to {server}",
                "manual_next_step": "Repeated SSH TCP sessions are consistent with scanning/brute force or automation, but this count alone does not prove password guessing or success. Correlate auth.log Accepted/Failed rows and client timing before answering attribution questions.",
            })
    return output

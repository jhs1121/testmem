from __future__ import annotations

import hashlib
import hmac
import json
import struct
from pathlib import Path
from typing import Any, Callable

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:  # pragma: no cover
    Cipher = algorithms = modes = AESGCM = None

# QUIC Initial decryption is publicly derivable metadata recovery, not keylog
# decryption: RFC 9001 salts are public and the initial secret is derived from
# the client Initial DCID. Implementation informed by RFC 9000/9001 and the
# public fnet QUIC research implementation.
QUIC_INITIAL_SALTS = {
    0x00000001: bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"),
    0x6B3343CF: bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9"),
    0x709A50C4: bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9"),
    0xFF00001D: bytes.fromhex("afbfec289943d24c9a5e5fee14bd0efa5dfab56f"),
}
QUIC_V2_VERSIONS = {0x6B3343CF, 0x709A50C4}


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(secret: bytes, info: bytes, length: int) -> bytes:
    output = b""
    block = b""
    counter = 1
    while len(output) < length:
        block = hmac.new(secret, block + info + bytes([counter]), hashlib.sha256).digest()
        output += block
        counter += 1
    return output[:length]


def hkdf_expand_label(secret: bytes, label: bytes, length: int, context: bytes = b"") -> bytes:
    info = struct.pack("!H", length) + bytes([len(label)]) + label + bytes([len(context)]) + context
    return hkdf_expand(secret, info, length)


def quic_varint(data: bytes, offset: int) -> tuple[int, int]:
    first = data[offset]
    length = 1 << (first >> 6)
    if offset + length > len(data):
        raise ValueError("truncated QUIC varint")
    value = first & 0x3F
    for pos in range(offset + 1, offset + length):
        value = (value << 8) | data[pos]
    return value, offset + length


def aes_ecb_encrypt_block(key: bytes, block: bytes) -> bytes:
    if Cipher is None:
        raise RuntimeError("cryptography dependency unavailable")
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(block) + encryptor.finalize()


def initial_secrets(version: int, dcid: bytes) -> dict[str, dict[str, bytes]]:
    salt = QUIC_INITIAL_SALTS.get(version)
    if salt is None:
        raise ValueError(f"unsupported QUIC version 0x{version:08x}")
    initial_secret = hkdf_extract(salt, dcid)
    result: dict[str, dict[str, bytes]] = {}
    label_prefix = b"tls13 "
    key_prefix = b"quicv2" if version in QUIC_V2_VERSIONS else b"quic"
    # RFC 9369 uses the quicv2 label string with tls13 prefix in observed
    # implementations; v1 uses tls13 quic. Decryption authentication decides.
    for role in ("client", "server"):
        secret = hkdf_expand_label(initial_secret, label_prefix + role.encode() + b" in", 32)
        result[role] = {
            "secret": secret,
            "key": hkdf_expand_label(secret, label_prefix + key_prefix + b" key", 16),
            "iv": hkdf_expand_label(secret, label_prefix + key_prefix + b" iv", 12),
            "hp": hkdf_expand_label(secret, label_prefix + key_prefix + b" hp", 16),
        }
    return result


def parse_initial_header(packet: bytes) -> dict[str, Any] | None:
    if len(packet) < 12 or not packet[0] & 0x80 or not packet[0] & 0x40:
        return None
    version = int.from_bytes(packet[1:5], "big")
    if version == 0 or version not in QUIC_INITIAL_SALTS:
        return None
    initial_type = 1 if version in QUIC_V2_VERSIONS else 0
    if ((packet[0] >> 4) & 0x03) != initial_type:
        return None
    try:
        cursor = 5
        dcid_len = packet[cursor]
        cursor += 1
        if dcid_len > 20 or cursor + dcid_len + 1 > len(packet):
            return None
        dcid = packet[cursor:cursor + dcid_len]
        cursor += dcid_len
        scid_len = packet[cursor]
        cursor += 1
        if scid_len > 20 or cursor + scid_len > len(packet):
            return None
        scid = packet[cursor:cursor + scid_len]
        cursor += scid_len
        token_len, cursor = quic_varint(packet, cursor)
        if cursor + token_len > len(packet):
            return None
        token = packet[cursor:cursor + token_len]
        cursor += token_len
        payload_len, cursor = quic_varint(packet, cursor)
        end = min(len(packet), cursor + payload_len)
        if end - cursor < 21:
            return None
        return {"version": version, "dcid": dcid, "scid": scid, "token": token, "payload_length": payload_len, "pn_offset": cursor, "packet_end": end}
    except (IndexError, ValueError):
        return None


def decrypt_initial_packet(packet: bytes) -> dict[str, Any] | None:
    header = parse_initial_header(packet)
    if not header or AESGCM is None:
        return None
    packet = packet[:header["packet_end"]]
    pn_offset = header["pn_offset"]
    try:
        secrets = initial_secrets(header["version"], header["dcid"])
    except ValueError:
        return None
    for role in ("client", "server"):
        keys = secrets[role]
        try:
            sample = packet[pn_offset + 4:pn_offset + 20]
            if len(sample) != 16:
                continue
            mask = aes_ecb_encrypt_block(keys["hp"], sample)
            first = packet[0] ^ (mask[0] & 0x0F)
            pn_len = (first & 0x03) + 1
            if pn_offset + pn_len + 16 > len(packet):
                continue
            pn_raw = bytes(a ^ b for a, b in zip(packet[pn_offset:pn_offset + pn_len], mask[1:1 + pn_len]))
            packet_number = int.from_bytes(pn_raw, "big")
            nonce = bytes(a ^ b for a, b in zip(keys["iv"], packet_number.to_bytes(12, "big")))
            aad = bytes([first]) + packet[1:pn_offset] + pn_raw
            ciphertext_and_tag = packet[pn_offset + pn_len:]
            plaintext = AESGCM(keys["key"]).decrypt(nonce, ciphertext_and_tag, aad)
        except Exception:
            continue
        return {**header, "role": role, "packet_number": packet_number, "packet_number_length": pn_len, "plaintext": plaintext, "plaintext_sha256": hashlib.sha256(plaintext).hexdigest(), "crypto_frames": parse_crypto_frames(plaintext)}
    return None


def parse_crypto_frames(plaintext: bytes) -> list[dict[str, Any]]:
    chunks: list[dict[str, Any]] = []
    pos = 0
    try:
        while pos < len(plaintext):
            frame_type, pos = quic_varint(plaintext, pos)
            if frame_type in {0x00, 0x01}:  # padding/ping
                continue
            if frame_type in {0x02, 0x03}:  # ACK / ACK_ECN
                _largest, pos = quic_varint(plaintext, pos)
                _delay, pos = quic_varint(plaintext, pos)
                count, pos = quic_varint(plaintext, pos)
                for _ in range(min(count, 128)):
                    _gap, pos = quic_varint(plaintext, pos)
                    _range, pos = quic_varint(plaintext, pos)
                if frame_type == 0x03:
                    for _ in range(3):
                        _ecn, pos = quic_varint(plaintext, pos)
                continue
            if frame_type == 0x06:
                offset, pos = quic_varint(plaintext, pos)
                length, pos = quic_varint(plaintext, pos)
                if pos + length > len(plaintext):
                    break
                chunks.append({"offset": offset, "length": length, "data": plaintext[pos:pos + length], "sha256": hashlib.sha256(plaintext[pos:pos + length]).hexdigest()})
                pos += length
                continue
            if frame_type == 0x1C:  # connection close transports; no payload parse needed
                break
            break
    except (IndexError, ValueError):
        pass
    return chunks


def merge_crypto_segments(segments: list[tuple[int, bytes]]) -> tuple[bytes, list[dict[str, int]], bool]:
    pieces = sorted((int(offset), bytes(data)) for offset, data in segments if data)
    merged = bytearray()
    ranges: list[dict[str, int]] = []
    complete = bool(pieces)
    cursor = 0
    for offset, data in pieces:
        if offset > cursor:
            complete = False
            if len(merged) < offset:
                merged.extend(b"\x00" * (offset - len(merged)))
        overlap = cursor - offset
        if overlap < len(data):
            merged.extend(data[max(0, overlap):])
        cursor = max(cursor, offset + len(data))
        ranges.append({"offset": offset, "length": len(data)})
    return bytes(merged), ranges, complete


def analyze_quic_initial_events(events: list[dict[str, Any]], output_dir: Path | None = None, client_hello_parser: Callable[[bytes], dict[str, Any] | None] | None = None) -> list[dict[str, Any]]:
    connections: dict[tuple[int, str], dict[str, Any]] = {}
    failed = 0
    for event in events:
        payload = event.get("payload") or b""
        decrypted = decrypt_initial_packet(bytes(payload))
        if not decrypted:
            failed += 1
            continue
        key = (int(decrypted["version"]), str(decrypted["dcid"].hex()))
        conn = connections.setdefault(key, {"version": decrypted["version"], "dcid": decrypted["dcid"].hex(), "scids": set(), "segments": [], "packets": [], "roles": set(), "packet_numbers": []})
        conn["scids"].add(decrypted["scid"].hex())
        conn["roles"].add(decrypted["role"])
        conn["packet_numbers"].append(decrypted["packet_number"])
        for frame in decrypted["crypto_frames"]:
            conn["segments"].append((frame["offset"], frame["data"]))
        conn["packets"].append({"packet_index": event.get("packet_index"), "timestamp": event.get("timestamp"), "src": event.get("src"), "dst": event.get("dst"), "sport": event.get("sport"), "dport": event.get("dport"), "role": decrypted["role"], "packet_number": decrypted["packet_number"], "plaintext_sha256": decrypted["plaintext_sha256"]})
    rows: list[dict[str, Any]] = []
    if output_dir:
        output_dir.mkdir(parents=True, exist_ok=True)
    for (version, dcid), conn in sorted(connections.items()):
        stream, ranges, complete = merge_crypto_segments(conn["segments"])
        row: dict[str, Any] = {
            "kind": "quic_initial_client_hello" if client_hello_parser else "quic_initial_crypto_stream",
            "severity": "high",
            "quic_version": hex(version),
            "dcid": dcid,
            "scids": sorted(conn["scids"]),
            "roles": sorted(conn["roles"]),
            "packet_numbers": sorted(conn["packet_numbers"]),
            "crypto_ranges": ranges,
            "crypto_stream_length": len(stream),
            "crypto_stream_sha256": hashlib.sha256(stream).hexdigest(),
            "crypto_stream_complete": complete,
            "packets": conn["packets"][:80],
            "packet_count": len(conn["packets"]),
            "manual_next_step": "QUIC Initial protection keys are publicly derived from the DCID, so recovered CRYPTO/ClientHello metadata is legitimate passive evidence. This does not decrypt handshake or 1-RTT application traffic; use TLS keylog/endpoint keys for later packets and validate coalesced/CID-migrated packets manually.",
        }
        hello = None
        if len(stream) >= 4 and stream[0] == 1:
            body_len = int.from_bytes(stream[1:4], "big")
            body = stream[4:4 + body_len]
            if len(body) == body_len and client_hello_parser:
                hello = client_hello_parser(body)
                if hello:
                    row.update({
                        "server_name": hello.get("server_name", ""),
                        "alpn": hello.get("alpn", []),
                        "ja3": hello.get("ja3", ""),
                        "ja3_md5": hello.get("ja3_md5", ""),
                        "cipher_count": hello.get("cipher_count", 0),
                        "extension_types": hello.get("extension_types", []),
                    })
                    row["kind"] = "quic_initial_client_hello"
        if output_dir:
            safe = hashlib.sha256((str(version) + dcid).encode()).hexdigest()[:16]
            stream_path = output_dir / f"quic-initial-{safe}.crypto-stream.bin"
            stream_path.write_bytes(stream)
            row["crypto_stream_path"] = str(stream_path)
            if len(stream) >= 4 and stream[0] == 1:
                body_len = int.from_bytes(stream[1:4], "big")
                hello_path = output_dir / f"quic-initial-{safe}.client-hello.bin"
                hello_path.write_bytes(stream[:4 + body_len])
                row["client_hello_path"] = str(hello_path)
        row["client_hello_parsed"] = bool(hello)
        rows.append(row)
    if failed and not rows:
        rows.append({"kind": "quic_initial_decryption_summary", "undecrypted_initial_candidates": failed, "manual_next_step": "No Initial payload authenticated with public v1/v2/draft-29 keys. It may be short-header traffic, an unsupported QUIC version, coalesced/truncated capture, or a nonstandard implementation; inspect long headers and connection IDs manually."})
    return rows


def write_handoff(rows: list[dict[str, Any]], output_dir: Path) -> Path:
    lines = ["# QUIC Initial Analyst Handoff", ""]
    for row in rows:
        lines.append(f"## {row.get('kind')}")
        for key in ("server_name", "alpn", "ja3_md5", "dcid", "scids", "packet_numbers", "crypto_stream_path", "client_hello_path", "crypto_stream_sha256"):
            if row.get(key):
                lines.append(f"- {key}: `{row[key]}`")
        if row.get("manual_next_step"):
            lines.append(f"- next: {row['manual_next_step']}")
        lines.append("")
    path = output_dir / "quic_initial_analyst_handoff.md"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path

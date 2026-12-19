from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import struct
from pathlib import Path
from typing import Any

try:
    from Crypto.Cipher import AES, ARC4
    from Crypto.Hash import MD4
except Exception:  # pragma: no cover - worker dependency
    AES = ARC4 = MD4 = None

SMB2_TRANSFORM_MAGIC = b"\xfdSMB"
SMB2_MAGIC = b"\xfeSMB"
NTLMSSP_MAGIC = b"NTLMSSP\x00"
SMB2_DIALECT_311 = 0x0311
SMB2_CMD_NEGOTIATE = 0
SMB2_CMD_SESSION_SETUP = 1
SMB2_FLAGS_SERVER_TO_REDIR = 1
NTLMSSP_NEGOTIATE_KEY_EXCH = 0x40000000


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def md4(data: bytes) -> bytes:
    if MD4 is None:
        raise RuntimeError("Crypto.Hash.MD4 unavailable")
    obj = MD4.new()
    obj.update(data)
    return obj.digest()


def rc4_crypt(key: bytes, data: bytes) -> bytes:
    if ARC4 is None:
        raise RuntimeError("Crypto.Cipher.ARC4 unavailable")
    return ARC4.new(key).encrypt(data)


def kdf_counter_mode(key: bytes, label: bytes, context: bytes, bits: int = 128) -> bytes:
    # SP800-108 counter-mode KDF as specified for SMB3; impacket-compatible.
    result = b""
    for counter in range(1, max(1, bits // 256) + 1):
        material = struct.pack(">L", counter) + label + b"\x00" + context + struct.pack(">L", bits)
        result += hmac.new(key, material, hashlib.sha256).digest()
    return result[: bits // 8]


def preauth_update(previous: bytes, message: bytes) -> bytes:
    return hashlib.sha512(previous + message).digest()


def security_buffer(token: bytes, offset: int) -> bytes:
    if len(token) < offset + 8:
        return b""
    size, _allocated, position = struct.unpack_from("<HHI", token, offset)
    if size < 0 or position < 0 or position + size > len(token):
        return b""
    return token[position:position + size]


def ntlm_type(token: bytes) -> int:
    if len(token) >= 12 and token.startswith(NTLMSSP_MAGIC):
        return int.from_bytes(token[8:12], "little")
    return 0


def find_ntlm_tokens(data: bytes, limit: int = 32768) -> list[bytes]:
    tokens: list[bytes] = []
    for match in re.finditer(re.escape(NTLMSSP_MAGIC), data[:limit]):
        token_type = ntlm_type(data[match.start():match.start() + 12])
        if token_type not in {1, 2, 3}:
            continue
        # NTLMSSP security-buffer payloads normally end inside a few KiB. Trim
        # using the farthest referenced security-buffer end when possible.
        raw = data[match.start():match.start() + min(8192, len(data) - match.start())]
        end = 12
        if len(raw) >= 64:
            for off in (12, 20, 28, 36, 44, 52):
                if len(raw) >= off + 8:
                    size, _alloc, pos = struct.unpack_from("<HHI", raw, off)
                    if 0 <= pos <= len(raw) and 0 <= size <= len(raw) - pos:
                        end = max(end, pos + size)
        if end > 12:
            tokens.append(raw[:end])
        else:
            tokens.append(raw[:512])
    return tokens


def parse_ntlm_type2(token: bytes) -> dict[str, Any]:
    if ntlm_type(token) != 2 or len(token) < 32:
        return {}
    return {
        "server_challenge": token[24:32].hex(),
        "target_name": security_buffer(token, 12).decode("utf-16le", "replace").strip("\x00"),
        "flags": struct.unpack_from("<I", token, 20)[0] if len(token) >= 24 else 0,
    }


def parse_ntlm_type3(token: bytes) -> dict[str, Any]:
    if ntlm_type(token) != 3 or len(token) < 64:
        return {}
    flags = struct.unpack_from("<I", token, 60)[0]
    encoding = "utf-16le" if flags & 1 else "latin1"
    lm_response = security_buffer(token, 12)
    nt_response = security_buffer(token, 20)
    domain_raw = security_buffer(token, 28)
    user_raw = security_buffer(token, 36)
    workstation_raw = security_buffer(token, 44)
    encrypted_session_key = security_buffer(token, 52)
    username = user_raw.decode(encoding, "replace")
    domain = domain_raw.decode(encoding, "replace")
    row: dict[str, Any] = {
        "username": username,
        "domain": domain,
        "workstation": workstation_raw.decode(encoding, "replace"),
        "flags": flags,
        "lm_response": lm_response,
        "nt_response": nt_response,
        "encrypted_session_key": encrypted_session_key,
    }
    if len(nt_response) > 16:
        row["nt_proof"] = nt_response[:16]
        row["ntlmv2_blob"] = nt_response[16:]
    return row


def ntlmv2_response_key(nt_hash: bytes, username: str, domain: str) -> bytes:
    identity = (username.upper() + domain).encode("utf-16le", "replace")
    return hmac.new(nt_hash, identity, hashlib.md5).digest()


def verify_ntlmv2_password(password: str, username: str, domain: str, challenge: bytes, nt_proof: bytes, blob: bytes) -> bool:
    try:
        return verify_ntlmv2_hash(md4(password.encode("utf-16le")), username, domain, challenge, nt_proof, blob)
    except Exception:
        return False


def verify_ntlmv2_hash(nt_hash: bytes, username: str, domain: str, challenge: bytes, nt_proof: bytes, blob: bytes) -> bool:
    try:
        response_key = ntlmv2_response_key(nt_hash, username, domain)
        return hmac.new(response_key, challenge + blob, hashlib.md5).digest() == nt_proof
    except Exception:
        return False


def derive_ntlmv2_exported_session_key(nt_hash: bytes, auth: dict[str, Any], challenge_hex: str) -> tuple[bytes | None, dict[str, Any]]:
    nt_response = bytes(auth.get("nt_response") or b"")
    if len(nt_response) <= 16 or not challenge_hex:
        return None, {"reason": "missing_ntlmv2_proof_or_challenge"}
    proof = nt_response[:16]
    blob = nt_response[16:]
    username = str(auth.get("username") or "")
    domain = str(auth.get("domain") or "")
    challenge = bytes.fromhex(challenge_hex)
    if not verify_ntlmv2_hash(nt_hash, username, domain, challenge, proof, blob):
        return None, {"reason": "ntlmv2_proof_mismatch"}
    response_key = ntlmv2_response_key(nt_hash, username, domain)
    session_base_key = hmac.new(response_key, proof, hashlib.md5).digest()
    encrypted = bytes(auth.get("encrypted_session_key") or b"")
    flags = int(auth.get("flags") or 0)
    if encrypted and flags & NTLMSSP_NEGOTIATE_KEY_EXCH:
        exported = rc4_crypt(session_base_key, encrypted)
        method = "ntlmv2_key_exchange_rc4"
    else:
        exported = session_base_key
        method = "ntlmv2_session_base_key"
    return exported, {
        "method": method,
        "proof_verified": True,
        "key_exchange": bool(encrypted and flags & NTLMSSP_NEGOTIATE_KEY_EXCH),
    }


def derive_smb3_cipher_keys(session_key: bytes, dialect: int, preauth_hash: bytes, bits: int = 128) -> dict[str, bytes]:
    if dialect == SMB2_DIALECT_311:
        return {
            "c2s": kdf_counter_mode(session_key, b"SMBC2SCipherKey\x00", preauth_hash, bits),
            "s2c": kdf_counter_mode(session_key, b"SMBS2CCipherKey\x00", preauth_hash, bits),
            "signing": kdf_counter_mode(session_key, b"SMBSigningKey\x00", preauth_hash, bits),
            "application": kdf_counter_mode(session_key, b"SMBAppKey\x00", preauth_hash, bits),
        }
    return {
        "c2s": kdf_counter_mode(session_key, b"SMB2AESCCM\x00", b"ServerIn \x00", bits),
        "s2c": kdf_counter_mode(session_key, b"SMB2AESCCM\x00", b"ServerOut\x00", bits),
        "signing": kdf_counter_mode(session_key, b"SMB2AESCMAC\x00", b"SmbSign\x00", bits),
        "application": kdf_counter_mode(session_key, b"SMB2APP\x00", b"SmbRpc\x00", bits),
    }


def parse_transform(message: bytes) -> dict[str, Any] | None:
    if len(message) < 52 or not message.startswith(SMB2_TRANSFORM_MAGIC):
        return None
    return {
        "signature": message[4:20],
        "nonce": message[20:36],
        "original_size": struct.unpack_from("<I", message, 36)[0],
        "algorithm": struct.unpack_from("<H", message, 42)[0],
        "session_id": struct.unpack_from("<Q", message, 44)[0],
        "aad": message[20:52],
        "ciphertext": message[52:],
    }


def decrypt_transform(message: bytes, key: bytes) -> tuple[bytes | None, dict[str, Any]]:
    if AES is None:
        return None, {"error": "pycryptodome_unavailable"}
    parsed = parse_transform(message)
    if not parsed:
        return None, {"error": "not_transform_header"}
    ciphertext = bytes(parsed["ciphertext"])
    signature = bytes(parsed["signature"])
    aad = bytes(parsed["aad"])
    algorithm = int(parsed["algorithm"])
    try:
        if algorithm in {1, 3}:  # AES-CCM
            cipher = AES.new(key[:32] if algorithm in {3, 4} else key[:16], AES.MODE_CCM, bytes(parsed["nonce"])[:11], mac_len=16)
            cipher.update(aad)
            plaintext = cipher.decrypt(ciphertext)
            try:
                cipher.verify(signature)
                verified = True
                verify_error = ""
            except ValueError as exc:
                verified = False
                verify_error = str(exc)
        elif algorithm in {2, 4}:  # AES-GCM
            cipher = AES.new(key[:32] if algorithm in {3, 4} else key[:16], AES.MODE_GCM, bytes(parsed["nonce"])[:12], mac_len=16)
            cipher.update(aad)
            plaintext = cipher.decrypt(ciphertext)
            try:
                cipher.verify(signature)
                verified = True
                verify_error = ""
            except ValueError as exc:
                verified = False
                verify_error = str(exc)
        else:
            return None, {"error": f"unsupported_algorithm_{algorithm}", "algorithm": algorithm}
    except Exception as exc:
        return None, {"error": f"decrypt_exception:{exc}", "algorithm": algorithm}
    expected_size = int(parsed["original_size"])
    size_matches = len(plaintext) == expected_size
    if len(plaintext) > expected_size:
        plaintext = plaintext[:expected_size]
    return plaintext, {
        "algorithm": {1: "aes-128-ccm", 2: "aes-128-gcm", 3: "aes-256-ccm", 4: "aes-256-gcm"}.get(algorithm, f"algorithm-{algorithm}"),
        "authenticated": bool(verified),
        "authentication_error": verify_error,
        "original_size": expected_size,
        "size_matches": size_matches,
        "session_id": int(parsed["session_id"]),
    }


def assemble_segments_with_indexes(segments: list[dict[str, Any]], max_bytes: int = 80 * 1024 * 1024) -> tuple[bytes, list[int | None], bool]:
    ordered = sorted(segments, key=lambda item: (int(item.get("seq") or 0), int(item.get("index") or 0)))
    if not ordered:
        return b"", [], False
    base = int(ordered[0].get("seq") or 0)
    output = bytearray()
    indexes: list[int | None] = []
    truncated = False
    for segment in ordered:
        seq = int(segment.get("seq") or 0)
        payload = bytes(segment.get("payload") or b"")
        if not payload:
            continue
        start = max(0, seq - base)
        end = start + len(payload)
        if end > max_bytes:
            payload = payload[: max(0, max_bytes - start)]
            end = start + len(payload)
            truncated = True
            if not payload:
                break
        if len(output) < end:
            output.extend(b"\x00" * (end - len(output)))
            indexes.extend([None] * (end - len(indexes)))
        packet_index = int(segment.get("index") or 0)
        output[start:end] = payload
        for pos in range(start, end):
            indexes[pos] = packet_index
    return bytes(output), indexes, truncated


def iter_netbios_smb_messages(data: bytes, indexes: list[int | None] | None = None) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    pos = 0
    while pos + 4 <= len(data):
        if data[pos] != 0:
            nxt = data.find(SMB2_MAGIC, pos + 1)
            nxt2 = data.find(SMB2_TRANSFORM_MAGIC, pos + 1)
            candidates = [x for x in (nxt, nxt2) if x >= 4]
            if not candidates:
                break
            pos = min(candidates) - 4
            if pos < 0 or pos + 4 > len(data):
                break
        length = int.from_bytes(data[pos + 1:pos + 4], "big")
        if length <= 0 or length > 64 * 1024 * 1024 or pos + 4 + length > len(data):
            pos += 1
            continue
        payload = data[pos + 4:pos + 4 + length]
        if payload.startswith((SMB2_MAGIC, SMB2_TRANSFORM_MAGIC)):
            packet_indexes = []
            if indexes is not None:
                packet_indexes = [x for x in indexes[pos + 4:pos + 4 + min(length, 128)] if x is not None]
            rows.append({
                "offset": pos,
                "length": length,
                "message": payload,
                "packet_index": min(packet_indexes) if packet_indexes else 10**9,
            })
        pos += 4 + length
    return rows


def smb2_command(message: bytes) -> tuple[int | None, bool, int, int]:
    if len(message) < 64 or not message.startswith(SMB2_MAGIC):
        return None, False, 0, 0
    command = struct.unpack_from("<H", message, 12)[0]
    flags = struct.unpack_from("<I", message, 16)[0]
    message_id = struct.unpack_from("<Q", message, 24)[0]
    session_id = struct.unpack_from("<Q", message, 40)[0]
    return command, bool(flags & SMB2_FLAGS_SERVER_TO_REDIR), message_id, session_id


def extract_dialect(message: bytes) -> int:
    command, is_response, _mid, _sid = smb2_command(message)
    if command != SMB2_CMD_NEGOTIATE or not is_response or len(message) < 70:
        return 0
    return struct.unpack_from("<H", message, 68)[0]


def extract_negotiated_cipher(message: bytes) -> int:
    """Return the first SMB 3.1.1 encryption capability cipher ID.

    Values are 1 AES-128-CCM, 2 AES-128-GCM, 3 AES-256-CCM and
    4 AES-256-GCM. Returns 0 when the dialect/context is absent.
    """
    command, is_response, _mid, _sid = smb2_command(message)
    if command != SMB2_CMD_NEGOTIATE or not is_response or len(message) < 128:
        return 0
    if extract_dialect(message) != SMB2_DIALECT_311:
        return 0
    try:
        context_count = struct.unpack_from("<H", message, 70)[0]
        pos = struct.unpack_from("<I", message, 124)[0]
        for _ in range(min(context_count, 32)):
            if pos + 8 > len(message):
                break
            context_type, data_length = struct.unpack_from("<HH", message, pos)
            data_start = pos + 8
            data_end = min(len(message), data_start + data_length)
            if context_type == 2 and data_length >= 4 and data_end >= data_start + 4:
                cipher_count = struct.unpack_from("<H", message, data_start)[0]
                if cipher_count and data_end >= data_start + 4:
                    return struct.unpack_from("<H", message, data_start + 2)[0]
            pos = (data_start + data_length + 7) & ~7
    except Exception:
        return 0
    return 0


def cipher_key_bits(cipher_algorithm: int) -> int:
    return 256 if cipher_algorithm in {3, 4} else 128


def printable_strings(data: bytes, minimum: int = 5, limit: int = 24) -> list[str]:
    out = []
    for match in re.finditer(rb"[ -~]{%d,}" % minimum, data):
        value = match.group(0).decode("latin1", "replace")
        if value not in out:
            out.append(value)
        if len(out) >= limit:
            break
    return out


def _candidate_hashes(passwords: list[str] | None = None, nt_hash_hex_values: list[str] | None = None) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    seen: set[bytes] = set()
    for index, password in enumerate(passwords or []):
        try:
            digest = md4(password.encode("utf-16le"))
        except Exception:
            continue
        if digest not in seen:
            seen.add(digest)
            candidates.append({"kind": "password", "index": index, "hash": digest, "sha256": hashlib.sha256(password.encode("utf-8", "replace")).hexdigest()})
    for index, value in enumerate(nt_hash_hex_values or []):
        try:
            digest = bytes.fromhex(value.strip())
        except Exception:
            continue
        if len(digest) == 16 and digest not in seen:
            seen.add(digest)
            candidates.append({"kind": "nt_hash", "index": index, "hash": digest, "sha256": hashlib.sha256(digest).hexdigest()})
    return candidates


def analyze_smb3_connection(directions: dict[tuple[Any, ...], list[dict[str, Any]]], output_dir: Path, passwords: list[str] | None = None, nt_hash_hex_values: list[str] | None = None, session_key_hex_values: list[str] | None = None) -> dict[str, Any]:
    events: list[dict[str, Any]] = []
    endpoints = sorted({tuple(direction[:4]) for direction in directions})
    for direction, segments in directions.items():
        if len(direction) < 4:
            continue
        src, sport, dst, dport = direction[:4]
        try:
            sport_i, dport_i = int(sport), int(dport)
        except Exception:
            continue
        if 445 not in {sport_i, dport_i}:
            continue
        data, indexes, truncated = assemble_segments_with_indexes(segments)
        origin = "client_to_server" if dport_i == 445 else "server_to_client"
        for frame in iter_netbios_smb_messages(data, indexes):
            events.append({
                "direction": direction,
                "origin": origin,
                "src": src,
                "sport": sport_i,
                "dst": dst,
                "dport": dport_i,
                "timestamp": min((str(x.get("timestamp", "")) for x in segments), default=""),
                "truncated": truncated,
                **frame,
            })
    if not events:
        return {}
    events.sort(key=lambda row: (int(row.get("packet_index") or 10**9), row.get("offset", 0)))

    conn_hash = b"\x00" * 64
    session_hash: bytes | None = None
    dialect = 0
    negotiated_cipher = 0
    type2: dict[str, Any] = {}
    auth: dict[str, Any] = {}
    auth_message_count = 0
    transforms: list[dict[str, Any]] = []
    plaintext_messages = 0
    auth_sequence: list[str] = []

    for event in events:
        message = bytes(event["message"])
        if message.startswith(SMB2_TRANSFORM_MAGIC):
            transforms.append(event)
            continue
        command, is_response, message_id, session_id = smb2_command(message)
        if command is None:
            continue
        plaintext_messages += 1
        if command == SMB2_CMD_NEGOTIATE and auth_message_count == 0:
            conn_hash = preauth_update(conn_hash, message)
            auth_sequence.append("negotiate_response" if is_response else "negotiate_request")
            found_dialect = extract_dialect(message)
            if found_dialect:
                dialect = found_dialect
                negotiated_cipher = extract_negotiated_cipher(message)
            continue
        if command == SMB2_CMD_SESSION_SETUP:
            tokens = find_ntlm_tokens(message)
            token_type = max((ntlm_type(token) for token in tokens), default=0)
            if token_type == 3:
                # The type3 request is the last message included in the session
                # pre-auth integrity hash in impacket/MS-SMB2 key derivation.
                if session_hash is None:
                    session_hash = conn_hash
                session_hash = preauth_update(session_hash, message)
                auth_sequence.append("session_setup_type3_request")
                for token in tokens:
                    parsed = parse_ntlm_type3(token)
                    if parsed:
                        auth = parsed
                auth_message_count += 1
                continue
            if auth_message_count == 0:
                if session_hash is None:
                    session_hash = conn_hash
                session_hash = preauth_update(session_hash, message)
                if token_type == 1:
                    auth_sequence.append("session_setup_type1_request")
                elif token_type == 2:
                    auth_sequence.append("session_setup_type2_response")
                    for token in tokens:
                        parsed2 = parse_ntlm_type2(token)
                        if parsed2:
                            type2 = parsed2
                else:
                    auth_sequence.append("session_setup_response" if is_response else "session_setup_request")

    if session_hash is None:
        session_hash = conn_hash

    secrets: list[dict[str, Any]] = []
    for index, value in enumerate(session_key_hex_values or []):
        try:
            key = bytes.fromhex(value.strip())
        except Exception:
            continue
        if len(key) >= 16:
            secrets.append({"kind": "exported_session_key", "index": index, "key": key[:16], "sha256": hashlib.sha256(key[:16]).hexdigest(), "provenance": "supplied"})
    challenge_hex = str(type2.get("server_challenge") or "")
    for candidate in _candidate_hashes(passwords, nt_hash_hex_values):
        if auth:
            exported, detail = derive_ntlmv2_exported_session_key(bytes(candidate["hash"]), auth, challenge_hex)
            if exported:
                secrets.append({
                    "kind": str(candidate["kind"]),
                    "index": int(candidate["index"]),
                    "key": exported,
                    "sha256": hashlib.sha256(exported).hexdigest(),
                    "candidate_sha256": candidate["sha256"],
                    "provenance": detail.get("method", "ntlmv2"),
                })
    # De-duplicate exported keys while retaining provenance.
    unique: dict[bytes, dict[str, Any]] = {}
    for item in secrets:
        unique.setdefault(bytes(item["key"]), item)
    secrets = list(unique.values())

    out_dir = output_dir / "smb3_decrypted"
    out_dir.mkdir(parents=True, exist_ok=True)
    decrypted_rows: list[dict[str, Any]] = []
    exported_files: list[str] = []
    used_secret: dict[str, Any] | None = None
    first_error = ""
    for secret in secrets:
        key_bits = cipher_key_bits(negotiated_cipher)
        keys = derive_smb3_cipher_keys(bytes(secret["key"]), dialect, session_hash, key_bits)
        trial_rows: list[dict[str, Any]] = []
        verified_count = 0
        for transform_index, event in enumerate(transforms):
            message = bytes(event["message"])
            direction_key = "c2s" if event.get("origin") == "client_to_server" else "s2c"
            plaintext, meta = decrypt_transform(message, keys[direction_key])
            if plaintext is None or not meta.get("authenticated"):
                first_error = str(meta.get("authentication_error") or meta.get("error") or "authentication_failed")
                trial_rows = []
                break
            verified_count += 1
            trial_rows.append({"event": event, "plaintext": plaintext, "meta": meta, "transform_index": transform_index})
        if trial_rows or not transforms:
            used_secret = {k: v for k, v in secret.items() if k != "key"}
            used_secret["c2s_key_sha256"] = hashlib.sha256(keys["c2s"]).hexdigest()
            used_secret["s2c_key_sha256"] = hashlib.sha256(keys["s2c"]).hexdigest()
            session_ids = sorted({int((parse_transform(bytes(item["event"]["message"])) or {}).get("session_id") or 0) for item in trial_rows})
            controlled = {
                "warning": "CONTROLLED SECRET EXPORT - local analyst continuation only. These SMB3 session/cipher keys can decrypt evidence traffic. Do not commit, upload, or paste them into reports.",
                "session_ids": session_ids,
                "exported_session_key_hex": bytes(secret["key"]).hex(),
                "cipher_keys_hex": {
                    "client_to_server": keys["c2s"].hex(),
                    "server_to_client": keys["s2c"].hex(),
                },
                "wireshark_note": "Wireshark normally wants the exported/random session key for the matching SMB2 SessionID; derived directional cipher keys are provided for protocol tooling.",
            }
            controlled_path = out_dir / "smb3_session_keys.controlled.json"
            controlled_path.write_text(json.dumps(controlled, ensure_ascii=False, indent=2), encoding="utf-8")
            controlled_path.chmod(0o600)
            used_secret["controlled_key_export"] = str(controlled_path.relative_to(output_dir))
            decrypted_rows = trial_rows
            break

    objects: list[dict[str, Any]] = []
    if decrypted_rows:
        conn_slug = hashlib.sha256(repr(endpoints).encode()).hexdigest()[:12]
        for row in decrypted_rows:
            event = row["event"]
            plaintext = bytes(row["plaintext"])
            rel = Path("smb3_decrypted") / f"smb3-{conn_slug}-{row['transform_index']:04d}-{event.get('origin')}.smb"
            path = output_dir / rel
            path.write_bytes(plaintext)
            exported_files.append(str(rel))
            command, is_response, message_id, session_id = smb2_command(plaintext)
            obj = {
                "kind": "smb3_decrypted_message",
                "timestamp": event.get("timestamp", ""),
                "src": event.get("src", ""),
                "sport": event.get("sport", ""),
                "dst": event.get("dst", ""),
                "dport": event.get("dport", ""),
                "packet_index": event.get("packet_index"),
                "stream_offset": event.get("offset"),
                "transform_index": row["transform_index"],
                "origin": event.get("origin"),
                "algorithm": row["meta"].get("algorithm"),
                "authenticated": row["meta"].get("authenticated"),
                "plaintext_size": len(plaintext),
                "plaintext_sha256": sha256_bytes(plaintext),
                "export_path": str(rel),
                "smb2_command_id": command,
                "smb2_message_id": message_id,
                "smb2_session_id": session_id,
                "strings": printable_strings(plaintext[:65536]),
            }
            objects.append(obj)
    reconstructed_files: list[dict[str, Any]] = []
    if decrypted_rows:
        conn_slug_for_files = hashlib.sha256(repr(endpoints).encode()).hexdigest()[:12]
        try:
            reconstructed_files = reconstruct_smb_files(objects, output_dir, conn_slug_for_files)
        except Exception as exc:
            reconstructed_files = [{"kind": "smb3_reconstruction_error", "error": str(exc)}]
    summary = {
        "kind": "smb3_connection",
        "endpoints": endpoints,
        "dialect": hex(dialect) if dialect else "unknown",
        "negotiated_cipher": {1: "aes-128-ccm", 2: "aes-128-gcm", 3: "aes-256-ccm", 4: "aes-256-gcm"}.get(negotiated_cipher, negotiated_cipher or "unknown"),
        "plaintext_smb2_messages": plaintext_messages,
        "encrypted_transform_messages": len(transforms),
        "preauth_integrity_hash": session_hash.hex() if dialect == SMB2_DIALECT_311 else "",
        "preauth_hash_sha256": hashlib.sha256(session_hash).hexdigest(),
        "preauth_sequence": auth_sequence,
        "username": str(auth.get("username") or ""),
        "domain": str(auth.get("domain") or ""),
        "workstation": str(auth.get("workstation") or ""),
        "server_challenge": challenge_hex,
        "ntlmv2_proof_present": bool(auth.get("nt_proof")),
        "secret_candidates_tested": len(secrets),
        "decryption_key_recovered": bool(decrypted_rows),
        "decrypted_messages": len(decrypted_rows),
        "decrypted_exports": exported_files,
        "reconstructed_files": [row for row in reconstructed_files if row.get("kind") == "smb3_reconstructed_file"],
        "reconstructed_file_count": sum(1 for row in reconstructed_files if row.get("kind") == "smb3_reconstructed_file"),
        "first_authentication_error": first_error if secrets and not decrypted_rows else "",
        "manual_next_step": "SMB3 decryption requires the exported session key or an NTLMv2-verified password/NT hash. The exported .smb messages are raw SMB2 protocol payloads with exact stream offsets and packet indexes; inspect them in Wireshark or feed them to SMB semantic parsers. Secret values are omitted from normal rows; when recovery succeeds, keys needed for analyst continuation are written only to the chmod-600 controlled JSON export referenced in key_recovery.",
    }
    if auth and challenge_hex and len(bytes(auth.get("nt_response") or b"")) > 16:
        proof = bytes(auth.get("nt_proof") or b"").hex()
        blob = bytes(auth.get("ntlmv2_blob") or b"").hex()
        summary["hashcat_mode"] = "5600"
        summary["hashcat_format"] = f"{auth.get('username','')}::{auth.get('domain','')}:{challenge_hex}:{proof}:{blob}"
    if used_secret:
        summary["key_recovery"] = used_secret
    return {"summary": summary, "messages": objects, "files": reconstructed_files}


def password_candidates_from_environment() -> tuple[list[str], list[str], list[str]]:
    passwords: list[str] = []
    for env_name in ("MACDFIR_NETWORK_PASSWORD_CANDIDATES", "MACDFIR_SMB3_PASSWORDS"):
        raw = os.environ.get(env_name, "")
        for line in raw.replace("\r", "\n").split("\n"):
            value = line.strip("\x00 \t")
            if value and value not in passwords and len(value) <= 256:
                passwords.append(value)
    hashes = [x.strip().lower() for x in os.environ.get("MACDFIR_SMB3_NT_HASHES", "").replace("\n", ",").split(",") if re.fullmatch(r"[0-9a-fA-F]{32}", x.strip())]
    session_keys = [x.strip().lower() for x in os.environ.get("MACDFIR_SMB3_SESSION_KEYS", "").replace("\n", ",").split(",") if re.fullmatch(r"[0-9a-fA-F]{32,128}", x.strip())]
    return passwords, hashes, session_keys


def analyze_smb3_streams(tcp_streams: dict[Any, Any], output_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    passwords, hashes, session_keys = password_candidates_from_environment()
    summaries: list[dict[str, Any]] = []
    messages: list[dict[str, Any]] = []
    files: list[dict[str, Any]] = []
    output_dir.mkdir(parents=True, exist_ok=True)
    for connection_key, directions in tcp_streams.items():
        try:
            result = analyze_smb3_connection(directions, output_dir, passwords=passwords, nt_hash_hex_values=hashes, session_key_hex_values=session_keys)
        except Exception as exc:
            result = {"summary": {"kind": "smb3_connection", "error": str(exc), "endpoints": list(directions)}, "messages": []}
        if not result:
            continue
        summary = result.get("summary") or {}
        if summary:
            summary["connection_key"] = repr(connection_key)
            summaries.append(summary)
        messages.extend(result.get("messages") or [])
        files.extend(result.get("files") or [])
    return summaries, messages, files


def write_smb3_handoff(summaries: list[dict[str, Any]], messages: list[dict[str, Any]], output_dir: Path) -> Path:
    handoff = {
        "artifact_type": "smb3_encrypted_traffic",
        "connections": summaries,
        "decrypted_message_count": len(messages),
        "reconstructed_file_count": sum(len(row.get("reconstructed_files") or []) for row in summaries),
        "manual_next_steps": [
            "If no key was recovered, crack the emitted NTLMv2 hashcat mode-5600 line or supply the exported session key/NT hash through a controlled secret channel. For CTF-style password spraying/material, preserve the exact user/domain case and try targeted rules such as capitalization plus numeric suffixes before broad brute force.",
            "Open exported .smb payloads in Wireshark as raw SMB2 payloads or parse them with impacket/smb3structs; each row preserves packet index, TCP stream offset, direction, size and SHA256.",
            "Validate TreeID/FileID continuity before reconstructing files; encrypted SMB3 captures can contain multiple sessions and dialects.",
        ],
    }
    json_path = output_dir / "smb3_analyst_handoff.json"
    json_path.write_text(json.dumps(handoff, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = [
        "# SMB3 encrypted traffic analyst handoff",
        "",
        "This handoff intentionally omits plaintext passwords, NT hashes and exported session keys. Hashcat lines and recovered-key SHA256 identifiers are evidence metadata, not secrets.",
        "",
    ]
    for row in summaries:
        lines.extend([
            f"## Connection `{row.get('connection_key','')}`",
            f"- endpoints: `{row.get('endpoints')}`",
            f"- dialect: `{row.get('dialect')}`; transforms: {row.get('encrypted_transform_messages', 0)}; decrypted: {row.get('decrypted_messages', 0)}",
            f"- identity: `{row.get('domain','')}\\{row.get('username','')}` workstation `{row.get('workstation','')}`",
            f"- preauth sequence: `{row.get('preauth_sequence')}`",
        ])
        if row.get("hashcat_format"):
            lines.append(f"- hashcat mode 5600 line: `{row.get('hashcat_format')}`")
        if row.get("first_authentication_error"):
            lines.append(f"- first key-authentication error: `{row.get('first_authentication_error')}`")
        if row.get("decrypted_exports"):
            lines.append("- decrypted exports:")
            lines.extend(f"  - `{item}`" for item in row.get("decrypted_exports")[:80])
        lines.append(f"- next: {row.get('manual_next_step')}")
        lines.append("")
    md_path = output_dir / "smb3_analyst_handoff.md"
    md_path.write_text("\n".join(lines), encoding="utf-8")
    return md_path

def reconstruct_smb_files(decrypted_messages: list[dict[str, Any]], output_dir: Path, connection_slug: str) -> list[dict[str, Any]]:
    """Reconstruct SMB2 read/write file byte ranges from decrypted raw SMB messages.

    The export is deliberately evidence-oriented: even partial files are kept,
    with exact fragment offsets, packet indexes, transform indexes and hashes.
    """
    create_requests: dict[int, str] = {}
    file_names: dict[str, str] = {}
    file_sizes: dict[str, int] = {}
    read_requests: dict[int, tuple[str, int, int, dict[str, Any]]] = {}
    fragments: dict[str, list[dict[str, Any]]] = {}

    ordered = sorted(decrypted_messages, key=lambda row: int(row.get("transform_index") or 0))
    for row in ordered:
        export = row.get("export_path")
        if not export:
            continue
        path = output_dir / str(export)
        if not path.is_file():
            continue
        data = path.read_bytes()
        if len(data) < 64 or not data.startswith(SMB2_MAGIC):
            continue
        command, is_response, message_id, _session_id = smb2_command(data)
        status = struct.unpack_from("<I", data, 8)[0]
        try:
            if command == 5 and not is_response and len(data) >= 112:  # CREATE request
                name_offset, name_length = struct.unpack_from("<HH", data, 108)
                if 0 <= name_offset <= len(data) and 0 <= name_length <= len(data) - name_offset:
                    create_requests[message_id] = data[name_offset:name_offset + name_length].decode("utf-16le", "replace").replace("\\", "/").strip("/")
            elif command == 5 and is_response and len(data) >= 152 and status == 0:  # CREATE response
                file_id = data[128:144].hex()
                file_names[file_id] = create_requests.get(message_id, "")
                file_sizes[file_id] = struct.unpack_from("<Q", data, 112)[0]
            elif command == 8 and not is_response and len(data) >= 96:  # READ request
                file_id = data[80:96].hex()
                offset = struct.unpack_from("<Q", data, 72)[0]
                requested = struct.unpack_from("<I", data, 68)[0]
                read_requests[message_id] = (file_id, offset, requested, row)
            elif command == 8 and is_response and len(data) >= 72 and status == 0:  # READ response
                data_offset = data[66]
                data_length = struct.unpack_from("<I", data, 68)[0]
                if not data_length or not data_offset or data_offset + data_length > len(data) or message_id not in read_requests:
                    continue
                file_id, logical_offset, requested, request_row = read_requests[message_id]
                payload = data[data_offset:data_offset + data_length]
                fragments.setdefault(file_id, []).append({
                    "operation": "server_read_response",
                    "offset": logical_offset,
                    "data": payload,
                    "requested_length": requested,
                    "response_message_id": message_id,
                    "request_packet_index": request_row.get("packet_index"),
                    "response_packet_index": row.get("packet_index"),
                    "request_transform_index": request_row.get("transform_index"),
                    "response_transform_index": row.get("transform_index"),
                })
            elif command == 9 and not is_response and len(data) >= 112:  # WRITE request
                data_offset = struct.unpack_from("<H", data, 66)[0]
                data_length = struct.unpack_from("<I", data, 68)[0]
                logical_offset = struct.unpack_from("<Q", data, 72)[0]
                file_id = data[80:96].hex()
                if data_length and data_offset + data_length <= len(data):
                    fragments.setdefault(file_id, []).append({
                        "operation": "client_write_request",
                        "offset": logical_offset,
                        "data": data[data_offset:data_offset + data_length],
                        "requested_length": data_length,
                        "request_message_id": message_id,
                        "request_packet_index": row.get("packet_index"),
                        "request_transform_index": row.get("transform_index"),
                    })
        except Exception:
            continue

    export_root = output_dir / "smb3_files" / connection_slug
    export_root.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []
    for file_id, parts in sorted(fragments.items(), key=lambda item: -sum(len(part["data"]) for part in item[1])):
        if not parts:
            continue
        logical_size = max(int(part["offset"]) + len(part["data"]) for part in parts)
        if logical_size <= 0 or logical_size > 512 * 1024 * 1024:
            continue
        assembled = bytearray(logical_size)
        covered = bytearray(logical_size)
        overlaps = 0
        for part in sorted(parts, key=lambda item: int(item["offset"])):
            start = int(part["offset"])
            payload = bytes(part["data"])
            end = min(logical_size, start + len(payload))
            if end <= start:
                continue
            overlap = sum(1 for value in covered[start:end] if value)
            if overlap:
                overlaps += overlap
            assembled[start:end] = payload[:end - start]
            covered[start:end] = b"\x01" * (end - start)
        assembled_bytes = bytes(assembled)
        covered_bytes = int(sum(covered))
        contiguous = covered_bytes == logical_size
        name = file_names.get(file_id) or f"fileid-{file_id[:12]}.bin"
        safe_name = re.sub(r"[^A-Za-z0-9._ -]+", "_", name).strip(". ") or f"fileid-{file_id[:12]}.bin"
        digest = sha256_bytes(assembled_bytes)
        export_name = safe_name
        export_path = export_root / export_name
        if export_path.exists() and sha256_bytes(export_path.read_bytes()) != digest:
            export_path = export_root / f"{export_path.stem}-{digest[:10]}{export_path.suffix}"
        export_path.write_bytes(assembled_bytes)
        rel = export_path.relative_to(output_dir)
        evidence_parts = []
        for part in parts[:300]:
            item = {key: value for key, value in part.items() if key != "data"}
            item["length"] = len(part["data"])
            item["sha256"] = sha256_bytes(bytes(part["data"]))
            evidence_parts.append(item)
        rows.append({
            "kind": "smb3_reconstructed_file",
            "filename": name,
            "safe_filename": safe_name,
            "file_id": file_id,
            "export_path": str(rel),
            "size": logical_size,
            "covered_bytes": covered_bytes,
            "contiguous": contiguous,
            "overlap_bytes": overlaps,
            "sha256": digest,
            "expected_size": file_sizes.get(file_id),
            "size_matches_create_response": file_sizes.get(file_id) == logical_size if file_id in file_sizes else None,
            "magic_hex": assembled_bytes[:16].hex(),
            "fragment_count": len(parts),
            "operations": sorted({str(part.get("operation")) for part in parts}),
            "fragments": evidence_parts,
            "likely_named_pipe": name.lower() in {"svcctl", "samr", "lsarpc", "netlogon", "spoolss", "winreg", "srvsvc", "wkssvc", "drsuapi", "epmapper", "atsvc", "scerpc"},
            "manual_next_step": "Recovered SMB bytes are assembled at exact logical offsets. Inspect the export as a normal file when the CREATE name is a file; well-known names such as svcctl/samr/drsuapi are SMB named pipes, so treat their bytes as DCERPC protocol evidence rather than ordinary files. If contiguous is false, treat zero-filled holes as missing network fragments rather than original content.",
        })
    deduped: list[dict[str, Any]] = []
    by_content: dict[tuple[str, int, str], dict[str, Any]] = {}
    for row in rows:
        key = (str(row.get("filename") or ""), int(row.get("size") or 0), str(row.get("sha256") or ""))
        existing = by_content.get(key)
        if existing is None:
            row["duplicate_file_ids"] = []
            by_content[key] = row
            deduped.append(row)
        else:
            existing.setdefault("duplicate_file_ids", []).append(row.get("file_id"))
            existing["duplicate_observations"] = int(existing.get("duplicate_observations") or 0) + 1
    return deduped

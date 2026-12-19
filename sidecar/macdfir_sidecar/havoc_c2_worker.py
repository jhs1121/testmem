"""Network-worker integration for Havoc Demon HTTP C2 streams."""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, Callable

try:
    from .havoc_c2_forensics import aes256_ctr_crypt, parse_encrypted_request_entries, parse_havoc_registration, parse_havoc_request_header, parse_havoc_response_records, strings_from_blob, utf16_strings_from_blob, parse_havoc_job_payload, write_controlled_havoc_keys
except ImportError:  # pragma: no cover
    from havoc_c2_forensics import aes256_ctr_crypt, parse_encrypted_request_entries, parse_havoc_registration, parse_havoc_request_header, parse_havoc_response_records, strings_from_blob, utf16_strings_from_blob, parse_havoc_job_payload, write_controlled_havoc_keys


def analyze_havoc_http_streams(
    tcp_streams: dict[Any, Any],
    output_dir: Path,
    assemble_segments: Callable[[Any], tuple[bytes, bool]],
    http_messages: Callable[[bytes], list[dict[str, Any]]],
    request_parts: Callable[[str], tuple[str, str, str]],
    http_methods: tuple[bytes, ...],
    http_start: Any,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rows: list[dict[str, Any]] = []
    decoded_sources: list[dict[str, Any]] = []
    sessions: dict[str, dict[str, Any]] = {}
    plaintext_dir = output_dir / "havoc_decrypted_payloads"
    encrypted_dir = output_dir / "havoc_encrypted_candidates"
    plaintext_count = 0
    encrypted_count = 0

    def export_blob(directory: Path, prefix: str, data: bytes, counter: int) -> str:
        if not data or counter >= 300:
            return ""
        try:
            directory.mkdir(parents=True, exist_ok=True)
            target = directory / f"{prefix}_{counter + 1:04d}.bin"
            target.write_bytes(data)
            return str(target)
        except OSError:
            return ""

    for stream_key, directions in tcp_streams.items():
        assembled: dict[tuple[Any, ...], tuple[bytes, bool, str]] = {}
        for direction, segments in directions.items():
            data, truncated = assemble_segments(segments)
            assembled[direction] = (data, truncated, min((item["timestamp"] for item in segments), default=""))
        for direction, (data, truncated, first_seen) in assembled.items():
            if not data[:2048].startswith(http_methods) and not http_start.match(data[:2048]):
                continue
            requests = [message for message in http_messages(data) if not message["first_line"].startswith("HTTP/")]
            if not requests:
                continue
            src, sport, dst, dport = direction
            reverse = (dst, dport, src, sport)
            responses = [message for message in http_messages(assembled.get(reverse, (b"", False, ""))[0]) if message["first_line"].startswith("HTTP/")]
            for index, request in enumerate(requests):
                header = parse_havoc_request_header(bytes(request.get("body") or b""))
                if not header:
                    continue
                method, target, path = request_parts(request["first_line"])
                host = request["headers"].get("host", "")
                response = responses[index] if index < len(responses) else (responses[-1] if responses and len(requests) == 1 else None)
                agent_hex = header["agent_id_hex"]
                base = {"timestamp": first_seen, "src": src, "sport": sport, "dst": dst, "dport": dport, "host": host, "url": target, "method": method, "stream_truncated": truncated, "agent_id_hex": agent_hex, "magic_hex": header["magic_hex"], "command": header["command"], "command_name": header["command_name"], "request_id": header["request_id"], "package_size": header["size"]}
                response_body = bytes(response.get("body") or b"") if response else b""

                if header["command"] == 99:
                    payload = bytes(header["payload"])
                    if len(payload) < 48:
                        rows.append({**base, "kind": "havoc_init_candidate", "severity": "medium", "manual_next_step": "Truncated Havoc DEMON_INIT-shaped HTTP body. Stream reassembly or custom framing is incomplete; inspect adjacent packets manually."})
                        continue
                    aes_key = payload[:32]
                    aes_iv = payload[32:48]
                    encrypted_register = payload[48:]
                    registration = None
                    register_plain = b""
                    try:
                        register_plain = aes256_ctr_crypt(aes_key, aes_iv, encrypted_register)
                        registration = parse_havoc_registration(register_plain, header["agent_id"])
                    except Exception:
                        registration = None
                    key_hash = hashlib.sha256(aes_key).hexdigest()
                    iv_hash = hashlib.sha256(aes_iv).hexdigest()
                    source = f"http:{src}:{sport}->{dst}:{dport}{target}"
                    if registration:
                        sessions[agent_hex] = {"aes_key": aes_key, "aes_iv": aes_iv, "aes_key_sha256": key_hash, "aes_iv_sha256": iv_hash, "source": source, "magic": header["magic"]}
                        plaintext_path = export_blob(plaintext_dir, "havoc_registration", register_plain, plaintext_count)
                        if plaintext_path:
                            plaintext_count += 1
                        rows.append({**base, "kind": "havoc_agent_registration", "severity": "critical", **registration, "aes_key_sha256": key_hash, "aes_iv_sha256": iv_hash, "plaintext_sha256": hashlib.sha256(register_plain).hexdigest(), "plaintext_bytes": len(register_plain), "exported_path": plaintext_path, "manual_next_step": "Havoc DEMON_INIT validated by inner agent ID and bounded registration fields. AES key/IV are absent from ordinary rows and stored only in havoc_controlled_session_keys.json (chmod 600). CTR plaintext is unauthenticated and should be reviewed with command context."})
                        decoded_sources.append({"kind": "havoc_registration_plaintext", "timestamp": first_seen, "src": src, "sport": sport, "dst": dst, "dport": dport, "host": host, "url": target, "payload": register_plain, "transforms": "havoc-header/aes-256-ctr/registration-parse", "manual_next_step": "Validated Havoc registration plaintext with exact endpoint/key-hash provenance."})
                    else:
                        encrypted_path = export_blob(encrypted_dir, "havoc_init", bytes(request.get("body") or b""), encrypted_count)
                        if encrypted_path:
                            encrypted_count += 1
                        rows.append({**base, "kind": "havoc_init_candidate", "severity": "high", "encrypted_sha256": hashlib.sha256(bytes(request.get("body") or b"")).hexdigest(), "exported_path": encrypted_path, "manual_next_step": "Havoc DEMON_INIT framing matched but registration decryption did not validate. This may be a custom profile/endianness variant or fragmented body; key/IV positions are preserved in the exported HTTP body for manual continuation."})
                else:
                    session = sessions.get(agent_hex)
                    if session:
                        encrypted_payload = bytes(header["payload"])
                        try:
                            plaintext = aes256_ctr_crypt(bytes(session["aes_key"]), bytes(session["aes_iv"]), encrypted_payload)
                        except Exception:
                            plaintext = b""
                        entries = parse_encrypted_request_entries(plaintext) if plaintext else None
                        plaintext_path = export_blob(plaintext_dir, "havoc_request_plaintext", plaintext, plaintext_count)
                        if plaintext_path:
                            plaintext_count += 1
                        entry_rows = []
                        if entries:
                            for entry in entries:
                                entry_rows.append({"offset": entry["offset"], "command": entry["command"], "command_name": entry["command_name"], "request_id": entry["request_id"], "payload_bytes": len(entry["payload"]), "payload_sha256": entry["payload_sha256"], "strings": strings_from_blob(entry["payload"], 12)})
                        message_kind = "havoc_agent_message" if entries else ("havoc_agent_poll" if not plaintext else "havoc_agent_message_unvalidated")
                        rows.append({**base, "kind": message_kind, "severity": "high" if entries else "medium", "aes_key_sha256": session["aes_key_sha256"], "aes_iv_sha256": session["aes_iv_sha256"], "encrypted_sha256": hashlib.sha256(encrypted_payload).hexdigest(), "plaintext_sha256": hashlib.sha256(plaintext).hexdigest() if plaintext else "", "plaintext_bytes": len(plaintext), "entries": entry_rows, "framing_validated": bool(entries) or not plaintext, "exported_path": plaintext_path, "manual_next_step": "Havoc agent payload decrypted using the session key recovered from validated DEMON_INIT. CTR has no authentication tag; rely on command/length framing validation and exported bytes before attributing content."})
                        if entries:
                            decoded_sources.append({"kind": "havoc_agent_plaintext", "timestamp": first_seen, "src": src, "sport": sport, "dst": dst, "dport": dport, "host": host, "url": target, "payload": plaintext, "transforms": "havoc-header/aes-256-ctr/task-entry-parse", "manual_next_step": "Havoc agent plaintext validated by task entry framing; inspect command-specific payload bytes manually."})
                    else:
                        encrypted_path = export_blob(encrypted_dir, "havoc_unknown_agent", bytes(request.get("body") or b""), encrypted_count)
                        if encrypted_path:
                            encrypted_count += 1
                        rows.append({**base, "kind": "havoc_unknown_agent_message", "severity": "high", "encrypted_sha256": hashlib.sha256(bytes(request.get("body") or b"")).hexdigest(), "exported_path": encrypted_path, "manual_next_step": "Havoc-framed agent message for an agent whose DEMON_INIT/key material was not recovered in this capture order. Correlate earlier HTTP streams or memory/server artifacts; encrypted bytes are exported exactly."})

                if response_body and agent_hex in sessions:
                    session = sessions[agent_hex]
                    response_plain_rows = []
                    response_plaintext = b""
                    response_validated = False
                    if len(response_body) == 4:
                        try:
                            response_plaintext = aes256_ctr_crypt(bytes(session["aes_key"]), bytes(session["aes_iv"]), response_body)
                            response_validated = int.from_bytes(response_plaintext, "little") == header["agent_id"]
                            response_plain_rows.append({"command": 99, "command_name": "DEMON_INIT-ack", "plaintext_agent_id": int.from_bytes(response_plaintext, "little"), "plaintext_agent_id_hex": response_plaintext[::-1].hex()})
                        except Exception:
                            pass
                    else:
                        records = parse_havoc_response_records(response_body)
                        if records:
                            combined = bytearray()
                            response_validated = True
                            for record in records:
                                plain_part = b""
                                if record["encrypted_payload"]:
                                    try:
                                        plain_part = aes256_ctr_crypt(bytes(session["aes_key"]), bytes(session["aes_iv"]), bytes(record["encrypted_payload"]))
                                    except Exception:
                                        plain_part = b""
                                combined.extend(plain_part)
                                job_fields = parse_havoc_job_payload(record["command"], plain_part) if plain_part else {}
                                job_strings = strings_from_blob(plain_part, 16) + utf16_strings_from_blob(plain_part, 16)
                                response_plain_rows.append({"offset": record["offset"], "command": record["command"], "command_name": record["command_name"], "request_id": record["request_id"], "payload_bytes": len(plain_part), "payload_sha256": hashlib.sha256(plain_part).hexdigest() if plain_part else "", "strings": job_strings[:32], **job_fields})
                            response_plaintext = bytes(combined)
                    if response_plain_rows:
                        plaintext_path = export_blob(plaintext_dir, "havoc_response_plaintext", response_plaintext, plaintext_count)
                        if plaintext_path:
                            plaintext_count += 1
                        rows.append({**base, "kind": "havoc_server_jobs", "severity": "high", "body_role": "response", "aes_key_sha256": session["aes_key_sha256"], "aes_iv_sha256": session["aes_iv_sha256"], "encrypted_sha256": hashlib.sha256(response_body).hexdigest(), "plaintext_sha256": hashlib.sha256(response_plaintext).hexdigest() if response_plaintext else "", "plaintext_bytes": len(response_plaintext), "jobs": response_plain_rows, "framing_validated": response_validated, "exported_path": plaintext_path, "manual_next_step": "Havoc server response records decrypted with the validated session key. Job payload schemas are command-specific; use strings, hashes, endpoints, and exported plaintext bytes rather than assuming every plaintext field is parsed."})
                        if response_validated and response_plaintext:
                            decoded_sources.append({"kind": "havoc_server_plaintext", "timestamp": first_seen, "src": dst, "sport": dport, "dst": src, "dport": sport, "host": host, "url": target, "payload": response_plaintext, "transforms": "havoc-response-records/aes-256-ctr", "manual_next_step": "Havoc server plaintext with exact job record provenance."})
    controlled_path = write_controlled_havoc_keys(output_dir, sessions)
    if controlled_path:
        for row in rows:
            if row.get("kind") in {"havoc_agent_registration", "havoc_agent_message", "havoc_agent_message_unvalidated", "havoc_server_jobs"} and not row.get("controlled_keys_path"):
                row["controlled_keys_path"] = controlled_path
    return rows, decoded_sources

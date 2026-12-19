from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import struct
from pathlib import Path
from typing import Any

try:
    from Crypto.Cipher import ARC4
    from Crypto.Hash import MD4
except Exception:  # pragma: no cover
    ARC4 = MD4 = None

try:
    from .smb3_forensics import (
        assemble_segments_with_indexes,
        derive_ntlmv2_exported_session_key,
        parse_ntlm_type2,
        parse_ntlm_type3,
        printable_strings,
        sha256_bytes,
    )
except ImportError:  # pragma: no cover - script execution by network_worker
    from smb3_forensics import (
        assemble_segments_with_indexes,
        derive_ntlmv2_exported_session_key,
        parse_ntlm_type2,
        parse_ntlm_type3,
        printable_strings,
        sha256_bytes,
    )

try:
    from .openssl_enc_forensics import decrypt_openssl_enc_blob, decrypt_openssl_enc_legacy_blob, normalize_openssl_blob
except ImportError:  # pragma: no cover - script execution
    try:
        from openssl_enc_forensics import decrypt_openssl_enc_blob, decrypt_openssl_enc_legacy_blob, normalize_openssl_blob
    except Exception:
        decrypt_openssl_enc_blob = decrypt_openssl_enc_legacy_blob = normalize_openssl_blob = None

HTTP_START = re.compile(rb"(?:HTTP/1\.[01]\s+\d{3}|(?:POST|GET|PUT|DELETE|OPTIONS|HEAD)\s+\S+\s+HTTP/1\.[01])")
WINRM_PORTS = {5985, 5986}


def md4_bytes(data: bytes) -> bytes:
    if MD4 is None:
        raise RuntimeError("Crypto.Hash.MD4 unavailable")
    obj = MD4.new()
    obj.update(data)
    return obj.digest()


def hmac_md5(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.md5).digest()


def rc4_crypt(key: bytes, data: bytes) -> bytes:
    if ARC4 is None:
        raise RuntimeError("Crypto.Cipher.ARC4 unavailable")
    return ARC4.new(key).encrypt(data)


def seal_key(session_key: bytes, usage: str) -> bytes:
    direction = b"client-to-server" if usage == "initiate" else b"server-to-client"
    return hashlib.md5(session_key + b"session key to %s sealing key magic constant\x00" % direction).digest()


def sign_key(session_key: bytes, usage: str) -> bytes:
    direction = b"client-to-server" if usage == "initiate" else b"server-to-client"
    return hashlib.md5(session_key + b"session key to %s signing key magic constant\x00" % direction).digest()


class WinRMNTLMContext:
    def __init__(self, session_key: bytes, key_exch: bool):
        self.session_key = session_key
        self.key_exch = key_exch
        self.sign_key_initiate = sign_key(session_key, "initiate")
        self.sign_key_accept = sign_key(session_key, "accept")
        self.seal_initiate = ARC4.new(seal_key(session_key, "initiate")) if ARC4 else None
        self.seal_accept = ARC4.new(seal_key(session_key, "accept")) if ARC4 else None
        self.initiate_seq = 0
        self.accept_seq = 0

    def unwrap_initiate(self, data: bytes) -> tuple[bytes, bool]:
        seq_no = self.initiate_seq
        self.initiate_seq += 1
        return self._unwrap(self.seal_initiate, self.sign_key_initiate, seq_no, data)

    def unwrap_accept(self, data: bytes) -> tuple[bytes, bool]:
        seq_no = self.accept_seq
        self.accept_seq += 1
        return self._unwrap(self.seal_accept, self.sign_key_accept, seq_no, data)

    def _unwrap(self, handle: Any, signing_key: bytes, seq_no: int, data: bytes) -> tuple[bytes, bool]:
        if len(data) < 20:
            raise ValueError("wrapped message too short")
        header = data[4:20]
        encrypted = data[20:]
        decrypted = handle.encrypt(encrypted)
        seq_bytes = struct.pack("<I", seq_no)
        checksum = hmac_md5(signing_key, seq_bytes + decrypted)[:8]
        if self.key_exch:
            checksum = handle.encrypt(checksum)
        expected = b"\x01\x00\x00\x00" + checksum + seq_bytes
        return decrypted, header == expected


def parse_http_stream(data: bytes, response_stream: bool) -> list[dict[str, Any]]:
    # Some lossy/offloaded captures contain a small zero-filled hole exactly
    # where the next response line starts. Repair only that precise shape; do
    # not silently alter arbitrary evidence bytes.
    data = data.replace(b"\x00\x00\x00\x00\x00\x00.1 ", b"HTTP/1.1 ")
    rows: list[dict[str, Any]] = []
    pos = 0
    while pos < len(data):
        match = HTTP_START.search(data, pos)
        if not match:
            break
        if response_stream and not data.startswith(b"HTTP/", match.start()):
            pos = match.end()
            continue
        if not response_stream and data.startswith(b"HTTP/", match.start()):
            pos = match.end()
            continue
        header_end = data.find(b"\r\n\r\n", match.end())
        sep_len = 4
        if header_end < 0:
            header_end = data.find(b"\n\n", match.end())
            sep_len = 2
        if header_end < 0:
            break
        raw_header = data[match.start():header_end]
        lines = raw_header.replace(b"\r\n", b"\n").split(b"\n")
        start_line = lines[0].decode("latin1", "replace") if lines else ""
        headers: dict[str, str] = {}
        header_lines: list[str] = []
        for line in lines[1:]:
            if b":" not in line:
                continue
            key, value = line.split(b":", 1)
            decoded_key = key.decode("latin1", "replace").strip().lower()
            decoded_value = value.decode("latin1", "replace").strip()
            headers[decoded_key] = decoded_value
            header_lines.append(f"{decoded_key}: {decoded_value}")
        try:
            content_length = int(headers.get("content-length", "0") or 0)
        except ValueError:
            content_length = 0
        body_start = header_end + sep_len
        body_end = min(len(data), body_start + content_length)
        body = data[body_start:body_end]
        rows.append({
            "start": match.start(),
            "end": body_end,
            "start_line": start_line,
            "headers": headers,
            "header_lines": header_lines,
            "body": body,
            "content_length": content_length,
            "truncated": body_end < body_start + content_length,
        })
        pos = max(body_end, match.end())
    return rows


def auth_tokens(messages: list[dict[str, Any]]) -> list[tuple[int, bytes, str]]:
    out: list[tuple[int, bytes, str]] = []
    for index, message in enumerate(messages):
        for header_name in ("authorization", "www-authenticate", "proxy-authorization", "proxy-authenticate"):
            value = str(message.get("headers", {}).get(header_name) or "")
            parts = value.split(None, 1)
            if len(parts) != 2 or parts[0].lower() not in {"negotiate", "ntlm"}:
                continue
            try:
                token = base64.b64decode(parts[1], validate=False)
            except Exception:
                continue
            if token.startswith(b"NTLMSSP\x00"):
                out.append((index, token, header_name))
    return out


def boundary_value(content_type: str) -> str:
    quoted = re.search(r'boundary=["\']([^"\']+)["\']', content_type or "", re.I)
    if quoted:
        return quoted.group(1)
    unquoted = re.search(r'boundary=([^;\s]+)', content_type or "", re.I)
    return unquoted.group(1) if unquoted else ""


def unpack_winrm_multipart(content_type: str, body: bytes) -> list[dict[str, Any]]:
    boundary = boundary_value(content_type)
    if not boundary or not body:
        return []
    marker = b"--" + boundary.encode("latin1", "replace") + b"\r\n"
    sections = body.split(marker)
    messages: list[dict[str, Any]] = []
    pending_length = 0
    for section in sections:
        if not section or section.startswith(b"--"):
            continue
        section = section.replace((b"--" + boundary.encode("latin1", "replace") + b"--\r\n"), b"")
        # Microsoft clients often tab-indent multipart headers.  Strip that
        # transport formatting only from the MIME header, never from the binary
        # encrypted payload after the first blank line.
        header_normalized = section.lstrip(b"\t \r\n")
        if header_normalized.startswith(b"Content-Type: application/HTTP-SPNEGO-session-encrypted"):
            length_match = re.search(rb"[;,\s]Length=(\d+)", header_normalized, re.I)
            pending_length = int(length_match.group(1)) if length_match else 0
            continue
        if header_normalized.startswith(b"Content-Type: application/octet-stream"):
            payload = header_normalized.split(b"\r\n", 1)[1] if b"\r\n" in header_normalized else header_normalized
            payload = payload.replace(b"\r\n" + b"--" + boundary.encode("latin1", "replace") + b"--", b"")
            # Do not rstrip CR/LF: ciphertext is binary and a stripped byte desynchronizes RC4 state.
            messages.append({"expected_length": pending_length, "wrapped": payload})
            pending_length = 0
    return messages


def candidate_nt_hashes(passwords: list[str] | None, nt_hash_hex_values: list[str] | None) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen: set[bytes] = set()
    for index, password in enumerate(passwords or []):
        try:
            digest = md4_bytes(password.encode("utf-16le"))
        except Exception:
            continue
        if digest not in seen:
            seen.add(digest)
            rows.append({"kind": "password", "index": index, "hash": digest, "sha256": hashlib.sha256(password.encode("utf-8", "replace")).hexdigest()})
    for index, value in enumerate(nt_hash_hex_values or []):
        try:
            digest = bytes.fromhex(value.strip())
        except Exception:
            continue
        if len(digest) == 16 and digest not in seen:
            seen.add(digest)
            rows.append({"kind": "nt_hash", "index": index, "hash": digest, "sha256": hashlib.sha256(digest).hexdigest()})
    return rows


def direction_endpoints(direction: tuple[Any, ...]) -> tuple[str, int, str, int]:
    src, sport, dst, dport = direction[:4]
    return str(src), int(sport), str(dst), int(dport)


def analyze_winrm_connection(directions: dict[tuple[Any, ...], list[dict[str, Any]]], output_dir: Path, passwords: list[str] | None = None, nt_hash_hex_values: list[str] | None = None) -> dict[str, Any]:
    direction_rows: dict[str, dict[str, Any]] = {}
    winrmish = False
    for direction, segments in directions.items():
        if len(direction) < 4:
            continue
        src, sport, dst, dport = direction_endpoints(direction)
        data, _indexes, truncated = assemble_segments_with_indexes(segments)
        if b"/wsman" not in data[:4096] and b"HTTP-SPNEGO-session-encrypted" not in data and 5985 not in {sport, dport}:
            continue
        winrmish = True
        response_stream = sport in WINRM_PORTS or data.startswith(b"HTTP/")
        rows = parse_http_stream(data, response_stream=response_stream)
        direction_rows[repr(direction)] = {
            "direction": direction,
            "src": src,
            "sport": sport,
            "dst": dst,
            "dport": dport,
            "data": data,
            "messages": rows,
            "truncated": truncated,
            "response_stream": response_stream,
        }
    if not winrmish or len(direction_rows) < 2:
        return {}

    client_key = ""
    server_key = ""
    for key, row in direction_rows.items():
        if row["response_stream"]:
            server_key = key
        else:
            client_key = key
    if not client_key or not server_key:
        return {}
    client = direction_rows[client_key]
    server = direction_rows[server_key]
    client_tokens = auth_tokens(client["messages"])
    server_tokens = auth_tokens(server["messages"])
    token_type3 = b""
    token_type2 = b""
    for _idx, token, _header in client_tokens:
        if token.startswith(b"NTLMSSP\x00\x03"):
            token_type3 = token
    for _idx, token, _header in server_tokens:
        if token.startswith(b"NTLMSSP\x00\x02"):
            token_type2 = token
    if not token_type3:
        return {"summary": {"kind": "winrm_connection", "error": "no_ntlm_type3", "client": client_key, "server": server_key}, "messages": []}

    auth = parse_ntlm_type3(token_type3)
    type2 = parse_ntlm_type2(token_type2)
    secrets: list[dict[str, Any]] = []
    for candidate in candidate_nt_hashes(passwords, nt_hash_hex_values):
        exported, detail = derive_ntlmv2_exported_session_key(bytes(candidate["hash"]), auth, str(type2.get("server_challenge") or ""))
        if exported:
            secrets.append({
                "kind": candidate["kind"],
                "index": candidate["index"],
                "key": exported,
                "candidate_sha256": candidate["sha256"],
                "sha256": hashlib.sha256(exported).hexdigest(),
                "provenance": detail.get("method", "ntlmv2"),
            })
    unique: dict[bytes, dict[str, Any]] = {}
    for secret in secrets:
        unique.setdefault(bytes(secret["key"]), secret)
    secrets = list(unique.values())

    encrypted_client: list[tuple[dict[str, Any], dict[str, Any]]] = []
    encrypted_server: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for message in client["messages"]:
        if "multipart/encrypted" in str(message.get("headers", {}).get("content-type", "")).lower():
            for wrapped in unpack_winrm_multipart(str(message["headers"].get("content-type", "")), bytes(message["body"])):
                encrypted_client.append((message, wrapped))
    for message in server["messages"]:
        if "multipart/encrypted" in str(message.get("headers", {}).get("content-type", "")).lower():
            for wrapped in unpack_winrm_multipart(str(message["headers"].get("content-type", "")), bytes(message["body"])):
                encrypted_server.append((message, wrapped))

    selected: dict[str, Any] | None = None
    decrypted: list[dict[str, Any]] = []
    first_error = ""
    for secret in secrets:
        context = WinRMNTLMContext(bytes(secret["key"]), bool(int(auth.get("flags") or 0) & 0x40000000))
        trial: list[dict[str, Any]] = []
        verified_count = 0
        xml_count = 0
        for direction_name, entries, unwrap in (
            ("client_to_server", encrypted_client, context.unwrap_initiate),
            ("server_to_client", encrypted_server, context.unwrap_accept),
        ):
            for sequence, (message, wrapped) in enumerate(entries):
                try:
                    plaintext, signature_verified = unwrap(bytes(wrapped["wrapped"]))
                except Exception as exc:
                    first_error = str(exc)
                    continue
                verified_count += int(signature_verified)
                xml_count += int(plaintext.lstrip().startswith((b"<", b"\xef\xbb\xbf<")))
                trial.append({
                    "direction": direction_name,
                    "sequence": sequence,
                    "plaintext": plaintext,
                    "signature_verified": signature_verified,
                    "expected_length": int(wrapped.get("expected_length") or 0),
                    "http_start": int(message.get("start") or 0),
                    "start_line": message.get("start_line", ""),
                })
        # The exported key itself is already proof-verified against NTLMv2.
        # Still require structural evidence before choosing a candidate so a
        # malformed/authless capture cannot produce false confidence.
        if trial and (verified_count or xml_count):
            selected = {k: v for k, v in secret.items() if k != "key"}
            selected["session_key_sha256"] = hashlib.sha256(bytes(secret["key"])).hexdigest()
            selected["session_key"] = bytes(secret["key"])
            selected["verified_signatures"] = verified_count
            selected["xml_shaped_plaintexts"] = xml_count
            decrypted = trial
            break

    out_dir = output_dir / "winrm_decrypted"
    out_dir.mkdir(parents=True, exist_ok=True)
    message_rows: list[dict[str, Any]] = []
    if selected:
        controlled = {
            "warning": "CONTROLLED SECRET EXPORT - local analyst continuation only. This NTLM exported session key can decrypt WinRM evidence traffic.",
            "username": auth.get("username", ""),
            "domain": auth.get("domain", ""),
            "exported_session_key_hex": bytes(selected["session_key"]).hex(),
        }
        controlled_path = out_dir / "winrm_session_key.controlled.json"
        controlled_path.write_text(json.dumps(controlled, ensure_ascii=False, indent=2), encoding="utf-8")
        controlled_path.chmod(0o600)
        selected = {k: v for k, v in selected.items() if k != "session_key"}
        selected["controlled_key_export"] = str(controlled_path.relative_to(output_dir))
        conn_slug = hashlib.sha256((client_key + server_key).encode()).hexdigest()[:12]
        for row in decrypted:
            plaintext = bytes(row["plaintext"])
            suffix = ".xml" if plaintext.lstrip().startswith((b"<", b"\xef\xbb\xbf<")) else ".bin"
            rel = Path("winrm_decrypted") / f"winrm-{conn_slug}-{row['direction']}-{row['sequence']:04d}{suffix}"
            (output_dir / rel).write_bytes(plaintext)
            text_preview = plaintext[:2048].decode("utf-8", "replace") if suffix == ".xml" else ""
            message_rows.append({
                "kind": "winrm_decrypted_message",
                "direction": row["direction"],
                "sequence": row["sequence"],
                "size": len(plaintext),
                "expected_length": row["expected_length"],
                "signature_verified": row.get("signature_verified"),
                "length_matches": len(plaintext) == row["expected_length"] if row["expected_length"] else None,
                "sha256": sha256_bytes(plaintext),
                "export_path": str(rel),
                "http_start": row["http_start"],
                "start_line": row["start_line"],
                "text_preview": text_preview,
                "strings": printable_strings(plaintext[:8192]),
                "manual_next_step": "Decrypted WinRM SOAP payload with verified NTLMSSP signature. Inspect XML for PowerShell commands, shell creation, stdin/stdout streams and WS-Man operation endpoints; sequence/direction/http offsets are preserved for correlation.",
            })
    summary = {
        "kind": "winrm_connection",
        "client": client_key,
        "server": server_key,
        "username": auth.get("username", ""),
        "domain": auth.get("domain", ""),
        "workstation": auth.get("workstation", ""),
        "server_challenge": type2.get("server_challenge", ""),
        "ntlmv2_proof_present": bool(auth.get("nt_proof")),
        "encrypted_client_messages": len(encrypted_client),
        "encrypted_server_messages": len(encrypted_server),
        "secret_candidates_tested": len(secrets),
        "decryption_key_recovered": bool(selected),
        "decrypted_messages": len(message_rows),
        "verified_signatures": sum(1 for row in message_rows if row.get("signature_verified")),
        "first_authentication_error": first_error if secrets and not selected else "",
        "manual_next_step": "WinRM NTLM encrypted SOAP requires an NTLMv2-valid password or NT hash. Normal rows omit key material; successful recovery writes only a chmod-600 controlled key export and decrypted SOAP payloads for analyst continuation.",
    }
    if auth and type2.get("server_challenge") and len(bytes(auth.get("nt_response") or b"")) > 16:
        proof = bytes(auth.get("nt_proof") or b"").hex()
        blob = bytes(auth.get("ntlmv2_blob") or b"").hex()
        summary["hashcat_mode"] = "5600"
        summary["hashcat_format"] = f"{auth.get('username','')}::{auth.get('domain','')}:{type2.get('server_challenge')}:{proof}:{blob}"
    if selected:
        summary["key_recovery"] = selected
    return {"summary": summary, "messages": message_rows}


def environment_candidates() -> tuple[list[str], list[str]]:
    passwords: list[str] = []
    for env_name in ("MACDFIR_NETWORK_PASSWORD_CANDIDATES", "MACDFIR_WINRM_PASSWORDS"):
        for line in os.environ.get(env_name, "").replace("\r", "\n").split("\n"):
            value = line.strip("\x00 \t")
            if value and len(value) <= 256 and value not in passwords:
                passwords.append(value)
    hashes = [x.strip().lower() for x in os.environ.get("MACDFIR_SMB3_NT_HASHES", "").replace("\n", ",").split(",") if re.fullmatch(r"[0-9a-fA-F]{32}", x.strip())]
    hashes += [x.strip().lower() for x in os.environ.get("MACDFIR_WINRM_NT_HASHES", "").replace("\n", ",").split(",") if re.fullmatch(r"[0-9a-fA-F]{32}", x.strip())]
    return passwords, list(dict.fromkeys(hashes))


def reconstruct_evil_winrm_uploads(powershell_rows: list[dict[str, Any]], output_dir: Path) -> list[dict[str, Any]]:
    """Reassemble evil-winrm-py upload chunks into analyst-readable files."""
    uploads: list[dict[str, Any]] = []
    active: dict[str, Any] | None = None

    def finish(item: dict[str, Any] | None) -> None:
        if not item or not item.get("chunks"):
            return
        data = b"".join(item["chunks"])
        if not data:
            return
        export_root = output_dir / "winrm_uploaded_files"
        export_root.mkdir(parents=True, exist_ok=True)
        remote_path = str(item.get("file_path") or item.get("temp_file_path") or "unknown.bin")
        name = re.sub(r"[^A-Za-z0-9_.-]+", "_", Path(remote_path.replace("\\", "/")).name or "unknown.bin")
        rel = Path("winrm_uploaded_files") / name
        target = output_dir / rel
        counter = 1
        while target.exists():
            rel = Path("winrm_uploaded_files") / f"{counter}_{name}"
            target = output_dir / rel
            counter += 1
        target.write_bytes(data)
        md5 = hashlib.md5(data).hexdigest().upper()
        expected_md5 = str(item.get("file_hash") or "").upper()
        magic = data[:16].hex()
        uploads.append({
            "kind": "winrm_uploaded_file_reconstructed",
            "remote_file_path": str(item.get("file_path") or ""),
            "remote_temp_path": str(item.get("temp_file_path") or ""),
            "export_path": str(rel),
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "md5": md5,
            "expected_md5": expected_md5,
            "md5_matches": bool(expected_md5) and md5 == expected_md5,
            "chunk_count": len(item["chunks"]),
            "source_sequences": item["sequences"],
            "source_fragment_exports": item["fragment_exports"],
            "magic_hex": magic,
            "manual_next_step": "evil-winrm-py upload chunks reassembled in command sequence order and validated against the remote FileHash when present. Open this exported file directly; if it is an image/document/container, perform visual/media/archive analysis before interpreting later encrypted command output.",
        })

    for row in sorted(powershell_rows, key=lambda x: (str(x.get("direction")), int(x.get("sequence") or 0), int(x.get("fragment_index") or 0))):
        if row.get("direction") != "client_to_server" or not row.get("evil_winrm_upload_part"):
            continue
        encoded = str(row.pop("_upload_base64_chunk", "") or "")
        try:
            chunk = base64.b64decode(encoded.encode("ascii", "ignore"), validate=False)
        except Exception:
            chunk = b""
        if not chunk:
            continue
        params = row.get("powershell_parameters") or {}
        try:
            chunk_type = int(params.get("ChunkType") or 1)
        except Exception:
            chunk_type = 1
        if active is None or chunk_type == 0:
            finish(active)
            active = {"chunks": [], "sequences": [], "fragment_exports": []}
        active["chunks"].append(chunk)
        active["sequences"].append(row.get("sequence"))
        active["fragment_exports"].append(row.get("decoded_xml_export_path"))
        if params.get("TempFilePath"):
            active["temp_file_path"] = params.get("TempFilePath")
        if params.get("FilePath"):
            active["file_path"] = params.get("FilePath")
        if params.get("FileHash"):
            active["file_hash"] = params.get("FileHash")
    finish(active)
    for row in powershell_rows:
        row.pop("_upload_base64_chunk", None)
    powershell_rows.extend(uploads)
    return uploads


def analyze_winrm_streams(tcp_streams: dict[Any, Any], output_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    passwords, hashes = environment_candidates()
    summaries: list[dict[str, Any]] = []
    messages: list[dict[str, Any]] = []
    powershell_rows: list[dict[str, Any]] = []
    output_dir.mkdir(parents=True, exist_ok=True)
    for connection_key, directions in tcp_streams.items():
        try:
            result = analyze_winrm_connection(directions, output_dir, passwords=passwords, nt_hash_hex_values=hashes)
        except Exception as exc:
            result = {"summary": {"kind": "winrm_connection", "error": str(exc), "connection_key": repr(connection_key)}, "messages": []}
        if not result:
            continue
        summary = result.get("summary") or {}
        if summary:
            summary["connection_key"] = repr(connection_key)
            summaries.append(summary)
        for message_row in result.get("messages") or []:
            messages.append(message_row)
            export = message_row.get("export_path")
            if export and str(export).endswith(".xml"):
                try:
                    plaintext = (output_dir / str(export)).read_bytes()
                    powershell_rows.extend(extract_winrm_powershell_rows(message_row, plaintext, output_dir))
                except Exception:
                    pass
    reconstruct_evil_winrm_uploads(powershell_rows, output_dir)
    return summaries, messages, powershell_rows


def write_winrm_handoff(summaries: list[dict[str, Any]], messages: list[dict[str, Any]], output_dir: Path, powershell_rows: list[dict[str, Any]] | None = None) -> Path:
    handoff = {
        "artifact_type": "winrm_encrypted_soap",
        "connections": summaries,
        "decrypted_message_count": len(messages),
        "powershell_fragment_count": len(powershell_rows or []),
        "manual_next_steps": [
            "Crack the emitted NTLMv2 mode-5600 line or supply a verified NT hash/password through controlled case evidence.",
            "Open decrypted XML/bin payloads in sequence order; inspect wsman Shell/Command/Receive/Send operations and PowerShell fragments.",
            "Use the chmod-600 controlled key export only for local analyst tooling; do not commit or report key material.",
        ],
    }
    (output_dir / "winrm_analyst_handoff.json").write_text(json.dumps(handoff, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = ["# WinRM encrypted SOAP analyst handoff", ""]
    for row in summaries:
        lines.extend([
            f"## Connection `{row.get('connection_key','')}`",
            f"- identity: `{row.get('domain','')}\\{row.get('username','')}` workstation `{row.get('workstation','')}`",
            f"- encrypted client/server messages: {row.get('encrypted_client_messages',0)}/{row.get('encrypted_server_messages',0)}; decrypted: {row.get('decrypted_messages',0)}",
        ])
        if row.get("hashcat_format"):
            lines.append(f"- hashcat mode 5600 line: `{row.get('hashcat_format')}`")
        if row.get("key_recovery", {}).get("controlled_key_export"):
            lines.append(f"- controlled key export: `{row['key_recovery']['controlled_key_export']}`")
        lines.append(f"- next: {row.get('manual_next_step')}")
        lines.append("")
    flags = sorted({flag for row in powershell_rows or [] for flag in row.get("answer_candidates") or []})
    commands = []
    for row in powershell_rows or []:
        for value in row.get("command_values") or []:
            if value not in commands:
                commands.append(value)
    lines.extend([
        "## Intermediate evidence package",
        f"- decrypted SOAP payloads: `winrm_decrypted/` ({len(messages)} files; row-level SHA256 and HTTP stream offsets are in `network_winrm_decrypted_messages.jsonl`)",
        f"- decoded PowerShell-remoting fragments: `winrm_psremoting/` ({len(powershell_rows or [])} raw/XML pairs where present; details in `network_winrm_powershell_fragments.jsonl`)",
        "- ordering: sort by direction then sequence; correlate command/client fragments with server stdout fragments using `command_id` and neighboring sequence numbers",
    ])
    if flags:
        lines.append("- exact answer candidates recovered from decoded PowerShell output: " + ", ".join(f"`{value}`" for value in flags[:20]))
    if commands:
        lines.append("- recovered client command arguments (first 10):")
        for value in commands[:10]:
            lines.append(f"  - `{value[:500]}`")
    upload_rows = [row for row in powershell_rows or [] if row.get("kind") == "winrm_uploaded_file_reconstructed"]
    openssl_rows = [row for row in powershell_rows or [] if row.get("kind") == "winrm_openssl_salted_output"]
    if upload_rows:
        lines.append("- reconstructed uploaded files:")
        for row in upload_rows[:20]:
            lines.append(f"  - `{row.get('export_path')}` from `{row.get('remote_file_path')}` size={row.get('size')} md5_matches={row.get('md5_matches')} chunks={row.get('chunk_count')}")
    if openssl_rows:
        lines.append("- OpenSSL salted command-output blobs:")
        for row in openssl_rows[:20]:
            target = row.get("plaintext_export_path") or row.get("encrypted_export_path")
            lines.append(f"  - `{target}` status={row.get('decryption_status')} method={row.get('decryption_method','not-decrypted')} sha256={row.get('plaintext_sha256') or row.get('encrypted_sha256')}")
    lines.extend([
        "- controlled secret boundary: do not paste `winrm_session_key.controlled.json` into reports or git; use it only in local analyst tooling when necessary",
        "",
    ])
    path = output_dir / "winrm_analyst_handoff.md"
    path.write_text("\n".join(lines), encoding="utf-8")
    return path

def decode_powershell_remoting_payload(encoded: str) -> tuple[bytes, str]:
    try:
        raw = base64.b64decode(encoded.encode("ascii", "ignore"), validate=False)
    except Exception:
        return b"", ""
    start = raw.find(b"\xef\xbb\xbf<")
    if start < 0:
        start = raw.find(b"<")
    if start < 0:
        return raw, ""
    text = raw[start:].decode("utf-8-sig", "replace")
    return raw, text


def xml_unescape(value: str) -> str:
    return (value.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"').replace("&apos;", "'").replace("&amp;", "&"))


def openssl_password_candidates() -> list[str]:
    values: list[str] = []
    for env_name in ("MACDFIR_OPENSSL_PASSWORDS", "MACDFIR_NETWORK_PASSWORD_CANDIDATES", "MACDFIR_WINRM_PASSWORDS"):
        for value in os.environ.get(env_name, "").replace("\n", ",").split(","):
            value = value.strip()
            if value and value not in values and len(value) <= 256:
                values.append(value)
    return values[:200]


def analyze_winrm_openssl_output(value: str, message_row: dict[str, Any], output_dir: Path, fragment_index: int) -> dict[str, Any] | None:
    """Decode/export a PowerShell stdout OpenSSL salted blob and try supplied passphrases.

    This deliberately does not guess or OCR secrets.  A successful decrypt is
    accepted only when CBC padding validates, making wrong-password false
    positives cryptographically improbable for normal plaintext.
    """
    compact = "".join(str(value).split())
    if not compact.startswith("U2FsdGVk") or len(compact) < 32 or not re.fullmatch(r"[A-Za-z0-9+/=]+", compact):
        return None
    try:
        blob = base64.b64decode(compact.encode(), validate=False)
    except Exception:
        return None
    if not blob.startswith(b"Salted__") or len(blob) < 32:
        return None
    export_root = output_dir / "winrm_openssl_outputs"
    export_root.mkdir(parents=True, exist_ok=True)
    direction = str(message_row.get("direction") or "unknown")
    sequence = int(message_row.get("sequence") or 0)
    base_name = f"winrm-openssl-{direction}-{sequence:04d}-{fragment_index:02d}"
    blob_rel = Path("winrm_openssl_outputs") / f"{base_name}.bin"
    b64_rel = Path("winrm_openssl_outputs") / f"{base_name}.base64.txt"
    (output_dir / blob_rel).write_bytes(blob)
    (output_dir / b64_rel).write_text(compact + "\n", encoding="ascii")
    row: dict[str, Any] = {
        "kind": "winrm_openssl_salted_output",
        "direction": message_row.get("direction"),
        "sequence": sequence,
        "fragment_index": fragment_index,
        "base64_export_path": str(b64_rel),
        "encrypted_export_path": str(blob_rel),
        "encrypted_size": len(blob),
        "encrypted_sha256": sha256_bytes(blob),
        "salt_sha256": hashlib.sha256(blob[8:16]).hexdigest(),
        "decryption_status": "password-required",
        "source_message_export": message_row.get("export_path", ""),
        "manual_next_step": "OpenSSL salted output recovered from remote command stdout. The binary/blob is exported; look for the passphrase in surrounding uploaded images, documents, chat, memory strings or operator notes, then validate by authenticated/padding-checked decryption rather than visual guessing.",
        "answer_candidates": [],
    }
    if normalize_openssl_blob is None:
        row["decryption_status"] = "crypto-backend-unavailable"
        return row
    secrets = openssl_password_candidates()
    row["secret_candidates_tested"] = len(secrets)
    for secret_index, secret in enumerate(secrets):
        attempts: list[tuple[str, Any]] = []
        if decrypt_openssl_enc_legacy_blob is not None:
            attempts.extend((f"legacy-{digest}", lambda digest=digest: decrypt_openssl_enc_legacy_blob(blob, secret, digest=digest)) for digest in ("md5", "sha256", "sha1"))
        if decrypt_openssl_enc_blob is not None:
            attempts.extend((f"pbkdf2-{iterations}", lambda iterations=iterations: decrypt_openssl_enc_blob(blob, secret, iterations=iterations)) for iterations in (2048, 10000, 1000, 1))
        for method, decrypt in attempts:
            try:
                plaintext, metadata = decrypt()
            except Exception:
                continue
            plain_rel = Path("winrm_openssl_outputs") / f"{base_name}.{method}.decrypted.bin"
            (output_dir / plain_rel).write_bytes(plaintext)
            text = plaintext.decode("utf-8", "replace")
            flags = sorted(set(re.findall(r"\b[A-Za-z0-9_]{2,32}\{[A-Za-z0-9_!@#$%^&*+=:;,.?/\\|-]{4,160}\}", text)))
            flags = [flag for flag in flags if "$" not in flag and not re.search(r"\s", flag)]
            row.update({
                "decryption_status": "decrypted-padding-validated",
                "decryption_method": metadata.get("kdf", method),
                "candidate_index": secret_index,
                "candidate_sha256": hashlib.sha256(secret.encode("utf-8", "replace")).hexdigest(),
                "plaintext_export_path": str(plain_rel),
                "plaintext_size": len(plaintext),
                "plaintext_sha256": sha256_bytes(plaintext),
                "plaintext_preview": text[:1000],
                "answer_candidates": flags,
                "manual_next_step": "OpenSSL salted output decrypted and CBC padding validated. Review plaintext export and correlate the passphrase clue back to its source artifact; passphrase plaintext is intentionally not recorded.",
            })
            return row
    return row


def extract_powershell_named_parameters(decoded_text: str) -> dict[str, str]:
    parameters: dict[str, str] = {}
    pattern = re.compile(r'<S\s+N=["\']N["\']>(?P<name>[A-Za-z0-9_.-]+)</S>\s*<(?P<tag>\w+)\s+N=["\']V["\'][^>]*>(?P<value>.*?)</(?P=tag)>', re.S)
    for match in pattern.finditer(decoded_text):
        name = match.group("name")
        if name in {"Base64Chunk", "ChunkType", "TempFilePath", "FilePath", "FileHash"}:
            parameters[name] = xml_unescape(match.group("value").strip())
    return parameters


def extract_winrm_powershell_rows(message_row: dict[str, Any], plaintext: bytes, output_dir: Path) -> list[dict[str, Any]]:
    """Extract PowerShell-remoting serialized command/output fragments.

    WinRM SOAP commonly carries a second serialization layer: rsp:Arguments and
    rsp:Stream values are base64 blobs with a binary fragment header followed by
    UTF-8 XML. We preserve that decoded layer as an analyst-handoff artifact
    rather than hiding it inside a summary string.
    """
    try:
        soap = plaintext.decode("utf-8", "replace")
    except Exception:
        return []
    rows: list[dict[str, Any]] = []
    export_root = output_dir / "winrm_psremoting"
    export_root.mkdir(parents=True, exist_ok=True)
    command_id = ""
    shell_id = ""
    action = ""
    action_match = re.search(r"<a:Action[^>]*>(.*?)</a:Action>", soap, re.S)
    if action_match:
        action = xml_unescape(action_match.group(1).strip())
    shell_match = re.search(r"<(?:\w+:)?ShellId[^>]*>(.*?)</(?:\w+:)?ShellId>", soap, re.S)
    if shell_match:
        shell_id = xml_unescape(shell_match.group(1).strip())
    command_match = re.search(r"<(?:\w+:)?Command(?:\s[^>]*)?>(.*?)</(?:\w+:)?Command>", soap, re.S)
    soap_command = xml_unescape(command_match.group(1).strip()) if command_match else ""

    patterns = [
        ("arguments", re.compile(r"<(?:\w+:)?Arguments[^>]*>([A-Za-z0-9+/=\r\n]+)</(?:\w+:)?Arguments>", re.S)),
        ("stream", re.compile(r"<(?:\w+:)?Stream(?P<attrs>[^>]*)>(?P<value>[A-Za-z0-9+/=\r\n]+)</(?:\w+:)?Stream>", re.S)),
    ]
    fragment_index = 0
    for kind, pattern in patterns:
        for match in pattern.finditer(soap):
            if kind == "arguments":
                encoded = match.group(1)
                attrs = ""
            else:
                encoded = match.group("value")
                attrs = match.group("attrs") or ""
            if len(encoded.strip()) < 16:
                continue
            raw, decoded_text = decode_powershell_remoting_payload(encoded)
            if not raw:
                continue
            stream_name = ""
            stream_command_id = ""
            name_match = re.search(r'Name=["\']([^"\']+)', attrs)
            if name_match:
                stream_name = name_match.group(1)
            command_attr = re.search(r'CommandId=["\']([^"\']+)', attrs)
            if command_attr:
                stream_command_id = command_attr.group(1)
            safe_direction = str(message_row.get("direction") or "unknown")
            base_name = f"winrm-ps-{safe_direction}-{int(message_row.get('sequence') or 0):04d}-{fragment_index:02d}"
            raw_rel = Path("winrm_psremoting") / f"{base_name}.bin"
            (output_dir / raw_rel).write_bytes(raw)
            decoded_rel = ""
            if decoded_text:
                decoded_rel = Path("winrm_psremoting") / f"{base_name}.xml"
                (output_dir / decoded_rel).write_text(decoded_text, encoding="utf-8")
            string_values = [xml_unescape(re.sub(r"\s+", " ", value).strip()) for value in re.findall(r"<S(?:\s+[^>]*)?>(.*?)</S>", decoded_text, re.S)]
            string_values = [value for value in string_values if value]
            command_values = [xml_unescape(re.sub(r"\s+", " ", value).strip()) for value in re.findall(r'<S\s+N=["\']V["\'][^>]*>(.*?)</S>', decoded_text, re.S)]
            command_values = [value for value in command_values if value]
            raw_flags = sorted(set(re.findall(r"\b[A-Za-z0-9_]{2,32}\{[A-Za-z0-9_!@#$%^&*+=:;,.?/\\|-]{4,160}\}", decoded_text)))
            # PowerShell script blocks such as forEach{$x=...} superficially
            # resemble flag braces.  Keep compact contest tokens, reject code.
            flags = [value for value in raw_flags if "$" not in value and not re.search(r"\s", value)]
            parameters = extract_powershell_named_parameters(decoded_text)
            upload_part = bool(parameters.get("Base64Chunk")) and "evil-winrm-py" in decoded_text
            public_parameters = {key: value for key, value in parameters.items() if key != "Base64Chunk"}
            if upload_part:
                # Upload chunks are evidence parameters, not shell commands.
                # Keeping them out of command_values avoids flooding indicators
                # and handoff summaries; the bytes are preserved in fragments
                # and reassembled files instead.
                command_values = []
            rows.append({
                "kind": "winrm_powershell_fragment",
                "direction": message_row.get("direction"),
                "sequence": message_row.get("sequence"),
                "fragment_index": fragment_index,
                "fragment_role": kind,
                "soap_action": action,
                "soap_command": soap_command,
                "shell_id": shell_id,
                "command_id": stream_command_id or command_id,
                "stream_name": stream_name,
                "decoded_size": len(raw),
                "decoded_sha256": sha256_bytes(raw),
                "raw_export_path": str(raw_rel),
                "decoded_xml_export_path": str(decoded_rel) if decoded_rel else "",
                "string_values": string_values[:80],
                "command_values": command_values[:40],
                "powershell_parameters": public_parameters,
                "evil_winrm_upload_part": upload_part,
                "_upload_base64_chunk": parameters.get("Base64Chunk", "") if upload_part else "",
                "answer_candidates": flags,
                "source_message_export": message_row.get("export_path", ""),
                "manual_next_step": "PowerShell-remoting payload decoded through the nested base64/binary/XML layer. command_values are client-side command arguments; string_values include output or serialized object text. Validate fragment ordering by direction/sequence before reconstructing a terminal session.",
            })
            for string_index, string_value in enumerate(string_values[:80]):
                openssl_row = analyze_winrm_openssl_output(string_value, message_row, output_dir, fragment_index * 100 + string_index)
                if openssl_row:
                    openssl_row["source_fragment_export"] = str(decoded_rel) if decoded_rel else ""
                    rows.append(openssl_row)
            fragment_index += 1
    return rows

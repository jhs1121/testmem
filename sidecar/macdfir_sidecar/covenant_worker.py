from __future__ import annotations

import base64
import binascii
import hashlib
import json
import multiprocessing
import os
import re
import sys
import time
import zlib
from pathlib import Path
from typing import Any
from urllib.parse import unquote_to_bytes

from scapy.all import IP, IPv6, TCP, PcapReader
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Util.Padding import unpad

FLAG_RE = re.compile(r"(?i)(?:flagy|flag|ctf|dasctf|nssctf|cyberpeace)\{[^\r\n\t\x00{}]{4,180}\}")
DATA_RE = re.compile(rb"data=([A-Za-z0-9%+/=_-]{80,})")
B64JSON_RE = re.compile(rb"eyJ[A-Za-z0-9+/=]{80,}")
HEXKEY_RE = re.compile(rb"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])")
B64KEY_RE = re.compile(rb"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])")
MEMORY_EXTENSIONS = {".dmp", ".dump", ".mdmp", ".raw", ".mem", ".lime", ".avml"}
PCAP_EXTENSIONS = {".pcap", ".pcapng"}


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as output:
        for row in rows:
            output.write(json.dumps(row, ensure_ascii=False) + "\n")


def clean_preview(data: bytes, limit: int = 800) -> str:
    text = data[:limit].decode("utf-8", "replace")
    return "".join(ch if ch == "\n" or ch == "\t" or 32 <= ord(ch) < 127 else "." for ch in text)


def assemble_segments(segments: list[dict[str, Any]]) -> tuple[bytes, bool]:
    if not segments:
        return b"", False
    ordered = sorted(segments, key=lambda item: (int(item.get("seq") or 0), int(item.get("index") or 0)))
    base = None
    chunks: list[tuple[int, bytes]] = []
    truncated = False
    for item in ordered:
        seq = int(item.get("seq") or 0)
        payload = bytes(item.get("payload") or b"")
        if not payload:
            continue
        if base is None:
            base = seq
        chunks.append((seq, payload))
    if base is None:
        return b"", False
    total = max(seq + len(payload) for seq, payload in chunks) - base
    if total > 64 * 1024 * 1024:
        total = 64 * 1024 * 1024
        truncated = True
    data = bytearray(total)
    covered = bytearray(total)
    for seq, payload in chunks:
        start = seq - base
        if start < 0:
            payload = payload[-start:]
            start = 0
        if start >= total:
            continue
        end = min(total, start + len(payload))
        payload = payload[: end - start]
        # Prefer checksummed/newer copies only where bytes were absent; do not
        # overwrite already-seen stream bytes with retransmission duplicates.
        for offset, value in enumerate(payload):
            pos = start + offset
            if not covered[pos]:
                data[pos] = value
                covered[pos] = 1
    if not all(covered):
        truncated = True
    return bytes(data).replace(b"\x00\x00\x00\x00", b"", 0), truncated


def parse_pcap_streams(path: Path) -> list[dict[str, Any]]:
    streams: dict[tuple[Any, ...], dict[tuple[Any, ...], list[dict[str, Any]]]] = {}
    try:
        reader = PcapReader(str(path))
    except Exception:
        return []
    index = 0
    while True:
        try:
            packet = reader.read_packet()
        except EOFError:
            break
        except Exception:
            break
        if packet is None:
            break
        index += 1
        if TCP not in packet or (IP not in packet and IPv6 not in packet):
            continue
        ip = packet[IP] if IP in packet else packet[IPv6]
        tcp = packet[TCP]
        payload = bytes(tcp.payload)
        if not payload:
            continue
        key = tuple(sorted((str(ip.src), str(ip.dst))))
        direction = (str(ip.src), int(tcp.sport), str(ip.dst), int(tcp.dport))
        streams.setdefault(key, {}).setdefault(direction, []).append({
            "seq": int(tcp.seq),
            "payload": payload,
            "index": index,
            "timestamp": float(getattr(packet, "time", 0) or 0),
        })
    rows = []
    for key, directions in streams.items():
        for direction, segments in directions.items():
            assembled, truncated = assemble_segments(segments)
            if assembled:
                rows.append({"key": key, "direction": direction, "data": assembled, "truncated": truncated, "segments": segments})
    return rows


def valid_covenant_json(token: bytes) -> tuple[dict[str, Any] | None, bytes]:
    try:
        token = unquote_to_bytes(token.decode("ascii", "ignore")).strip()
    except Exception:
        return None, b""
    # In pipelined HTTP TCP streams the next ASCII request line can directly
    # follow a base64 body; since letters are valid base64 characters, trim a
    # short tail until the exact JSON envelope is recovered.
    for trim in range(0, 65):
        candidate = token[:-trim] if trim else token
        try:
            padded = candidate
            if padded.endswith(b"=") is False:
                padded += b"=" * (-len(padded) % 4)
            raw = base64.b64decode(padded, validate=True)
            parsed = json.loads(raw.decode("utf-8"))
        except Exception:
            continue
        if not isinstance(parsed, dict):
            continue
        required = {"GUID", "Type", "IV", "EncryptedMessage", "HMAC"}
        if required.issubset(set(parsed)):
            return parsed, raw
    return None, b""


def extract_covenant_messages(pcap_path: Path) -> list[dict[str, Any]]:
    messages: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()
    for stream in parse_pcap_streams(pcap_path):
        src, sport, dst, dport = stream["direction"]
        data = stream["data"]
        candidates: list[tuple[str, int, bytes]] = []
        for match in DATA_RE.finditer(data):
            candidates.append(("post_form", int(match.start()), match.group(1)))
        for match in B64JSON_RE.finditer(data):
            candidates.append(("embedded_base64", int(match.start()), match.group(0)))
        for form, offset, token in sorted(candidates, key=lambda item: item[1]):
            parsed, raw = valid_covenant_json(token)
            if not parsed:
                continue
            fingerprint = hashlib.sha256(raw).hexdigest()
            unique = (str(pcap_path), fingerprint, int(parsed.get("Type") or -1))
            if unique in seen:
                continue
            seen.add(unique)
            indexes = [int(item.get("index") or 0) for item in stream["segments"]]
            messages.append({
                "kind": "covenant_message",
                "pcap": str(pcap_path),
                "src": src,
                "dst": dst,
                "sport": sport,
                "dport": dport,
                "stream_offset": offset,
                "transport_form": form,
                "packet_index_start": min(indexes) if indexes else "",
                "packet_index_end": max(indexes) if indexes else "",
                "stream_truncated": bool(stream.get("truncated")),
                "guid": str(parsed.get("GUID") or ""),
                "type": int(parsed.get("Type")) if parsed.get("Type") is not None else -1,
                "meta": str(parsed.get("Meta") or ""),
                "iv": str(parsed.get("IV") or ""),
                "encrypted_message": str(parsed.get("EncryptedMessage") or ""),
                "hmac": str(parsed.get("HMAC") or ""),
                "encoded_sha256": fingerprint,
                "encoded_base64": token.decode("ascii", "ignore"),
                "encrypted_bytes": len(base64.b64decode(str(parsed.get("EncryptedMessage") or ""))) if parsed.get("EncryptedMessage") else 0,
            })
    messages.sort(key=lambda row: (str(row.get("pcap")), int(row.get("packet_index_start") or 0), int(row.get("stream_offset") or 0)))
    return messages


def aes_cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    plaintext = AES.new(key, AES.MODE_CBC, iv).decrypt(ciphertext)
    try:
        return unpad(plaintext, AES.block_size)
    except ValueError:
        return plaintext.rstrip(b"\x00")


def decrypt_covenant_message(message: dict[str, Any], key: bytes) -> bytes:
    ciphertext = base64.b64decode(str(message.get("encrypted_message") or ""))
    iv = base64.b64decode(str(message.get("iv") or ""))
    return aes_cbc_decrypt(ciphertext, key, iv)


def key_candidate_score(data: bytes) -> bool:
    return data.startswith(b"<RSAKeyValue") or b"<Modulus>" in data[:96] or b"AQAB" in data[:256]


def text_key_candidates(blob: bytes, limit: int = 10000) -> list[tuple[str, bytes]]:
    rows: list[tuple[str, bytes]] = []
    seen: set[bytes] = set()
    for match in HEXKEY_RE.finditer(blob[:256 * 1024 * 1024]):
        try:
            key = binascii.unhexlify(match.group(0))
        except Exception:
            continue
        if len(key) == 32 and key not in seen:
            seen.add(key)
            rows.append((f"ascii-hex@{match.start()}", key))
    for match in B64KEY_RE.finditer(blob[:256 * 1024 * 1024]):
        try:
            key = base64.b64decode(match.group(0), validate=True)
        except Exception:
            continue
        if len(key) == 32 and key not in seen:
            seen.add(key)
            rows.append((f"ascii-base64@{match.start()}", key))
    # UTF-16LE copies of the same ASCII key forms are common in .NET process memory.
    for encoding_name, pattern in (("utf16le", lambda b: bytes(b[i] for i in range(0, len(b), 2))),):
        for width, decoder in ((64, "hex"), (44, "b64")):
            needle = re.compile((rb"(?:[0-9A-Fa-f]\x00){64}" if decoder == "hex" else rb"(?:[A-Za-z0-9+/]\x00){42,43}(?:=|\x00=)"))
            for match in needle.finditer(blob[:128 * 1024 * 1024]):
                raw_wide = match.group(0)
                ascii_bytes = bytes(raw_wide[index] for index in range(0, len(raw_wide), 2))
                try:
                    key = binascii.unhexlify(ascii_bytes[:64]) if decoder == "hex" else base64.b64decode(ascii_bytes[:44], validate=True)
                except Exception:
                    continue
                if len(key) == 32 and key not in seen:
                    seen.add(key)
                    rows.append((f"{encoding_name}-{decoder}@{match.start()}", key))
        if len(rows) >= limit:
            break
    return rows[:limit]


_MEMORY_DATA = b""
_MEMORY_IV = b""
_MEMORY_CIPHER = b""


def _init_key_scan(memory_data: bytes, iv: bytes, cipher: bytes) -> None:
    global _MEMORY_DATA, _MEMORY_IV, _MEMORY_CIPHER
    _MEMORY_DATA = memory_data
    _MEMORY_IV = iv
    _MEMORY_CIPHER = cipher


def _scan_key_range(task: tuple[int, int, int]) -> tuple[int, bytes] | None:
    start, end, alignment = task
    first_block = _MEMORY_CIPHER[:16]
    for position in range(start, min(end, len(_MEMORY_DATA) - 32), alignment):
        key = _MEMORY_DATA[position:position + 32]
        if key in (b"\x00" * 32, b"\xff" * 32):
            continue
        try:
            plain = AES.new(key, AES.MODE_CBC, _MEMORY_IV).decrypt(first_block)
        except Exception:
            continue
        if plain.startswith(b"<RSAKeyValue"):
            return position, key
    return None


def brute_force_setup_key(memory_data: bytes, iv: bytes, ciphertext: bytes, max_scan_bytes: int = 512 * 1024 * 1024) -> tuple[str, bytes] | None:
    if len(memory_data) < 32:
        return None
    scan_data = memory_data[:max_scan_bytes]
    candidates = []
    for alignment in (8, 4):
        ranges = []
        chunk = 4 * 1024 * 1024
        for start in range(0, len(scan_data) - 32, chunk):
            ranges.append((start, min(len(scan_data), start + chunk + 64), alignment))
        workers = min(8, os.cpu_count() or 1, len(ranges))
        try:
            if workers > 1 and hasattr(os, "fork"):
                with multiprocessing.Pool(workers, initializer=_init_key_scan, initargs=(scan_data, iv, ciphertext)) as pool:
                    for hit in pool.imap_unordered(_scan_key_range, ranges):
                        if hit:
                            pool.terminate()
                            position, key = hit
                            return f"raw-aligned{alignment}@{position}", key
            else:
                _init_key_scan(scan_data, iv, ciphertext)
                for task in ranges:
                    hit = _scan_key_range(task)
                    if hit:
                        position, key = hit
                        return f"raw-aligned{alignment}@{position}", key
        except Exception:
            continue
    return None


def extract_rsa_private_keys(memory_data: bytes, modulus: int, output_dir: Path, exponent: int = 65537) -> list[dict[str, Any]]:
    size_modulus = (modulus.bit_length() + 7) // 8
    size_prime = round(size_modulus / 2)
    pairs: set[tuple[int, int, str, int]] = set()
    for endianness in ("big", "little"):
        needle = modulus.to_bytes(size_modulus, endianness)
        cursor = 0
        while True:
            index = memory_data.find(needle, cursor)
            if index < 0:
                break
            after_modulus = index + size_modulus
            offsets = []
            if endianness == "big":
                offsets.append((after_modulus, after_modulus + size_prime))
            else:
                # Mirrors the Microsoft/.NET memory layout heuristic documented
                # by CovenantDecryptor; also try adjacent layouts seen in raw dumps.
                offsets.append((after_modulus + size_modulus + 128, after_modulus + size_modulus + 128 + size_prime + size_prime + size_modulus + 128))
                offsets.append((after_modulus, after_modulus + size_prime))
            for p_cursor, q_cursor in offsets:
                p = int.from_bytes(memory_data[p_cursor:p_cursor + size_prime], endianness)
                q = int.from_bytes(memory_data[q_cursor:q_cursor + size_prime], endianness)
                if p and q and p * q == modulus:
                    pairs.add((p, q, endianness, index))
            cursor = after_modulus
    rows = []
    key_dir = output_dir / "covenant_rsa_keys"
    for index, (p, q, endianness, offset) in enumerate(sorted(pairs), 1):
        phi = (p - 1) * (q - 1)
        try:
            d = pow(exponent, -1, phi)
            key = RSA.construct((p * q, exponent, d))
        except Exception:
            continue
        key_dir.mkdir(parents=True, exist_ok=True)
        key_path = key_dir / f"covenant_privkey{index}.pem"
        key_path.write_bytes(key.export_key())
        rows.append({"kind": "covenant_rsa_private_key", "key_file": str(key_path), "modulus_decimal": str(modulus), "memory_offset": offset, "endianness": endianness, "sha256": hashlib.sha256(key.export_key()).hexdigest()})
    return rows


def extract_memory_candidates(memory_path: Path, max_bytes: int = 512 * 1024 * 1024) -> tuple[bytes, list[tuple[str, bytes]]]:
    with memory_path.open("rb") as source:
        data = source.read(max_bytes + 1)
    return data, text_key_candidates(data)


def decode_task_output(plaintext: bytes) -> list[dict[str, Any]]:
    rows = []
    try:
        parsed = json.loads(plaintext.decode("utf-8", "replace"))
    except Exception:
        return rows
    output = parsed.get("output") if isinstance(parsed, dict) else None
    if not isinstance(output, str) or not output:
        return rows
    try:
        decoded = base64.b64decode(output, validate=True)
    except Exception:
        return rows
    rows.append({"kind": "covenant_task_output_base64", "decoded_bytes": len(decoded), "decoded_sha256": hashlib.sha256(decoded).hexdigest(), "preview": clean_preview(decoded), "payload": decoded})
    return rows


def write_handoff(output_dir: Path, rows: list[dict[str, Any]], stats: dict[str, Any]) -> None:
    payload = {"generated_at": time.time(), "stats": stats, "rows": rows[:500]}
    (output_dir / "covenant_analyst_handoff.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = [
        "# Covenant C2 analyst handoff",
        "",
        f"- Covenant messages: {stats.get('messages', 0)}",
        f"- Setup key recovered: {stats.get('setup_key_recovered', False)}",
        f"- RSA private keys: {stats.get('rsa_keys', 0)}",
        f"- Session key recovered: {stats.get('session_key_recovered', False)}",
        f"- Decrypted messages: {stats.get('decrypted_messages', 0)}",
        "",
        "Exported plaintext files are under `covenant_decrypted/`. JSON rows preserve endpoints, packet ranges, message type, IV/ciphertext hashes, validation state and plaintext SHA256 so analysis can continue manually.",
        "",
    ]
    for row in rows[:80]:
        if row.get("kind") == "covenant_message":
            lines.append(f"- type `{row.get('type')}` `{row.get('src')}:{row.get('sport')} -> {row.get('dst')}:{row.get('dport')}` packets `{row.get('packet_index_start')}..{row.get('packet_index_end')}`, encrypted `{row.get('encrypted_bytes')}` bytes, sha256 `{row.get('encoded_sha256', '')[:16]}`")
        elif row.get("kind") == "covenant_decrypted_message":
            lines.append(f"- decrypted type `{row.get('type')}` `{row.get('src')}:{row.get('sport')} -> {row.get('dst')}:{row.get('dport')}` plaintext `{row.get('plaintext_sha256', '')[:16]}` exported `{row.get('exported_file', '')}` preview `{str(row.get('plaintext_preview', ''))[:180]}`")
            if row.get("flag_candidates"):
                lines.append("  - flag candidates: " + ", ".join(f"`{item}`" for item in row.get("flag_candidates", [])[:5]))
    if not stats.get("session_key_recovered"):
        lines.extend(["", "Manual next step: recover the 32-byte SetupAESKey and RSA private key from the matching infected-process memory dump, then rerun this scan with those files in the same directory. The worker automatically tests ASCII/UTF-16 hex/base64 keys and aligned raw 32-byte key candidates."])
    (output_dir / "covenant_analyst_handoff.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def scan_covenant_root(root_path: Path, output_dir: Path) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    root_path = root_path.expanduser().resolve()
    pcaps = [path for path in sorted(root_path.rglob("*")) if path.is_file() and path.suffix.lower() in PCAP_EXTENSIONS]
    memory_files = [path for path in sorted(root_path.rglob("*")) if path.is_file() and (path.suffix.lower() in MEMORY_EXTENSIONS or "svchost" in path.name.lower() or "powershell" in path.name.lower())]
    messages: list[dict[str, Any]] = []
    for pcap in pcaps:
        messages.extend(extract_covenant_messages(pcap))
    rows: list[dict[str, Any]] = list(messages)
    stats: dict[str, Any] = {"pcaps": len(pcaps), "memory_files": len(memory_files), "messages": len(messages), "setup_key_recovered": False, "rsa_keys": 0, "session_key_recovered": False, "decrypted_messages": 0}
    if not messages:
        write_jsonl(output_dir / "covenant_messages.jsonl", [])
        write_handoff(output_dir, rows, stats)
        (output_dir / "summary.json").write_text(json.dumps({"status": "completed", **stats}, ensure_ascii=False, indent=2), encoding="utf-8")
        return stats

    stage0_request = next((row for row in messages if row.get("type") == 0 and row.get("transport_form") == "post_form"), None)
    stage0_response = next((row for row in messages if row.get("type") == 0 and row.get("transport_form") != "post_form"), None)
    setup_key = b""
    setup_key_source = ""
    setup_memory_path: Path | None = None
    setup_memory_data = b""
    if stage0_request:
        iv = base64.b64decode(stage0_request["iv"])
        ciphertext = base64.b64decode(stage0_request["encrypted_message"])
        for memory_path in memory_files:
            memory_data, candidates = extract_memory_candidates(memory_path)
            for source, candidate in candidates:
                try:
                    plain = aes_cbc_decrypt(ciphertext, candidate, iv)
                except Exception:
                    continue
                if key_candidate_score(plain):
                    setup_key = candidate
                    setup_key_source = f"{memory_path}:{source}"
                    break
            if not setup_key:
                hit = brute_force_setup_key(memory_data, iv, ciphertext)
                if hit:
                    source, setup_key = hit
                    setup_key_source = f"{memory_path}:{source}"
            if setup_key:
                setup_memory_path = memory_path
                setup_memory_data = memory_data
                break
    key_rows: list[dict[str, Any]] = []
    modulus = 0
    exponent = 65537
    public_xml = b""
    if setup_key and stage0_request:
        stats["setup_key_recovered"] = True
        try:
            public_xml = decrypt_covenant_message(stage0_request, setup_key)
        except Exception:
            public_xml = b""
        modulus_match = re.search(rb"<Modulus>(.*?)</Modulus>", public_xml, re.S)
        exponent_match = re.search(rb"<Exponent>(.*?)</Exponent>", public_xml, re.S)
        if modulus_match:
            try:
                modulus = int.from_bytes(base64.b64decode(modulus_match.group(1)), "big")
            except Exception:
                modulus = 0
        if exponent_match:
            try:
                exponent = int.from_bytes(base64.b64decode(exponent_match.group(1)), "big")
            except Exception:
                exponent = 65537
        key_rows.append({"kind": "covenant_setup_key", "status": "recovered", "source": setup_key_source, "key_sha256": hashlib.sha256(setup_key).hexdigest(), "key_hex": setup_key.hex(), "public_key_preview": clean_preview(public_xml, 500), "modulus_decimal": str(modulus) if modulus else "", "exponent": exponent})

    rsa_rows: list[dict[str, Any]] = []
    if modulus:
        for memory_path in memory_files:
            if setup_memory_path == memory_path and setup_memory_data:
                memory_data = setup_memory_data
            else:
                memory_data, _candidates = extract_memory_candidates(memory_path)
            rsa_rows.extend(extract_rsa_private_keys(memory_data, modulus, output_dir, exponent))
    stats["rsa_keys"] = len(rsa_rows)

    session_key = b""
    if setup_key and stage0_response and rsa_rows:
        try:
            encrypted_session = decrypt_covenant_message(stage0_response, setup_key)
            for key_row in rsa_rows:
                try:
                    private_key = RSA.import_key(Path(key_row["key_file"]).read_bytes())
                    candidate = PKCS1_OAEP.new(private_key).decrypt(encrypted_session)
                except Exception:
                    continue
                if len(candidate) in {16, 24, 32}:
                    session_key = candidate
                    key_row["session_key_recovered_with"] = True
                    break
        except Exception:
            pass
    if session_key:
        stats["session_key_recovered"] = True
        key_rows.append({"kind": "covenant_session_key", "status": "recovered", "key_sha256": hashlib.sha256(session_key).hexdigest(), "key_hex": session_key.hex()})

    decrypted_dir = output_dir / "covenant_decrypted"
    decrypted_rows: list[dict[str, Any]] = []
    output_payload_rows: list[dict[str, Any]] = []
    for message in messages:
        key = setup_key if int(message.get("type") or 0) == 0 else session_key
        if not key:
            continue
        try:
            plaintext = decrypt_covenant_message(message, key)
        except Exception:
            continue
        if not plaintext:
            continue
        stats["decrypted_messages"] += 1
        sha = hashlib.sha256(plaintext).hexdigest()
        decrypted_dir.mkdir(parents=True, exist_ok=True)
        filename = f"type{message.get('type')}_{int(message.get('packet_index_start') or 0)}_{sha[:12]}.bin"
        target = decrypted_dir / filename
        target.write_bytes(plaintext)
        flags = FLAG_RE.findall(plaintext.decode("utf-8", "ignore"))
        row = {key: value for key, value in message.items() if key not in {"encoded_base64", "encrypted_message", "iv", "hmac"}}
        row.update({"kind": "covenant_decrypted_message", "plaintext_sha256": sha, "plaintext_bytes": len(plaintext), "plaintext_preview": clean_preview(plaintext), "exported_file": str(target), "flag_candidates": flags[:10]})
        decrypted_rows.append(row)
        for decoded in decode_task_output(plaintext):
            out_payload = bytes(decoded.pop("payload"))
            out_sha = hashlib.sha256(out_payload).hexdigest()
            out_target = decrypted_dir / f"task_output_{out_sha[:12]}.bin"
            out_target.write_bytes(out_payload)
            out_flags = FLAG_RE.findall(out_payload.decode("utf-8", "ignore"))
            decoded.update({"source_plaintext_sha256": sha, "exported_file": str(out_target), "decoded_sha256": out_sha, "flag_candidates": out_flags[:10]})
            output_payload_rows.append(decoded)
            flags.extend(out_flags)
        if flags:
            row["flag_candidates"] = list(dict.fromkeys(flags))[:10]

    rows.extend(key_rows)
    rows.extend(rsa_rows)
    rows.extend(decrypted_rows)
    rows.extend(output_payload_rows)
    write_jsonl(output_dir / "covenant_messages.jsonl", rows)
    write_handoff(output_dir, rows, stats)
    summary = {"status": "completed", **stats, "analyst_handoff": "covenant_analyst_handoff.md"}
    (output_dir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    return summary


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: covenant_worker.py input_root output_dir", file=sys.stderr)
        return 2
    try:
        summary = scan_covenant_root(Path(sys.argv[1]), Path(sys.argv[2]))
        print(json.dumps(summary, ensure_ascii=False))
        return 0
    except Exception as exc:
        print(json.dumps({"status": "failed", "error": str(exc)[-1000:]}, ensure_ascii=False), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

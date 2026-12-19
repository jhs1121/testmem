from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sqlite3
import struct
from pathlib import Path

from Crypto.Cipher import AES
from evtx import PyEvtxParser


def evtx_computers(path: Path) -> list[str]:
    output = []
    try:
        parser = PyEvtxParser(str(path))
        for record in parser.records_json():
            try:
                data = json.loads(record.get("data") or "{}")
                system = (data.get("Event") or {}).get("System") or {}
                computer = str(system.get("Computer") or "").strip()
                if computer and computer not in output:
                    output.append(computer)
            except Exception:
                continue
    except Exception:
        pass
    return output


def mac_text(data: bytes) -> str:
    return ":".join(f"{byte:02x}" for byte in data)


def parse_pcap_frames(path: Path, max_frames: int = 200000) -> list[bytes]:
    data = path.read_bytes()
    frames = []
    if len(data) >= 24 and data[:4] in {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"}:
        endian = "<" if data[:4] in {b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"} else ">"
        offset = 24
        while offset + 16 <= len(data) and len(frames) < max_frames:
            try:
                _, _, caplen, _wirelen = struct.unpack_from(endian + "IIII", data, offset)
            except struct.error:
                break
            offset += 16
            if caplen > len(data) - offset:
                break
            frames.append(data[offset:offset + caplen])
            offset += caplen
        return frames
    if len(data) < 12 or data[:4] != b"\x0a\x0d\x0d\x0a":
        return frames
    endian = "<" if data[8:12] == b"\x4d\x3c\x2b\x1a" else ">"
    offset = 0
    while offset + 12 <= len(data) and len(frames) < max_frames:
        try:
            block_type, block_len = struct.unpack_from(endian + "II", data, offset)
        except struct.error:
            break
        if block_len < 12 or offset + block_len > len(data):
            break
        body = data[offset + 8:offset + block_len - 4]
        if block_type == 6 and len(body) >= 20:
            try:
                _interface, _ts_high, _ts_low, caplen, _wirelen = struct.unpack_from(endian + "IIIII", body, 0)
                packet = body[20:20 + caplen]
                if packet:
                    frames.append(packet)
            except struct.error:
                pass
        elif block_type == 3 and len(body) >= 4:
            packet_len = struct.unpack_from(endian + "I", body, 0)[0]
            packet = body[4:4 + min(packet_len, len(body) - 4)]
            if packet:
                frames.append(packet)
        offset += block_len
    return frames


def extract_c2_payloads(frames: list[bytes]) -> tuple[list[dict], list[str], list[str]]:
    payloads = []
    payload_macs = []
    all_macs = []
    for frame in frames:
        if len(frame) < 14:
            continue
        srcmac = mac_text(frame[6:12])
        dstmac = mac_text(frame[:6])
        for value in [srcmac, dstmac]:
            if value != "00:00:00:00:00:00" and value not in all_macs:
                all_macs.append(value)
        for match in __import__("re").finditer(rb"\{[^{}]{20,800}\}", frame):
            try:
                item = json.loads(match.group(0).decode("utf-8", "replace"))
            except Exception:
                continue
            if isinstance(item, dict) and "hash" in item and "nonce" in item:
                item = dict(item)
                item["srcmac"] = srcmac
                item["dstmac"] = dstmac
                payloads.append(item)
                if srcmac not in payload_macs:
                    payload_macs.append(srcmac)
    return payloads, payload_macs, all_macs


def aes_ctr_decrypt(ciphertext: bytes, key: bytes, nonce: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_CTR, nonce=b"", initial_value=int.from_bytes(nonce, "big"))
    return cipher.decrypt(ciphertext)


COMMON_PLAINTEXT_MAGICS = (b"%PDF-", b"PK\x03\x04", b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"SQLite format 3\x00", b"{", b"[")


def pkcs7_unpad(data: bytes) -> bytes | None:
    if not data or len(data) % 16:
        return None
    padding = data[-1]
    if padding < 1 or padding > 16 or len(data) < padding:
        return None
    if data[-padding:] != bytes([padding]) * padding:
        return None
    return data[:-padding]


def parse_lime_regions(data: bytes) -> list[dict]:
    regions = []
    offset = 0
    while offset + 32 <= len(data) and data[offset:offset + 4] == b"LiME":
        try:
            _magic, version, start, end, _reserved = struct.unpack_from("<IIQQQ", data, offset)
        except struct.error:
            break
        if end < start or start > 0x0000FFFFFFFFFFFF:
            break
        data_start = offset + 32
        data_end = data_start + (end - start + 1)
        if data_end > len(data):
            break
        regions.append({"file_offset_start": data_start, "file_offset_end": data_end - 1, "virtual_start": start, "virtual_end": end, "version": version, "bytes": end - start + 1})
        offset = data_end
    return regions


def lime_virtual_offset(regions: list[dict], file_offset: int) -> str:
    for region in regions:
        if int(region["file_offset_start"]) <= file_offset <= int(region["file_offset_end"]):
            return hex(int(region["virtual_start"]) + file_offset - int(region["file_offset_start"]))
    return ""


def memory_candidate_files(files: list[Path], encrypted_files: list[Path]) -> list[Path]:
    encrypted_paths = {path.resolve() for path in encrypted_files}
    extensions = {".raw", ".mem", ".lime", ".dmp", ".dump", ".avml", ".zst"}
    return [path for path in files if path.resolve() not in encrypted_paths and (path.suffix.lower() in extensions or path.name.lower().endswith((".lime.zst", ".raw.zst", ".mem.zst")))]


def load_memory_image(path: Path, output_dir: Path, max_bytes: int = 2 * 1024 * 1024 * 1024) -> tuple[bytes, str]:
    if path.name.lower().endswith(".zst"):
        if path.stat().st_size > max_bytes:
            return b"", "compressed input exceeds local recovery scan cap; decompress externally and rescan as raw memory"
        import subprocess
        completed = subprocess.run(["zstd", "-q", "-d", "-c", str(path)], capture_output=True, timeout=600)
        if completed.returncode != 0:
            return b"", "zstd decompression failed; decompress externally and rescan as raw memory"
        if len(completed.stdout) > max_bytes:
            spill = output_dir / f"{path.stem}.decompressed-memory.bin"
            spill.write_bytes(completed.stdout)
            return b"", f"decompressed memory is {len(completed.stdout)} bytes and exceeds the in-memory scan cap; preserved at {spill} for manual/external scanning"
        return completed.stdout, "zstd-decompressed"
    if path.stat().st_size > max_bytes:
        return b"", "memory image exceeds local recovery scan cap; carve process memory or scan externally, then place the smaller dump beside the locked file"
    return path.read_bytes(), "direct"


def plausible_locked_plaintext(data: bytes) -> tuple[bool, str]:
    if data.startswith(b"%PDF-"):
        return (b"%%EOF" in data[-2048:] or b"xref" in data or len(data) < 2048), "pdf"
    if data.startswith(b"PK\x03\x04"):
        return True, "zip"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return data.endswith(b"IEND\xaeB`\x82") or len(data) > 64, "png"
    if data.startswith(b"\xff\xd8\xff"):
        return len(data) > 64, "jpeg"
    if data.startswith(b"SQLite format 3\x00"):
        return len(data) >= 100, "sqlite"
    text = data[:4096].decode("utf-8", "ignore")
    if text.lstrip().startswith(("{", "[")):
        return True, "json-or-text"
    return False, "unknown"


def recover_memory_aes_keys(memory: bytes, ciphertext: bytes, memory_path: Path, encrypted_path: Path, output_dir: Path, radius: int = 8192, max_hits: int = 64) -> list[dict]:
    rows = []
    if len(ciphertext) < 48 or len(ciphertext) % 16:
        return [{"kind": "memory_locked_file_key_recovery", "encrypted_file": str(encrypted_path), "memory_file": str(memory_path), "decrypted": False, "error": "locked input is smaller than IV plus two AES blocks or is not AES-CBC block aligned", "manual_next_step": "Confirm the ransomware format. This recovery path expects IV-prefixed AES-CBC with PKCS7 padding, not a proven property of every .locked file."}]
    iv = ciphertext[:16]
    body = ciphertext[16:]
    first_block = body[:16]
    regions = parse_lime_regions(memory)
    hits = []
    cursor = 0
    while len(hits) < max_hits:
        hit = memory.find(iv, cursor)
        if hit < 0:
            break
        hits.append(hit)
        cursor = hit + 1
    if not hits:
        return [{"kind": "memory_locked_file_key_recovery", "encrypted_file": str(encrypted_path), "memory_file": str(memory_path), "decrypted": False, "iv_occurrences": 0, "lime_regions": len(regions), "manual_next_step": "The ciphertext IV was not found in this memory input. Verify the memory image belongs to the infected host/process and that the locked file uses an IV prefix; scan process memory or page cache externally if whole-memory capture is too large."}]
    tested = 0
    for hit in hits:
        start = max(0, hit - radius)
        end = min(len(memory), hit + len(iv) + radius)
        window = memory[start:end]
        for key_length in (32, 24, 16):
            if len(window) < key_length:
                continue
            for rel in range(0, len(window) - key_length + 1):
                candidate = window[rel:rel + key_length]
                if not candidate or len(set(candidate)) < 8:
                    continue
                tested += 1
                try:
                    probe = AES.new(candidate, AES.MODE_ECB).decrypt(first_block)
                except Exception:
                    continue
                first_plain = bytes(a ^ b for a, b in zip(probe, iv))
                if not any(first_plain.startswith(magic[: min(len(magic), 8)]) for magic in COMMON_PLAINTEXT_MAGICS):
                    continue
                try:
                    plaintext_padded = AES.new(candidate, AES.MODE_CBC, iv).decrypt(body)
                except Exception:
                    continue
                plaintext = pkcs7_unpad(plaintext_padded)
                if plaintext is None:
                    continue
                plausible, plaintext_type = plausible_locked_plaintext(plaintext)
                if not plausible:
                    continue
                file_offset = start + rel
                safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", encrypted_path.name)
                if safe.lower().endswith(".locked"):
                    safe = safe[:-7]
                export = output_dir / f"memory_recovered_{safe}"
                export.write_bytes(plaintext)
                rows.append({"kind": "memory_locked_file_key_recovery", "encrypted_file": str(encrypted_path), "memory_file": str(memory_path), "decrypted": True, "iv_occurrences": len(hits), "iv_hit_file_offset": hit, "key_file_offset": file_offset, "key_virtual_offset": lime_virtual_offset(regions, file_offset), "iv_hit_virtual_offset": lime_virtual_offset(regions, hit), "key_iv_distance_bytes": file_offset - hit, "key_length": key_length, "key_sha256": hashlib.sha256(candidate).hexdigest(), "key_fingerprint_sha256": hashlib.sha256(candidate).hexdigest()[:16], "key_candidates_tested": tested, "plaintext_type": plaintext_type, "plaintext_size": len(plaintext), "plaintext_sha256": hashlib.sha256(plaintext).hexdigest(), "plaintext_export": str(export), "pkcs7_valid": True, "lime_regions": len(regions), "manual_next_step": "AES-CBC key recovery used the ciphertext IV co-location and a known plaintext-structure oracle. Key bytes are not written to rows. Validate plaintext padding/magic/EOF, LiME region mapping, IV/key allocation context and malware source before treating the recovery as attribution."})
                return rows
    return [{"kind": "memory_locked_file_key_recovery", "encrypted_file": str(encrypted_path), "memory_file": str(memory_path), "decrypted": False, "iv_occurrences": len(hits), "key_candidates_tested": tested, "lime_regions": len(regions), "manual_next_step": "IV co-location windows did not yield a structurally valid AES-CBC plaintext. Expand the radius, acquire process memory closer to the encryption time, inspect malware source for key derivation/erasure, or scan raw memory externally with aeskeyfind-style key-schedule validation."}]


def scan_plaintext(path: Path) -> dict:
    data = path.read_bytes()
    row = {"plaintext_size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    if data.startswith(b"SQLite format 3\x00"):
        row["plaintext_type"] = "sqlite_database"
        flags = []
        try:
            conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
            tables = [item[0] for item in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
            row["tables"] = tables
            for table in tables[:20]:
                try:
                    for record in conn.execute(f'SELECT * FROM "{table}" LIMIT 1000'):
                        text = " ".join(str(value) for value in record)
                        if re.search(r"[A-Za-z][A-Za-z0-9_-]{1,30}\{[^\r\n}]{1,200}\}", text):
                            flags.append(text[:1000])
                except sqlite3.Error:
                    pass
            conn.close()
        except sqlite3.Error:
            pass
        row["database_text_hits"] = flags[:50]
    elif data.startswith(b"PK\x03\x04"):
        row["plaintext_type"] = "zip"
    elif data.startswith(b"{") or data.startswith(b"["):
        row["plaintext_type"] = "json"
    else:
        row["plaintext_type"] = "unknown"
    flags = re.findall(rb"[A-Za-z][A-Za-z0-9_-]{1,30}\{[^\r\n}]{1,200}\}", data)
    row["flags"] = [item.decode("utf-8", "replace") for item in flags[:50]]
    return row


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("target")
    parser.add_argument("output_dir")
    parser.add_argument("--max-files", type=int, default=100)
    args = parser.parse_args()
    target = Path(args.target)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    files = [target] if target.is_file() else sorted(path for path in target.rglob("*") if path.is_file())
    evtx_files = [path for path in files if path.suffix.lower() == ".evtx"]
    pcap_files = [path for path in files if path.suffix.lower() in {".pcap", ".pcapng", ".cap"}]
    encrypted_files = [path for path in files if path.name.lower().endswith((".enc", ".encrypted", ".locked"))]
    hostnames = []
    host_sources = {}
    for path in evtx_files[:20]:
        for computer in evtx_computers(path):
            if computer not in hostnames:
                hostnames.append(computer)
                host_sources[computer] = str(path)
    frames = []
    frame_sources = {}
    for path in pcap_files[:20]:
        current = parse_pcap_frames(path)
        frames.extend(current)
        for frame in current[:200000]:
            frame_sources[id(frame)] = str(path)
    payloads, payload_macs, all_macs = extract_c2_payloads(frames)
    candidate_macs = payload_macs or all_macs
    matches = []
    hostname_candidates = []
    for hostname in hostnames:
        for variant in [hostname, hostname.split(".", 1)[0], hostname.lower(), hostname.split(".", 1)[0].lower()]:
            if variant and variant not in hostname_candidates:
                hostname_candidates.append(variant)
    for hostname in hostname_candidates:
        for mac in candidate_macs:
            for normalized_mac in [mac, mac.upper(), mac.replace(":", "-"), mac.replace(":", "")]:
                key_material = f"{hostname}|{normalized_mac}"
                digest = hashlib.md5(key_material.encode()).hexdigest()
                for payload in payloads:
                    if str(payload.get("hash", "")).lower() == digest:
                        match = dict(payload)
                        match.update({"hostname": hostname, "mac": mac, "key_material_format": "hostname|mac", "normalized_mac": normalized_mac, "key_md5": digest, "key_sha256": hashlib.sha256(key_material.encode()).hexdigest()})
                        matches.append(match)
    # Exact DCSG/Cyberh4ts format uses lower-case colon MAC first; deduplicate equivalent matches.
    unique = []
    seen = set()
    for match in matches:
        key = (match.get("hostname"), match.get("mac"), match.get("nonce"))
        if key not in seen:
            seen.add(key)
            unique.append(match)
    matches = unique
    decrypt_rows = []
    for encrypted in encrypted_files[:args.max_files]:
        row = {"encrypted_file": str(encrypted), "size_bytes": encrypted.stat().st_size}
        ciphertext = encrypted.read_bytes()
        decrypted = False
        for match in matches[:20]:
            try:
                nonce = base64.b64decode(str(match.get("nonce", "")), validate=True)
                key = bytes.fromhex(str(match.get("key_sha256", "")))
                plaintext = aes_ctr_decrypt(ciphertext, key, nonce)
            except Exception:
                continue
            safe_name = encrypted.name
            if safe_name.lower().endswith(".enc"):
                safe_name = safe_name[:-4]
            output = output_dir / f"decrypted_{safe_name}"
            output.write_bytes(plaintext)
            scan = scan_plaintext(output)
            plausible = scan.get("plaintext_type") != "unknown" or scan.get("flags") or scan.get("database_text_hits")
            row.update({"matched_key": {k: match.get(k) for k in ["hostname", "mac", "hash", "nonce"]}, "output_path": str(output), "decryption_pattern": "sha256(hostname|mac)+AES-CTR(nonce as initial counter)", **scan, "plausible": bool(plausible)})
            decrypted = True
            break
        row["decrypted"] = decrypted
        decrypt_rows.append(row)
    memory_recovery_rows = []
    memory_files = memory_candidate_files(files, encrypted_files)
    for encrypted in encrypted_files[:args.max_files]:
        if any(row.get("encrypted_file") == str(encrypted) and row.get("decrypted") for row in decrypt_rows):
            continue
        ciphertext = encrypted.read_bytes()
        for memory_path in memory_files[:10]:
            memory, memory_status = load_memory_image(memory_path, output_dir)
            if memory:
                memory_recovery_rows.extend(recover_memory_aes_keys(memory, ciphertext, memory_path, encrypted, output_dir))
            else:
                memory_recovery_rows.append({"kind": "memory_locked_file_key_recovery", "encrypted_file": str(encrypted), "memory_file": str(memory_path), "decrypted": False, "error": memory_status, "manual_next_step": "Memory input could not be scanned locally. Use the preserved/decompressed image or process-memory carve manually; the required oracle is IV co-location plus structurally valid AES-CBC plaintext."})
            if any(row.get("decrypted") for row in memory_recovery_rows if row.get("encrypted_file") == str(encrypted)):
                break
    rows = []
    rows.append({"kind": "ransomware_summary", "target": str(target), "evtx_files": len(evtx_files), "pcap_files": len(pcap_files), "encrypted_files": len(encrypted_files), "memory_files": len(memory_files), "hostnames": hostnames, "host_sources": host_sources, "mac_candidates": candidate_macs, "all_macs": all_macs[:200], "c2_payloads": len(payloads), "key_matches": len(matches), "frames": len(frames)})
    rows.extend({"kind": "c2_key_payload", **payload} for payload in payloads)
    rows.extend({"kind": "derived_key_match", **match} for match in matches)
    rows.extend({"kind": "encrypted_file_decrypt", **row} for row in decrypt_rows)
    rows.extend(memory_recovery_rows)
    print(json.dumps({"ok": True, "rows": rows, "summary": rows[0]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

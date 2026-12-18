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
    encrypted_files = [path for path in files if path.name.lower().endswith((".enc", ".encrypted"))]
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
    rows = []
    rows.append({"kind": "ransomware_summary", "target": str(target), "evtx_files": len(evtx_files), "pcap_files": len(pcap_files), "encrypted_files": len(encrypted_files), "hostnames": hostnames, "host_sources": host_sources, "mac_candidates": candidate_macs, "all_macs": all_macs[:200], "c2_payloads": len(payloads), "key_matches": len(matches), "frames": len(frames)})
    rows.extend({"kind": "c2_key_payload", **payload} for payload in payloads)
    rows.extend({"kind": "derived_key_match", **match} for match in matches)
    rows.extend({"kind": "encrypted_file_decrypt", **row} for row in decrypt_rows)
    print(json.dumps({"ok": True, "rows": rows, "summary": rows[0]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

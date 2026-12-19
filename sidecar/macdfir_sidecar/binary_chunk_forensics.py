from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

MAX_CHUNK_BYTES = 4 * 1024 * 1024
COMMON_FLAG_CRIBS = [b"CIPHERNEX{", b"flag{", b"FLAG{", b"ctf{", b"CTF{", b"http://", b"https://", b"password", b"token"]


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    return sum(1 for byte in data if byte in b"\r\n\t" or 32 <= byte < 127) / len(data)


def preview(data: bytes, limit: int = 1000) -> str:
    return data[:limit].decode("utf-8", "replace")


def parse_binary_chunks(payload: bytes) -> tuple[list[dict[str, Any]], int]:
    """Parse repeated big-endian sequence/length application chunks.

    This is deliberately conservative: a chunk must be internally consistent and
    parsing must consume at least 80% of the segment. TCP segmentation is not a
    protocol boundary, so callers receive exact coverage/trailing-byte metadata.
    """
    chunks: list[dict[str, Any]] = []
    pos = 0
    while pos + 8 <= len(payload) and len(chunks) < 10000:
        sequence = int.from_bytes(payload[pos:pos + 4], "big")
        length = int.from_bytes(payload[pos + 4:pos + 8], "big")
        if sequence > 10_000_000 or length < 1 or length > MAX_CHUNK_BYTES or pos + 8 + length > len(payload):
            break
        body = payload[pos + 8:pos + 8 + length]
        chunks.append({"sequence": sequence, "length": length, "payload_offset": pos, "data": body, "sha256": hashlib.sha256(body).hexdigest()})
        pos += 8 + length
    trailing = len(payload) - pos
    if chunks and (trailing == 0 or pos / max(len(payload), 1) >= 0.8):
        return chunks, trailing
    return [], len(payload)


def xor_with_residue_key(data: bytes, key_by_residue: dict[int, int], key_length: int) -> bytes | None:
    if len(key_by_residue) < key_length:
        return None
    return bytes(byte ^ key_by_residue[index % key_length] for index, byte in enumerate(data))


def crib_drag_repeating_xor(data: bytes, max_key_length: int = 24) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    seen: set[tuple[int, int, bytes]] = set()
    for crib in COMMON_FLAG_CRIBS:
        if len(data) < len(crib):
            continue
        for position in range(0, min(len(data) - len(crib) + 1, 20000)):
            for key_length in range(2, max_key_length + 1):
                key_by_residue: dict[int, int] = {}
                consistent = True
                for offset, plain_byte in enumerate(crib):
                    absolute = position + offset
                    residue = absolute % key_length
                    key_byte = data[absolute] ^ plain_byte
                    if residue in key_by_residue and key_by_residue[residue] != key_byte:
                        consistent = False
                        break
                    key_by_residue[residue] = key_byte
                if not consistent or len(key_by_residue) < key_length:
                    continue
                plaintext = xor_with_residue_key(data, key_by_residue, key_length)
                if plaintext is None:
                    continue
                ratio = printable_ratio(plaintext[:4096])
                if ratio < 0.78 or crib.lower() not in plaintext.lower():
                    continue
                key_bytes = bytes(key_by_residue[index] for index in range(key_length))
                dedupe = (position, key_length, key_bytes)
                if dedupe in seen:
                    continue
                seen.add(dedupe)
                results.append({
                    "method": "crib-drag-repeating-xor",
                    "crib": crib.decode("ascii", "replace"),
                    "crib_offset": position,
                    "key_length": key_length,
                    "key_hex": key_bytes.hex(),
                    "plaintext": plaintext,
                    "printable_ratio": round(ratio, 4),
                })
                if len(results) >= 20:
                    return results
    return results


def supplied_xor_keys() -> list[tuple[str, bytes]]:
    keys: list[tuple[str, bytes]] = []
    for line in os.environ.get("MACDFIR_NETWORK_XOR_KEY_CANDIDATES", "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            raw = bytes.fromhex(line.removeprefix("0x"))
            if 1 <= len(raw) <= 256:
                keys.append(("hex:" + line, raw))
                continue
        except ValueError:
            pass
        encoded = line.encode("utf-8")
        if 1 <= len(encoded) <= 256:
            keys.append(("text:" + line, encoded))
    return keys


def analyze_binary_chunk_events(events: list[dict[str, Any]], output_dir: Path | None = None) -> list[dict[str, Any]]:
    groups: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
    for event in events:
        payload = event.get("payload") or b""
        chunks, trailing = parse_binary_chunks(payload)
        if not chunks:
            continue
        key = (event.get("src"), event.get("sport"), event.get("dst"), event.get("dport"))
        for chunk in chunks:
            row = dict(chunk)
            row.update({"timestamp": event.get("timestamp", ""), "packet_index": event.get("packet_index"), "segment_trailing_bytes": trailing})
            groups.setdefault(key, []).append(row)
    rows: list[dict[str, Any]] = []
    for (src, sport, dst, dport), chunks in sorted(groups.items(), key=lambda item: tuple(str(x) for x in item[0])):
        if len(chunks) < 2:
            continue
        by_sequence: dict[int, dict[str, Any]] = {}
        conflicts = []
        for chunk in chunks:
            old = by_sequence.get(chunk["sequence"])
            if old and old["sha256"] != chunk["sha256"]:
                conflicts.append(chunk["sequence"])
            else:
                by_sequence[chunk["sequence"]] = chunk
        ordered = [by_sequence[seq] for seq in sorted(by_sequence)]
        present = sorted(by_sequence)
        missing = [seq for seq in range(present[0], present[-1] + 1) if seq not in by_sequence]
        blob = b"".join(chunk["data"] for chunk in ordered)
        first_seen = min((str(chunk.get("timestamp") or "") for chunk in ordered), default="")
        packet_indexes = [chunk.get("packet_index") for chunk in ordered if chunk.get("packet_index") is not None]
        decryptions = []
        for label, key in supplied_xor_keys():
            plaintext = bytes(byte ^ key[index % len(key)] for index, byte in enumerate(blob))
            ratio = printable_ratio(plaintext[:4096])
            if ratio >= 0.72:
                decryptions.append({"method": "supplied-repeating-xor-key", "key_label": label, "key_sha256": hashlib.sha256(key).hexdigest(), "key_length": len(key), "plaintext": plaintext, "printable_ratio": round(ratio, 4)})
        decryptions.extend(crib_drag_repeating_xor(blob))
        exports: list[dict[str, Any]] = []
        if output_dir is not None:
            root = output_dir / "binary_chunk_reassembly"
            root.mkdir(parents=True, exist_ok=True)
            base = re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{src}_{sport}-{dst}_{dport}")[:100]
            blob_path = root / f"{base}.ordered-ciphertext.bin"
            manifest_path = root / f"{base}.chunks.json"
            try:
                blob_path.write_bytes(blob)
                manifest_path.write_text(json.dumps({"endpoints": {"src": src, "sport": sport, "dst": dst, "dport": dport}, "chunks": [{key: value for key, value in chunk.items() if key != "data"} for chunk in ordered], "missing_sequences": missing}, ensure_ascii=False, indent=2), encoding="utf-8")
                exports.extend([
                    {"path": str(blob_path), "kind": "ordered-concatenated-chunk-bodies", "sha256": hashlib.sha256(blob).hexdigest(), "size_bytes": len(blob)},
                    {"path": str(manifest_path), "kind": "chunk-manifest", "sha256": hashlib.sha256(manifest_path.read_bytes()).hexdigest(), "size_bytes": manifest_path.stat().st_size},
                ])
            except OSError:
                pass
            for index, result in enumerate(decryptions[:10], 1):
                plaintext_path = root / f"{base}.xor-decoded-{index:02d}.bin"
                try:
                    plaintext_path.write_bytes(result["plaintext"])
                    result["export_path"] = str(plaintext_path)
                    exports.append({"path": str(plaintext_path), "kind": "xor-decoded-candidate", "sha256": hashlib.sha256(result["plaintext"]).hexdigest(), "size_bytes": len(result["plaintext"]), "method": result["method"]})
                except OSError:
                    pass
        decode_rows = []
        best_text = ""
        best_key = ""
        for result in decryptions[:20]:
            text = preview(result["plaintext"], 2400)
            decode_rows.append({key: value for key, value in result.items() if key != "plaintext"} | {"size_bytes": len(result["plaintext"]), "sha256": hashlib.sha256(result["plaintext"]).hexdigest(), "preview": text})
            if re.search(r"[A-Za-z0-9_]+\{[^\r\n}]{3,200}\}", text) and not best_text:
                best_text = text
                best_key = str(result.get("key_hex") or result.get("key_label") or "")
            elif not best_text and len(text) > len(best_text):
                best_text = text
        rows.append({
            "kind": "binary_chunk_reassembly",
            "type": "binary_chunk_reassembly",
            "severity": "high" if decryptions else "medium",
            "timestamp": first_seen,
            "src": src,
            "sport": sport,
            "dst": dst,
            "dport": dport,
            "chunk_count": len(ordered),
            "sequence_start": present[0],
            "sequence_end": present[-1],
            "missing_sequences": missing[:500],
            "duplicate_conflict_sequences": sorted(set(conflicts)),
            "ordered_bytes": len(blob),
            "ordered_sha256": hashlib.sha256(blob).hexdigest(),
            "packet_index_start": min(packet_indexes, default=""),
            "packet_index_end": max(packet_indexes, default=""),
            "packet_indexes": packet_indexes[:1000],
            "chunks": [{key: value for key, value in chunk.items() if key != "data"} for chunk in ordered[:1000]],
            "xor_decode_candidates": decode_rows,
            "best_decoded_preview": best_text[:1600],
            "xor_key_candidate": best_key,
            "exports": exports,
            "manual_next_step": "Big-endian sequence/length chunks are reordered and exported separately from semantic decoding. TCP segmentation is not a protocol boundary, so validate packet indexes, missing sequences and chunk manifest before trusting concatenation. XOR plaintext candidates are cryptanalytic leads; verify key provenance and plaintext structure manually.",
        })
    return rows

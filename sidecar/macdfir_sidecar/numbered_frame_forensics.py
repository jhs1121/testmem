from __future__ import annotations

import base64
import binascii
import hashlib
import re
from pathlib import Path
from typing import Any

FRAME_RE = re.compile(rb"\b(FRAME|CHUNK|SEQ|PKT)[:#-](\d{1,6})[:#-]([A-Za-z0-9+/=_-]{2,4096})")


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    good = sum(1 for byte in data if byte in b"\r\n\t" or 32 <= byte < 127)
    return good / len(data)


def clean_preview(data: bytes, limit: int = 1000) -> str:
    return data[:limit].decode("utf-8", "replace")


def b64decode_loose(value: bytes) -> bytes | None:
    compact = re.sub(rb"\s+", b"", value)
    if not compact or len(compact) > 8 * 1024 * 1024 or re.search(rb"[^A-Za-z0-9+/=_-]", compact):
        return None
    # URL-safe alphabets are common in challenge wrappers. Padding is inferred.
    altchars = b"-_" if b"-" in compact or b"_" in compact else None
    padded = compact + b"=" * ((4 - len(compact) % 4) % 4)
    try:
        return base64.b64decode(padded, altchars=altchars, validate=True)
    except (binascii.Error, ValueError):
        return None


def analyze_numbered_frame_events(events: list[dict[str, Any]], output_dir: Path | None = None) -> list[dict[str, Any]]:
    groups: dict[tuple[Any, ...], dict[str, Any]] = {}
    for event in events:
        payload = event.get("payload") or b""
        matches = list(FRAME_RE.finditer(payload))
        if not matches:
            continue
        key = (event.get("src"), event.get("sport"), event.get("dst"), event.get("dport"))
        group = groups.setdefault(key, {"fragments": {}, "events": []})
        group["events"].append(event)
        for match in matches:
            marker = match.group(1).decode("ascii")
            sequence = int(match.group(2))
            encoded = match.group(3)
            prior = group["fragments"].get(sequence)
            fragment = {
                "marker": marker,
                "sequence": sequence,
                "encoded": encoded,
                "encoded_sha256": hashlib.sha256(encoded).hexdigest(),
                "packet_index": event.get("packet_index"),
                "timestamp": event.get("timestamp", ""),
                "payload_offset": match.start(3),
            }
            if prior and prior["encoded"] != encoded:
                fragment["duplicate_conflict"] = True
                group.setdefault("duplicate_conflicts", []).append(sequence)
            else:
                group["fragments"][sequence] = fragment

    rows: list[dict[str, Any]] = []
    for (src, sport, dst, dport), group in sorted(groups.items(), key=lambda item: tuple(str(x) for x in item[0])):
        fragments = [group["fragments"][seq] for seq in sorted(group["fragments"])]
        if len(fragments) < 2:
            continue
        first_seen = min((str(item.get("timestamp") or "") for item in fragments), default="")
        packet_indexes = [item.get("packet_index") for item in fragments if item.get("packet_index") is not None]
        markers = sorted({item["marker"] for item in fragments})
        missing = []
        if fragments:
            present = {item["sequence"] for item in fragments}
            missing = [seq for seq in range(min(present), max(present) + 1) if seq not in present]
        candidates: list[dict[str, Any]] = []
        for fragment in fragments:
            decoded = b64decode_loose(fragment["encoded"])
            if decoded is not None and (printable_ratio(decoded) >= 0.75 or len(decoded) >= 16):
                candidates.append({
                    "kind": "single-fragment-base64",
                    "sequence_start": fragment["sequence"],
                    "sequence_end": fragment["sequence"],
                    "plaintext": decoded,
                    "printable_ratio": round(printable_ratio(decoded), 4),
                })
        # CTF and telemetry channels often split one continuous encoded blob over
        # numbered datagrams. Test cumulative prefixes rather than assuming the
        # highest frame belongs to the same logical object; later frames can be
        # independent messages using the same transport wrapper.
        for end_index in range(1, len(fragments) + 1):
            joined = b"".join(item["encoded"] for item in fragments[:end_index])
            decoded = b64decode_loose(joined)
            if decoded is None:
                continue
            ratio = printable_ratio(decoded)
            interesting = ratio >= 0.8 or b"{" in decoded or decoded.startswith((b"PK\x03\x04", b"MZ", b"%PDF", b"\x89PNG", b"\x7fELF"))
            if interesting:
                candidates.append({
                    "kind": "ordered-prefix-base64",
                    "sequence_start": fragments[0]["sequence"],
                    "sequence_end": fragments[end_index - 1]["sequence"],
                    "plaintext": decoded,
                    "printable_ratio": round(ratio, 4),
                })
        # Deduplicate semantic repeats while retaining the smallest useful frame range.
        deduped: list[dict[str, Any]] = []
        seen = set()
        for candidate in sorted(candidates, key=lambda row: (row["kind"] != "ordered-prefix-base64", -(row["sequence_end"] - row["sequence_start"]), len(row["plaintext"]))):
            digest = hashlib.sha256(candidate["plaintext"]).hexdigest()
            key = (digest, candidate["kind"])
            if key in seen:
                continue
            seen.add(key)
            deduped.append(candidate)
        exports: list[dict[str, Any]] = []
        if output_dir is not None:
            export_root = output_dir / "numbered_frame_reassembly"
            export_root.mkdir(parents=True, exist_ok=True)
            base = re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{src}_{sport}-{dst}_{dport}")[:100]
            ordered_path = export_root / f"{base}.ordered-fragments.txt"
            try:
                ordered_path.write_bytes(b"\n".join(item["encoded"] for item in fragments) + b"\n")
                exports.append({"path": str(ordered_path), "kind": "ordered-encoded-fragments", "sha256": hashlib.sha256(ordered_path.read_bytes()).hexdigest()})
            except OSError:
                pass
            for number, candidate in enumerate(deduped[:20], 1):
                if not candidate["plaintext"]:
                    continue
                suffix = f"{candidate['sequence_start']}-{candidate['sequence_end']}-{candidate['kind']}"
                candidate_path = export_root / f"{base}.{number:02d}.{suffix}.bin"
                try:
                    candidate_path.write_bytes(candidate["plaintext"])
                    exports.append({"path": str(candidate_path), "kind": candidate["kind"], "sequence_start": candidate["sequence_start"], "sequence_end": candidate["sequence_end"], "sha256": hashlib.sha256(candidate["plaintext"]).hexdigest(), "size_bytes": len(candidate["plaintext"])})
                except OSError:
                    pass
        candidate_rows = []
        for candidate in deduped[:20]:
            plaintext = candidate["plaintext"]
            candidate_rows.append({
                "kind": candidate["kind"],
                "sequence_start": candidate["sequence_start"],
                "sequence_end": candidate["sequence_end"],
                "size_bytes": len(plaintext),
                "sha256": hashlib.sha256(plaintext).hexdigest(),
                "printable_ratio": candidate["printable_ratio"],
                "preview": clean_preview(plaintext, 1200),
            })
        best = ""
        for candidate in deduped:
            text = clean_preview(candidate["plaintext"], 5000)
            if re.search(r"[A-Za-z0-9_]+\{[^\r\n}]{3,200}\}", text):
                best = text
                break
        if not best and deduped:
            best = max((clean_preview(item["plaintext"], 5000) for item in deduped), key=len, default="")
        rows.append({
            "kind": "numbered_frame_reassembly",
            "type": "numbered_frame_reassembly",
            "severity": "high" if re.search(r"[A-Za-z0-9_]+\{[^\r\n}]{3,200}\}", best) else "medium",
            "timestamp": first_seen,
            "src": src,
            "sport": sport,
            "dst": dst,
            "dport": dport,
            "markers": markers,
            "fragment_count": len(fragments),
            "sequence_start": min(item["sequence"] for item in fragments),
            "sequence_end": max(item["sequence"] for item in fragments),
            "missing_sequences": missing[:200],
            "duplicate_conflict_sequences": sorted(set(group.get("duplicate_conflicts", []))),
            "packet_index_start": min(packet_indexes, default=""),
            "packet_index_end": max(packet_indexes, default=""),
            "packet_indexes": packet_indexes[:500],
            "fragments": [{key: (value.decode("ascii", "replace") if key == "encoded" and len(value) <= 200 else value.hex() if key == "encoded" else value) for key, value in item.items() if key != "encoded" or len(item["encoded"]) <= 4096} for item in fragments[:500]],
            "decoded_candidates": candidate_rows,
            "best_decoded_preview": clean_preview(best.encode("utf-8", "replace") if isinstance(best, str) else best, 1600),
            "answer_candidate": best.strip() if re.search(r"[A-Za-z0-9_]+\{[^\r\n}]{3,200}\}", best) and len(best.strip()) < 1000 else "",
            "exports": exports,
            "manual_next_step": "Numbered datagram fragments are ordered numerically and every cumulative prefix is separately decoded rather than assuming all frames are one object. Review missing/duplicate sequences and exported ordered fragments/decoded candidates; a wrapper sequence number is transport ordering evidence, not proof that every frame belongs to the same logical message.",
        })
    return rows

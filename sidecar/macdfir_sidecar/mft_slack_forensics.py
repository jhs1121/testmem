from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any
def decode_binary_token_variants(bits: str) -> list[dict[str, Any]]:
    variants: list[dict[str, Any]] = []
    for shift in range(8):
        usable = len(bits) - shift
        usable -= usable % 8
        if usable < 8:
            continue
        try:
            raw = bytes(int(bits[shift + index:shift + index + 8], 2) for index in range(0, usable, 8))
        except ValueError:
            continue
        printable = sum(byte in b"\t\n\r" or 32 <= byte < 127 for byte in raw)
        ratio = printable / max(1, len(raw))
        text = raw.decode("utf-8", "replace")
        urls = re.findall(r"https?://[^\s\"'<>]+", text)
        flags = re.findall(r"[A-Za-z0-9_]{2,32}\{[^\r\n}]{3,160}\}", text)
        reconstructed_urls = []
        for fragment in re.findall(r"(?:^|[^A-Za-z])t?tps://[^\s\"'<>]+", text):
            suffix = fragment.lstrip("t")
            if fragment.startswith("ttps"):
                reconstructed_urls.append("h" + fragment)
            elif fragment.startswith("tps"):
                reconstructed_urls.append("ht" + fragment)
        if ratio >= 0.75 or urls or flags:
            variants.append({"bit_shift": shift, "decoded_text": text[:1000], "printable_ratio": round(ratio, 4), "urls": urls, "reconstructed_url_candidates": sorted(set(reconstructed_urls)), "flag_candidates": flags})
    return variants


def parse_mft_slack_file(path: Path, output_dir: Path, max_records: int = 200000, max_interesting: int = 1000) -> tuple[list[dict[str, Any]], str]:
    """Extract resident-attribute/MFT-record slack as manual-continuation evidence.

    NTFS records are fixed-size. When a resident attribute shrinks or a record is
    reused, stale bytes can remain after the 0xffffffff attribute terminator.
    Those bytes are outside logical file content but inside the $MFT and are a
    classic anti-forensics hiding place.
    """
    try:
        data = path.read_bytes()
    except OSError as exc:
        return [], str(exc)[:300]
    rows: list[dict[str, Any]] = []
    export_dir = output_dir / "mft_record_slack"
    interesting = 0
    error = ""
    try:
        total_records = min(len(data) // 1024, max_records)
        for record_number in range(total_records):
            record = data[record_number * 1024:(record_number + 1) * 1024]
            if len(record) < 1024 or not record.startswith(b"FILE"):
                continue
            first_attribute = int.from_bytes(record[0x14:0x16], "little")
            if not 0x20 <= first_attribute < 1000:
                continue
            offset = first_attribute
            end_offset = 0
            file_name = ""
            resident_ranges = []
            seen_attributes = 0
            while 0 <= offset <= 1016 and seen_attributes < 64:
                attribute_type = int.from_bytes(record[offset:offset + 4], "little")
                attribute_length = int.from_bytes(record[offset + 4:offset + 8], "little")
                if attribute_type == 0xFFFFFFFF:
                    end_offset = offset
                    break
                if attribute_length < 24 or offset + attribute_length > 1024:
                    break
                nonresident = record[offset + 8]
                if not nonresident:
                    content_length = int.from_bytes(record[offset + 16:offset + 20], "little")
                    content_offset = int.from_bytes(record[offset + 20:offset + 22], "little")
                    content_start = offset + content_offset
                    content_end = min(1024, content_start + content_length)
                    resident_ranges.append((attribute_type, content_start, content_end, offset + attribute_length))
                    if attribute_type == 0x30 and content_end > content_start:
                        try:
                            content = record[content_start:content_end]
                            file_name = content[66:66 + content[64] * 2].decode("utf-16le", "replace") if len(content) >= 66 else ""
                        except Exception:
                            pass
                offset += attribute_length
                seen_attributes += 1
            if not end_offset or end_offset + 4 >= 1024:
                continue
            slack_start = end_offset + 4
            slack = record[slack_start:]
            nonzero = sum(1 for byte in slack if byte)
            if nonzero < 4:
                continue
            ascii_strings = [match.group().decode("cp1252", "replace") for match in re.finditer(rb"[\x20-\x7e]{4,200}", slack)]
            utf16_strings = []
            for match in re.finditer(rb"(?:[\x20-\x7e]\x00){4,100}", slack):
                try:
                    utf16_strings.append(match.group().decode("utf-16le", "replace"))
                except Exception:
                    pass
            bit_runs = [match.group().decode("ascii", "replace") for match in re.finditer(rb"[01]{16,1000}", slack)]
            bit_decodings = []
            for bits in bit_runs[:12]:
                variants = decode_binary_token_variants(bits)
                if variants:
                    bit_decodings.append({"bits_preview": bits[:240], "bit_length": len(bits), "variants": variants[:4]})
            concatenated_bits = "".join(bit_runs)
            concatenated_variants = decode_binary_token_variants(concatenated_bits) if len(concatenated_bits) >= 24 else []
            meaningful = ascii_strings or utf16_strings or bit_decodings or concatenated_variants
            if not meaningful:
                continue
            digest = hashlib.sha256(slack).hexdigest()
            export_dir.mkdir(exist_ok=True)
            export_path = export_dir / f"mft_record_{record_number}_slack.bin"
            if not export_path.exists():
                export_path.write_bytes(slack)
            row = {
                "kind": "ntfs_mft_record_slack",
                "source_file": str(path),
                "record_number": record_number,
                "file_name": file_name,
                "mft_record_offset": record_number * 1024,
                "attribute_end_offset": end_offset,
                "slack_record_offset": slack_start,
                "slack_size_bytes": len(slack),
                "slack_nonzero_bytes": nonzero,
                "slack_sha256": digest,
                "exported_path": str(export_path),
                "ascii_strings": ascii_strings[:30],
                "utf16le_strings": utf16_strings[:20],
                "binary_decodings": bit_decodings,
                "concatenated_binary_decodings": concatenated_variants[:4],
                "manual_next_step": "MFT slack bytes are outside logical file content and may be stale metadata or deliberately hidden data. Inspect the exported raw slack in hex, correlate record number/file name with normal MFT rows, and validate bit alignment/fragmentation manually before treating decoded text as evidence.",
            }
            rows.append(row)
            interesting += 1
            if interesting >= max_interesting:
                break
    except Exception as exc:
        error = str(exc)[:500]
    return rows, error


def mft_slack_highlights(rows: list[dict[str, Any]]) -> dict[str, list[str]]:
    urls: list[str] = []
    flags: list[str] = []
    decoded: list[str] = []
    for row in rows:
        variants = []
        variants.extend(row.get("concatenated_binary_decodings") or [])
        for item in row.get("binary_decodings") or []:
            variants.extend(item.get("variants") or [])
        for variant in variants:
            for value in variant.get("urls") or []:
                if value not in urls:
                    urls.append(value)
            for value in variant.get("reconstructed_url_candidates") or []:
                if value not in urls:
                    urls.append(value)
            for value in variant.get("flag_candidates") or []:
                if value not in flags:
                    flags.append(value)
            text = str(variant.get("decoded_text") or "")
            if text and text not in decoded:
                decoded.append(text)
    return {"urls": urls, "flags": flags, "decoded_texts": decoded}


def write_mft_slack_handoff(output_dir: Path, rows: list[dict[str, Any]]) -> dict[str, Any]:
    if not rows:
        return {"generated": False, "rows": 0}
    highlights = mft_slack_highlights(rows)
    summary = {
        "kind": "ntfs_mft_slack_handoff",
        "generated": True,
        "rows": len(rows),
        "records": sorted({int(row.get("record_number") or 0) for row in rows})[:200],
        "urls": highlights["urls"],
        "flag_candidates": highlights["flags"],
        "manual_next_step": "Review exported per-record slack .bin files in hex. Normal UTF-16 filename remnants are stale metadata, while printable binary/URL/flag decodes are high-priority hidden-content leads; bit fragmentation and alignment must be validated manually.",
    }
    (output_dir / "windows_mft_slack_handoff.jsonl").write_text(json.dumps(summary, ensure_ascii=False) + "\n", encoding="utf-8")
    lines = [
        "# NTFS MFT Slack Analyst Handoff",
        "",
        f"- records with nonzero slack: {len(rows)}",
        f"- reconstructed URL leads: {len(highlights['urls'])}",
        f"- flag-shaped leads: {len(highlights['flags'])}",
        "",
        "MFT slack bytes are outside logical file content. They may be stale filename/attribute remnants or deliberately hidden data; offsets below are relative both to the source `$MFT` file and inside each 1024-byte record.",
        "",
        "| record | file | MFT offset | slack offset | export | leads |",
        "|---:|---|---:|---:|---|---|",
    ]
    for row in rows[:300]:
        leads = []
        leads.extend(str(value)[:160] for value in (row.get("ascii_strings") or [])[:2])
        for variant in row.get("concatenated_binary_decodings") or []:
            leads.extend(variant.get("reconstructed_url_candidates") or [])
            if variant.get("decoded_text") and len(str(variant.get("decoded_text"))) < 200:
                leads.append(str(variant.get("decoded_text")))
        lead_text = "<br>".join(value.replace("|", "\|") for value in leads[:5])
        lines.append(f"| {row.get('record_number')} | `{row.get('file_name') or ''}` | {row.get('mft_record_offset')} | {row.get('slack_record_offset')} | `{row.get('exported_path')}` | {lead_text} |")
    lines.extend(["", "Do not treat a bit-aligned decode as proven plaintext until fragmentation/overwritten bits are reconciled with the raw slack export and the surrounding NTFS attribute metadata."])
    (output_dir / "windows_mft_slack_handoff.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return summary

"""Offline SNOW whitespace steganography extraction (unencrypted streams)."""
import hashlib
import re
from pathlib import Path
from typing import Any

HUFFMAN_CODES = ['010011101110011001000', '010011101110011001001', '010011101110011001010', '010011101110011001011', '010011101110011001100', '010011101110011001101', '010011101110011001110', '010011101110011001111', '101100010101', '0100100', '101101', '010011101110011010000', '0100111011100111', '010011101110011010001', '010011101110011010010', '010011101110011010011', '010011101110011010100', '010011101110011010101', '010011101110011010110', '010011101110011010111', '010011101110011011000', '010011101110011011001', '010011101110011011010', '010011101110011011011', '010011101110011011100', '010011101110011011101', '010011101110011011110', '010011101110001', '010011101110011011111', '01001110111000000000', '01001110111000000001', '01001110111000000010', '111', '0100101000', '101100100', '10111111111', '101111010010', '1011000101000', '0010100010101', '00101011', '101111110', '00100011', '010010101', '101111010011', '1010110', '10111110', '101000', '101111001', '0010000', '01001011', '101100101', '001010101', '001010011', '1011110111', '1011001100', '0100101001', '1010011001', '001010000', '101111000', '10111111110', '01001110110', '10100101010', '10111101000', '1010010100', '0010100011', '01001111', '1011110110', '101100011', '101001101', '00100010', '001010010', '1011000000', '1011001101', '0111000', '10110000011', '10110001011', '001010100', '101100111', '101001011', '101100001', '010011100', '1010011110001', '101001110', '10100100', '10101110', '1011110101', '10100111101', '1011000100', '10110000010', '0100111010', '010011101111', '101001111001', '001010001011', '101001010111', '1011000101001', '10111111100', '00101000100', '0101', '001001', '110110', '01000', '1100', '101010', '011101', '10001', '0011', '1010011111', '0100110', '01111', '101110', '0001', '0110', '100001', '10111111101', '11010', '0000', '1001', '110111', '0111001', '001011', '10101111', '100000', '1010011000', '1010011110000', '101001010110', '0100111011101', '0010100010100', '01001110111000000011', '010011101110000001000', '010011101110000001001', '010011101110000001010', '010011101110000001011', '010011101110000001100', '010011101110000001101', '010011101110000001110', '010011101110000001111', '010011101110000010000', '010011101110000010001', '010011101110000010010', '010011101110000010011', '010011101110000010100', '010011101110000010101', '010011101110000010110', '010011101110000010111', '010011101110000011000', '010011101110000011001', '010011101110000011010', '010011101110000011011', '010011101110000011100', '010011101110000011101', '010011101110000011110', '010011101110000011111', '010011101110000100000', '010011101110000100001', '010011101110000100010', '010011101110000100011', '010011101110000100100', '010011101110000100101', '010011101110000100110', '010011101110000100111', '010011101110000101000', '010011101110000101001', '010011101110000101010', '010011101110000101011', '010011101110000101100', '010011101110000101101', '010011101110000101110', '010011101110000101111', '010011101110000110000', '010011101110000110001', '010011101110000110010', '010011101110000110011', '010011101110000110100', '010011101110000110101', '010011101110000110110', '010011101110000110111', '010011101110000111000', '010011101110000111001', '010011101110000111010', '010011101110000111011', '010011101110000111100', '010011101110000111101', '010011101110000111110', '010011101110000111111', '010011101110010000000', '010011101110010000001', '010011101110010000010', '010011101110010000011', '010011101110010000100', '010011101110010000101', '010011101110010000110', '010011101110010000111', '010011101110010001000', '010011101110010001001', '010011101110010001010', '010011101110010001011', '010011101110010001100', '010011101110010001101', '010011101110010001110', '010011101110010001111', '010011101110010010000', '010011101110010010001', '010011101110010010010', '010011101110010010011', '010011101110010010100', '010011101110010010101', '010011101110010010110', '010011101110010010111', '010011101110010011000', '010011101110010011001', '010011101110010011010', '010011101110010011011', '010011101110010011100', '010011101110010011101', '010011101110010011110', '010011101110010011111', '010011101110010100000', '010011101110010100001', '010011101110010100010', '010011101110010100011', '010011101110010100100', '010011101110010100101', '010011101110010100110', '010011101110010100111', '010011101110010101000', '010011101110010101001', '010011101110010101010', '010011101110010101011', '010011101110010101100', '010011101110010101101', '010011101110010101110', '010011101110010101111', '010011101110010110000', '010011101110010110001', '010011101110010110010', '010011101110010110011', '010011101110010110100', '010011101110010110101', '010011101110010110110', '010011101110010110111', '010011101110010111000', '010011101110010111001', '010011101110010111010', '010011101110010111011', '010011101110010111100', '010011101110010111101', '010011101110010111110', '010011101110010111111', '010011101110011000000', '010011101110011000001', '010011101110011000010', '010011101110011000011', '010011101110011000100', '010011101110011000101', '010011101110011000110', '010011101110011000111']


def extract_snow_bits(text: str) -> tuple[str, list[dict[str, Any]]]:
    bits = []
    events = []
    start_tab_found = False
    for line_number, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.rstrip("\r")
        last_ws = None
        pos = 0
        while pos < len(line):
            if line[pos] not in " \t":
                last_ws = None
            elif last_ws is None:
                last_ws = pos
            pos += 1
        if last_ws is None:
            continue
        if not start_tab_found and line[last_ws] == " ":
            continue
        if not start_tab_found and line[last_ws] == "\t":
            start_tab_found = True
            last_ws += 1
            if last_ws >= len(line):
                continue
        trailing = line[last_ws:]
        spc = 0
        line_bits = []
        for char in trailing + "\t":
            if char == " ":
                spc += 1
            elif char == "\t":
                if spc > 7:
                    return "", []
                # SNOW stores three bits as a reversed 0..7 space count.
                group = ((spc & 1), (spc & 2) >> 1, (spc & 4) >> 2)
                line_bits.extend(str(bit) for bit in group)
                spc = 0
            else:
                break
        # The sentinel tab above intentionally decodes end-of-line trailing spaces.
        if line_bits:
            bits.extend(line_bits)
            events.append({"line": line_number, "bits": len(line_bits), "trailing_ws_bytes": len(trailing)})
    return "".join(bits), events


def pack_bits_msb(bits: str) -> bytes:
    usable = len(bits) // 8 * 8
    return bytes(int(bits[index:index + 8], 2) for index in range(0, usable, 8))


def huffman_decode(bits: str) -> tuple[bytes, int]:
    reverse = {code: value for value, code in enumerate(HUFFMAN_CODES)}
    output = bytearray()
    pos = 0
    residual = 0
    while pos < len(bits):
        matched = False
        # SNOW's longest ASCII-table code is 21 bits; allow a small margin.
        for length in range(1, min(24, len(bits) - pos) + 1):
            value = reverse.get(bits[pos:pos + length])
            if value is not None:
                output.append(value)
                pos += length
                matched = True
                break
        if not matched:
            residual = len(bits) - pos
            break
    return bytes(output), residual


def analyze_snow_text(data: bytes, output_dir: Path, source_name: str) -> list[dict[str, Any]]:
    if len(data) > 8 * 1024 * 1024 or b"\x00" in data[:4096]:
        return []
    text = data.decode("utf-8", "replace")
    bits, events = extract_snow_bits(text)
    if len(bits) < 24:
        return []
    rows = []
    variants = [("snow-whitespace-raw", pack_bits_msb(bits), "raw MSB-first bit packing")]
    compressed, residual = huffman_decode(bits)
    variants.append(("snow-whitespace-huffman", compressed, "fixed SNOW ASCII Huffman table"))
    for transform, decoded, description in variants:
        if len(decoded) < 4:
            continue
        trimmed = decoded.rstrip(b"\x00")
        candidates = [decoded]
        if trimmed != decoded and len(trimmed) >= 4:
            candidates.insert(0, trimmed)
        decoded = candidates[0]
        printable_count = sum(byte in b"\t\n\r" or 32 <= byte < 127 for byte in decoded)
        ratio = printable_count / max(1, len(decoded))
        flags = re.findall(rb"[A-Za-z0-9_]{2,32}\{[^\r\n}]{3,160}\}", decoded)
        if ratio < 0.55 and not flags:
            continue
        digest = hashlib.sha256(decoded).hexdigest()
        output_dir.mkdir(parents=True, exist_ok=True)
        export_path = output_dir / f"snow_{transform}_{digest[:12]}.bin"
        export_path.write_bytes(decoded)
        rows.append({"kind": "snow_whitespace_decode", "transform": transform, "source_name": source_name, "bit_count": len(bits), "line_events": events[:80], "decoded_bytes": len(decoded), "decoded_sha256": digest, "decoded_preview": decoded[:1200].decode("utf-8", "replace"), "printable_ratio": round(ratio, 4), "flag_candidates": [item.decode("utf-8", "replace") for item in flags], "answer_candidate": flags[0].decode("utf-8", "replace") if flags else "", "huffman_residual_bits": residual if "huffman" in transform else 0, "exported_path": str(export_path), "manual_next_step": "SNOW trailing spaces/tabs were decoded using the public fixed whitespace and Huffman formats. This module does not claim ICE password decryption; if output is high-entropy noise, look for a password in surrounding evidence and use reference stegsnow manually. Trailing Huffman padding may omit or add final partial bytes."})
    rows.sort(key=lambda row: (len(row.get("flag_candidates") or []), row.get("printable_ratio", 0)), reverse=True)
    return rows[:2]

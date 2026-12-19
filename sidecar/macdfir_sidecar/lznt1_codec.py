"""Pure-Python LZNT1 decompression.

Adapted from the MIT-licensed Strata project implementation by Tim Myers.
Kept dependency-free so script/malware payload reconstruction works offline.
"""
from __future__ import annotations

CHUNK_SIZE = 4096


def _split(position: int) -> tuple[int, int]:
    length_mask = 0xFFF
    offset_shift = 12
    while position >= 0x10:
        position >>= 1
        length_mask >>= 1
        offset_shift -= 1
    return length_mask, offset_shift


def decompress_chunk(body: bytes) -> bytes:
    out = bytearray()
    index = 0
    size = len(body)
    while index < size:
        flags = body[index]
        index += 1
        for bit in range(8):
            if index >= size:
                break
            if not ((flags >> bit) & 1):
                out.append(body[index])
                index += 1
                continue
            if index + 1 >= size:
                return bytes(out)
            token = body[index] | (body[index + 1] << 8)
            index += 2
            length_mask, offset_shift = _split(len(out) - 1)
            length = (token & length_mask) + 3
            offset = (token >> offset_shift) + 1
            if offset > len(out):
                return bytes(out)
            for _ in range(length):
                out.append(out[-offset])
    return bytes(out)


def lznt1_decompress(data: bytes, expected_size: int | None = None) -> bytes:
    out = bytearray()
    index = 0
    size = len(data)
    while index + 2 <= size:
        header = data[index] | (data[index + 1] << 8)
        index += 2
        if header == 0:
            break
        chunk_size = (header & 0x0FFF) + 1
        compressed = bool(header & 0x8000)
        body = data[index:index + chunk_size]
        if len(body) < chunk_size:
            break
        index += chunk_size
        out += decompress_chunk(body) if compressed else body
        if expected_size is not None and len(out) >= expected_size:
            break
    if expected_size is not None:
        if len(out) < expected_size:
            out += b"\x00" * (expected_size - len(out))
        return bytes(out[:expected_size])
    return bytes(out)


def rc4_crypt(data: bytes, key: bytes) -> bytes:
    if not key:
        return b""
    state = list(range(256))
    j = 0
    for i in range(256):
        j = (j + state[i] + key[i % len(key)]) & 0xFF
        state[i], state[j] = state[j], state[i]
    output = bytearray()
    i = j = 0
    for byte in data:
        i = (i + 1) & 0xFF
        j = (j + state[i]) & 0xFF
        state[i], state[j] = state[j], state[i]
        output.append(byte ^ state[(state[i] + state[j]) & 0xFF])
    return bytes(output)

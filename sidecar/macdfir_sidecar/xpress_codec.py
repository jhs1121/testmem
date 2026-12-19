"""Pure-Python Microsoft XPRESS/XPRESS-HUFF decompression.

The Huffman table construction and XPRESS bitstream decoders are adapted from
Binary Refinery (copyright Jesko Hüttenhain, BSD-3-Clause) so MacDFIR can
inspect Windows Data Deduplication chunkstores without Windows-only APIs.
"""

from collections import Counter
from itertools import repeat

DECODE_TABLE_SYMBOL_SHIFT = 4
DECODE_TABLE_LENGTH_MASK = (1 << DECODE_TABLE_SYMBOL_SHIFT) - 1

XPRESS_NUM_SYMBOLS = 512
XPRESS_MAX_CODEWORD_LEN = 15
XPRESS_MIN_MATCH_LEN = 3
XPRESS_TABLEBITS = 11


def _entry(symbol: int, length: int) -> int:
    return (symbol << DECODE_TABLE_SYMBOL_SHIFT) | length


def _s32shift(value: int, shift: int) -> int:
    modulus = 1 << 32
    shift %= 32
    value = value * (1 << shift) % modulus
    return value - modulus if value >> 31 else value


def make_huffman_decode_table(table_data: bytes | bytearray, table_bits: int, max_codeword_len: int) -> list[int]:
    remainder = 1
    codeword_length = 1
    entry_pos = 0
    decode_table = [0] * (1 << table_bits)
    len_counts = Counter(table_data)
    for length in range(1, max_codeword_len + 1):
        remainder = (remainder << 1) - len_counts[length]
        if remainder < 0:
            raise OverflowError("Huffman lengths overflow the code space")
    if remainder:
        if remainder != 1 << max_codeword_len:
            raise ValueError("incomplete nonempty Huffman code")
        return decode_table

    offsets = [0]
    for length in range(max_codeword_len):
        offsets.append(offsets[length] + len_counts[length])
    sorted_symbols = {}
    for symbol, length in enumerate(table_data):
        offset = offsets[length]
        offsets[length] += 1
        sorted_symbols[offset] = symbol

    symbol_index = offsets[0]
    stores_per_loop = 1 << (table_bits - codeword_length)
    while stores_per_loop:
        end_symbol_index = symbol_index + len_counts[codeword_length]
        for index in range(symbol_index, end_symbol_index):
            entry_end = entry_pos + stores_per_loop
            decode_table[entry_pos:entry_end] = repeat(
                _entry(sorted_symbols[index], codeword_length), stores_per_loop
            )
            entry_pos = entry_end
        codeword_length += 1
        symbol_index = end_symbol_index
        stores_per_loop >>= 1

    if symbol_index == len(table_data):
        return decode_table

    codeword = entry_pos * 2
    subtable_pos = 1 << table_bits
    subtable_bits = table_bits
    subtable_prefix = -1
    while symbol_index < len(table_data):
        while len_counts[codeword_length] == 0:
            if codeword_length > len(table_data):
                raise IndexError("error computing Huffman codeword")
            codeword_length += 1
            codeword <<= 1
        prefix = codeword >> (codeword_length - table_bits)
        if prefix != subtable_prefix:
            subtable_prefix = prefix
            subtable_bits = codeword_length - table_bits
            remainder = _s32shift(1, subtable_bits)
            while True:
                remainder -= len_counts[table_bits + subtable_bits]
                if remainder <= 0:
                    break
                subtable_bits += 1
                remainder <<= 1
            decode_table[subtable_prefix] = _entry(subtable_pos, subtable_bits)
        entry = _entry(sorted_symbols[symbol_index], codeword_length - table_bits)
        count = 1 << (table_bits + subtable_bits - codeword_length)
        end = subtable_pos + count
        decode_table[subtable_pos:end] = repeat(entry, count)
        subtable_pos = end
        len_counts[codeword_length] -= 1
        codeword += 1
        symbol_index += 1
    return decode_table


def xpress_decompress(src: bytes | bytearray | memoryview, target: int) -> bytes:
    src = memoryview(src)
    out = bytearray()
    pos = 0
    end = len(src)
    flags = 0
    flag_count = 0
    nibble_cache = None
    while pos < end or flag_count:
        if target > 0 and len(out) >= target:
            break
        if flag_count == 0:
            if pos + 3 >= end:
                break
            flags = int.from_bytes(src[pos:pos + 4], "little")
            pos += 4
            flag_count = 32
        if not (flags >> 31):
            flags = (flags << 1) & 0xFFFFFFFF
            flag_count -= 1
            if pos >= end:
                break
            out.append(src[pos])
            pos += 1
            continue
        flags = (flags << 1) & 0xFFFFFFFF
        flag_count -= 1
        if pos + 1 >= end:
            break
        value = src[pos] | (src[pos + 1] << 8)
        pos += 2
        offset = (value >> 3) + 1
        length = value & 7
        if length == 7:
            if nibble_cache is not None:
                length = nibble_cache
                nibble_cache = None
            else:
                if pos >= end:
                    break
                pair = src[pos]
                pos += 1
                nibble_cache = pair >> 4
                length = pair & 0xF
            if length == 15:
                if pos >= end:
                    break
                length = src[pos]
                pos += 1
                if length == 0xFF:
                    if pos + 1 >= end:
                        break
                    length = int.from_bytes(src[pos:pos + 2], "little")
                    pos += 2
                    if length == 0:
                        if pos + 3 >= end:
                            break
                        length = int.from_bytes(src[pos:pos + 4], "little")
                        pos += 4
                    length -= 22
                    if length < 0:
                        raise ValueError("invalid long match length")
                length += 15
            length += 7
        length += 3
        start = len(out) - offset
        if start < 0:
            raise ValueError(f"match offset {offset} exceeds output size {len(out)}")
        while length > 0:
            chunk = out[start:start + length]
            out.extend(chunk)
            start += len(chunk)
            length -= len(chunk)
    return bytes(out)


def _fill_bits(src: memoryview, pos: int, end: int, bit_buf: int, bit_count: int, need: int) -> tuple[int, int, int]:
    while bit_count < need and pos + 1 < end:
        bit_buf = (bit_buf << 16) | src[pos] | (src[pos + 1] << 8)
        bit_count += 16
        pos += 2
    return bit_buf, bit_count, pos


def xpress_huffman_decompress(src: bytes | bytearray | memoryview, target: int, max_chunk_size: int = 0x10000) -> bytes:
    src = memoryview(src)
    out = bytearray()
    pos = 0
    end = len(src)
    limit = 0
    while pos < end:
        if XPRESS_NUM_SYMBOLS // 2 > end - pos:
            raise ValueError("truncated XPRESS-HUFF Huffman table")
        table_data = bytearray(
            src[pos + i // 2] >> (4 * (i & 1)) & 0xF for i in range(XPRESS_NUM_SYMBOLS)
        )
        pos += XPRESS_NUM_SYMBOLS // 2
        decode_table = make_huffman_decode_table(table_data, XPRESS_TABLEBITS, XPRESS_MAX_CODEWORD_LEN)
        limit += max_chunk_size
        bit_buf = 0
        bit_count = 0
        while True:
            out_pos = len(out)
            if target and out_pos == target:
                return bytes(out)
            if out_pos >= limit:
                bit_buf, bit_count, pos = _fill_bits(src, pos, end, bit_buf, bit_count, 16)
                bit_buf = 0
                bit_count = 0
                break
            bit_buf, bit_count, pos = _fill_bits(src, pos, end, bit_buf, bit_count, XPRESS_MAX_CODEWORD_LEN)
            if bit_count < XPRESS_TABLEBITS:
                break
            top_bits = bit_buf >> (bit_count - XPRESS_TABLEBITS)
            entry = decode_table[top_bits & ((1 << XPRESS_TABLEBITS) - 1)]
            symbol = entry >> DECODE_TABLE_SYMBOL_SHIFT
            length = entry & DECODE_TABLE_LENGTH_MASK
            if XPRESS_MAX_CODEWORD_LEN > XPRESS_TABLEBITS and entry >= (1 << (XPRESS_TABLEBITS + DECODE_TABLE_SYMBOL_SHIFT)):
                bit_count -= XPRESS_TABLEBITS
                bit_buf, bit_count, pos = _fill_bits(src, pos, end, bit_buf, bit_count, XPRESS_MAX_CODEWORD_LEN)
                top_bits = bit_buf >> (bit_count - length)
                entry = decode_table[symbol + (top_bits & ((1 << length) - 1))]
                symbol = entry >> DECODE_TABLE_SYMBOL_SHIFT
                length = entry & DECODE_TABLE_LENGTH_MASK
            bit_count -= length
            if symbol < 256:
                out.append(symbol)
                continue
            match_length = symbol & 0xF
            offset_log = (symbol >> 4) & 0xF
            bit_buf, bit_count, pos = _fill_bits(src, pos, end, bit_buf, bit_count, 16)
            if offset_log:
                top_bits = bit_buf >> (bit_count - offset_log)
                offset = (1 << offset_log) | (top_bits & ((1 << offset_log) - 1))
                bit_count -= offset_log
            else:
                offset = 1
            if match_length == 0xF:
                if pos >= end:
                    break
                nudge = src[pos]
                pos += 1
                if nudge < 0xFF:
                    match_length += nudge
                else:
                    if pos + 1 >= end:
                        break
                    match_length = int.from_bytes(src[pos:pos + 2], "little")
                    pos += 2
                    if match_length == 0:
                        if pos + 3 >= end:
                            break
                        match_length = int.from_bytes(src[pos:pos + 4], "little")
                        pos += 4
                bit_buf = 0
                bit_count = 0
            match_length += XPRESS_MIN_MATCH_LEN
            start = len(out) - offset
            if start < 0:
                raise ValueError(f"match offset {offset} exceeds output size {len(out)}")
            while match_length > 0:
                chunk = out[start:start + match_length]
                out.extend(chunk)
                start += len(chunk)
                match_length -= len(chunk)
    return bytes(out)

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.text_transform_forensics import decode_binary_bits, scan_text_file


def test_whole_file_ascii_binary_exports_jpeg_magic():
    payload = b'\xff\xd8\xff\xe0' + b'JFIF' + bytes(range(32)) + b'\xff\xd9'
    bits = ''.join(f'{byte:08b}' for byte in payload)
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        source = Path(tmp) / 'digits.bin'
        source.write_text(bits)
        rows = scan_text_file(source, Path(tmp) / 'out')
        assert rows
        row = rows[0]
        assert row['decoded_file_magic'] == 'jpeg'
        assert Path(row['exported_path']).read_bytes() == payload
        assert row['transform'].startswith('binary-ascii-whole-file-msb-first')
        assert 'bit order' in row['manual_next_step']


def test_lsb_first_per_byte_decode_is_attempted():
    payload = b'PNGTEST'
    bits = ''.join(f'{byte:08b}'[::-1] for byte in payload)
    variants = decode_binary_bits(bits)
    assert any(bit_order == 'lsb-first-per-byte' and decoded.startswith(b'PNGTEST') for _shift, decoded, bit_order in variants)

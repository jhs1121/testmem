import base64
import codecs
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.ioc import scan_bytes


def test_rot13_wrapped_flag_is_recovered():
    payload = codecs.encode("InIt{d3l3t3d_but_n0t_g0n3}", "rot_13").encode()
    found = scan_bytes(payload)
    assert found[("flag", "InIt{d3l3t3d_but_n0t_g0n3}")] == 1


def test_ocr_line_wrapped_flag_normalizes_underscores():
    found = scan_bytes(b"FLAG{hey_i\njust_bought\n_a_usb}")
    assert found[("flag", "FLAG{hey_i_just_bought_a_usb}")] == 1


def test_nested_base64_json_flag_is_recovered():
    inner = base64.b64encode(b'{"data":["swampCTF{1pf5-b453d-d474b453}"]}')
    outer = base64.b64encode(b'{"value":"' + inner + b'"}')
    found = scan_bytes(b'payload="' + outer + b'"')
    assert found[("flag", "swampCTF{1pf5-b453d-d474b453}")] == 1

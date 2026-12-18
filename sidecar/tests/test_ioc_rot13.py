import codecs
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.ioc import scan_bytes


def test_rot13_wrapped_flag_is_recovered():
    payload = codecs.encode("InIt{d3l3t3d_but_n0t_g0n3}", "rot_13").encode()
    found = scan_bytes(payload)
    assert found[("flag", "InIt{d3l3t3d_but_n0t_g0n3}")] == 1

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

pytest.importorskip("scapy")
from macdfir_sidecar.network_worker import assemble_segments


def test_tcp_overlap_prefers_checksum_valid_conflicting_copy():
    segments = [
        {"seq": 100, "payload": b"evil-overlap", "index": 1, "tcp_checksum_valid": False},
        {"seq": 100, "payload": b"good-overlap", "index": 2, "tcp_checksum_valid": True},
        {"seq": 112, "payload": b"-tail", "index": 3, "tcp_checksum_valid": True},
    ]
    assembled, truncated = assemble_segments(segments)
    assert assembled == b"good-overlap-tail"
    assert truncated is False


def test_tcp_overlap_keeps_bad_checksums_without_conflict():
    segments = [
        {"seq": 100, "payload": b"offloaded-", "index": 1, "tcp_checksum_valid": False},
        {"seq": 110, "payload": b"data", "index": 2, "tcp_checksum_valid": False},
    ]
    assembled, truncated = assemble_segments(segments)
    assert assembled == b"offloaded-data"


def test_microsoft_gpp_cpassword_decrypts_with_published_key():
    from macdfir_sidecar.network_worker import decrypt_gpp_cpassword
    encrypted = "dAw7VQvfj9rs53A8t4PudTVf85Ca5cmC1Xjx6TpI/cS8WD4D8DXbKiWIZslihdJw3Rf+ijboX7FgLW7pF0K6x7dfhQ8gxLq34ENGjN8eTOI="
    assert decrypt_gpp_cpassword(encrypted) == "swampCTF{4v3r463_w1nd0w5_53cur17y}"


def test_tcp_partial_zero_prefix_overlap_prefers_checksum_valid_copy():
    tls_record = b"\x17\x03\x03\x00\x3d" + b"A" * 61
    segments = [
        {"seq": 100, "payload": b"\x00" * 6, "index": 1, "tcp_checksum_valid": False},
        {"seq": 100, "payload": tls_record, "index": 2, "tcp_checksum_valid": True},
        {"seq": 166, "payload": b"next", "index": 3, "tcp_checksum_valid": True},
    ]
    assembled, truncated = assemble_segments(segments)
    assert assembled == tls_record + b"next"

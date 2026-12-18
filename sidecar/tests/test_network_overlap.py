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

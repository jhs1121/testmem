import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.disk import parse_vshadowinfo, scan_vss_metadata


def test_parse_vshadowinfo_store_metadata():
    output = """vshadowinfo 20240504

Volume Shadow Snapshot information:
\tNumber of stores:\t1

Store: 1
\tIdentifier\t\t: 93db9c47-bb19-4004-836d-c3c835550b9a
\tShadow copy set ID\t: 8bc68d0b-9df4-49e0-be4b-725dceaaefc8
\tCreation time\t\t: May 19, 2012 14:20:35.765721000 UTC
\tShadow copy ID\t\t: 04057e11-d2d5-4d9c-8914-aeba832e467b
\tVolume size\t\t: 30002905088 bytes
\tAttribute flags\t\t: 0x00420009
"""
    rows = parse_vshadowinfo(output, 65536)
    assert len(rows) == 1
    assert rows[0]["creation_time"].startswith("May 19, 2012")
    assert rows[0]["shadow_copy_id"] == "04057e11-d2d5-4d9c-8914-aeba832e467b"
    assert rows[0]["partition_offset_bytes"] == 65536

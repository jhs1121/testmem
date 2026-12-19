import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.evidence import detect_evidence_type
from macdfir_sidecar.fit_forensics import FIT_EPOCH_OFFSET, parse_fit_file, scan_fit_file


def build_fit(records):
    body = bytearray()
    # Definition message, local type 0, global record message 20, little endian.
    body.append(0x40)
    body += b"\x00\x00"  # reserved + little-endian architecture
    body += struct.pack("<H", 20)
    body.append(4)
    for number, size, base in ((253, 4, 6), (0, 4, 5), (1, 4, 5), (3, 1, 2)):
        body += bytes([number, size, base])
    for timestamp, lat, lon, heart in records:
        body.append(0)
        body += struct.pack("<IiiB", timestamp, lat, lon, heart)
    header = bytes([14, 16]) + struct.pack("<H", 2100) + struct.pack("<I", len(body)) + b".FIT" + b"\x00\x00"
    return header + bytes(body) + b"\x00\x00"


def semicircles(degrees):
    return int(degrees * (2 ** 31) / 180)


def test_fit_dynamic_definition_decodes_record_and_exports_track(tmp_path):
    records = [
        (1000, semicircles(31.2304), semicircles(121.4737), 88),
        (1010, semicircles(31.2310), semicircles(121.4742), 91),
        (1020, semicircles(31.2316), semicircles(121.4748), 90),
    ]
    source = tmp_path / "activity.fit"
    source.write_bytes(build_fit(records))
    evidence_type, metadata = detect_evidence_type(source)
    assert evidence_type == "fitness_activity"

    parsed = parse_fit_file(source)
    fit_records = [row for row in parsed["rows"] if row["kind"] == "fit_record"]
    assert len(fit_records) == 3
    assert fit_records[0]["unix_timestamp"] == 1000 + FIT_EPOCH_OFFSET
    assert fit_records[0]["latitude"] == 31.2304
    assert fit_records[0]["longitude"] == 121.4737
    assert fit_records[0]["fields"]["heart_rate"] == 88
    assert parsed["malformed_records"] == 0

    rows = scan_fit_file(source, tmp_path / "out")
    summary = rows[0]
    assert summary["record_points"] == 3
    assert Path(summary["products"]["csv"]).exists()
    assert Path(summary["products"]["svg"]).exists()
    csv_text = Path(summary["products"]["csv"]).read_text()
    assert "31.2304,121.4737" in csv_text
    assert "dynamic" in summary["manual_next_step"] or "dynamically" in summary["manual_next_step"]


def test_garmin_sdk_hrm_fixture_decodes_without_malformed_records(tmp_path):
    fixture = Path("/tmp/fit-python-sdk/tests/fits/HrmPluginTestActivity.fit")
    if not fixture.exists():
        return
    parsed = parse_fit_file(fixture)
    records = [row for row in parsed["rows"] if row["kind"] == "fit_record"]
    assert len(records) == 310
    assert records[0]["fields"]["heart_rate"] == 69
    assert records[0]["timestamp_iso"] == "2022-08-29T18:31:22Z"
    assert parsed["malformed_records"] == 0
    assert "device_info" in {row["message_type"] for row in parsed["rows"]}


def test_fit_compressed_timestamp_header_reconstructs_rollover(tmp_path):
    body = bytearray()
    # Local 0: record with timestamp + heart rate.
    body.append(0x40)
    body += b"\x00\x00" + struct.pack("<H", 20) + bytes([2])
    body += bytes([253, 4, 6, 3, 1, 2])
    # Local 1: record with heart rate only.
    body.append(0x41)
    body += b"\x00\x00" + struct.pack("<H", 20) + bytes([1])
    body += bytes([3, 1, 2])
    body.append(0)
    body += struct.pack("<IB", 1024, 80)
    body.append(0x80 | (1 << 5) | 5)
    body += bytes([82])
    body.append(0x80 | (1 << 5) | 3)
    body += bytes([84])
    header = bytes([14, 16]) + struct.pack("<H", 2100) + struct.pack("<I", len(body)) + b".FIT" + b"\x00\x00"
    source = tmp_path / "compressed.fit"
    source.write_bytes(header + bytes(body) + b"\x00\x00")

    parsed = parse_fit_file(source)
    records = [row for row in parsed["rows"] if row["kind"] == "fit_record"]
    assert [row["fit_timestamp"] for row in records] == [1024, 1029, 1059]
    assert records[1]["compressed_timestamp"] is True
    assert records[2]["compressed_time_offset"] == 3
    assert parsed["compressed_timestamp_headers"] == 2

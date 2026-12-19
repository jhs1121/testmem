import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.usbms_forensics import analyze_usbms_capture, write_usbms_outputs

SAMPLES = Path("/tmp/usbms-samples")


def usbmon_packet(event: bytes, endpoint: int, payload: bytes, present: bool) -> bytes:
    header = bytearray(48)
    header[:8] = (0x1000).to_bytes(8, "little")
    header[8] = event[0]
    header[9] = 3  # bulk
    header[10] = endpoint
    header[11] = 9
    header[12:14] = (1).to_bytes(2, "little")
    header[14] = ord("-")
    header[16:24] = (1700000000).to_bytes(8, "little")
    header[24:28] = (1000).to_bytes(4, "little")
    header[32:36] = (len(payload)).to_bytes(4, "little")
    header[36:40] = (len(payload) if present else 0).to_bytes(4, "little")
    return bytes(header) + (payload if present else b"")


def pcap_packet(payload: bytes, timestamp_usec: int) -> bytes:
    return struct.pack("<IIII", timestamp_usec // 1_000_000, timestamp_usec % 1_000_000, len(payload), len(payload)) + payload


def cbw(tag: int, transfer_length: int, cdb: bytes, direction_in: bool = False) -> bytes:
    body = bytearray(31)
    body[:4] = b"USBC"
    body[4:8] = tag.to_bytes(4, "little")
    body[8:12] = transfer_length.to_bytes(4, "little")
    body[12] = 0x80 if direction_in else 0
    body[14] = len(cdb)
    body[15:15 + len(cdb)] = cdb
    return bytes(body)


def write10_cdb(lba: int, blocks: int) -> bytes:
    return b"\x2a\x00" + lba.to_bytes(4, "big") + b"\x00" + blocks.to_bytes(2, "big") + b"\x00"


def test_synthetic_usbms_write_reconstructs_sector_image(tmp_path):
    payload_data = b"flag{usbms_write_reconstruction}\n" + b"\x00" * (512 - 33)
    packets = [
        usbmon_packet(b"S", 0x02, cbw(7, 512, write10_cdb(0x100, 1)), True),
        usbmon_packet(b"C", 0x02, b"", False),
        usbmon_packet(b"S", 0x02, payload_data, True),
        usbmon_packet(b"C", 0x02, b"", False),
        usbmon_packet(b"S", 0x81, b"", False),
        usbmon_packet(b"C", 0x81, b"USBS" + (7).to_bytes(4, "little") + (0).to_bytes(4, "little") + b"\x00", True),
    ]
    capture = tmp_path / "usbms.pcap"
    capture.write_bytes(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 189) + b"".join(pcap_packet(packet, 1700000000000000 + index * 1000) for index, packet in enumerate(packets)))
    rows, summary = analyze_usbms_capture(capture, tmp_path / "out")
    transfer = next(row for row in rows if row.get("kind") == "usbms_transfer" and row.get("tag") == 7)
    assert transfer["operation"] == "WRITE(10)"
    assert transfer["lba"] == 0x100
    assert transfer["captured_data_bytes"] == 512
    assert transfer["data_complete"] is True
    image = Path(summary["written_sectors_image"]).read_bytes()
    assert image[0x100 * 512:0x100 * 512 + 33] == payload_data[:33]
    assert summary["scsi_write_transfers"] == 1


def test_wireshark_public_create_file_capture_exact_intermediate_evidence(tmp_path):
    source = SAMPLES / "usb_memory_stick_create_file.pcap"
    if not source.exists():
        return
    rows, summary = analyze_usbms_capture(source, tmp_path / "create")
    assert summary["transfers"] == 33
    assert summary["scsi_write_transfers"] == 5
    entries = [row for row in rows if row.get("kind") == "usbms_fat_directory_entry" and row.get("name") == "NEWFIL~1"]
    assert any(row["first_cluster"] == 3 and row["size_bytes"] == 4320 and not row["deleted"] for row in entries)
    image = Path(summary["written_sectors_image"]).read_bytes()
    assert image[0x245 * 512:0x245 * 512 + 30] == b"this is a test on a text file\n"
    assert image[0x245 * 512:0x245 * 512 + 4320].count(b"this is a test on a text file\n") == 144


def test_wireshark_public_delete_capture_marks_deleted_fat_entries(tmp_path):
    source = SAMPLES / "usb_memory_stick_delete_file.pcap"
    if not source.exists():
        return
    rows, summary = analyze_usbms_capture(source, tmp_path / "delete")
    deleted = [row for row in rows if row.get("kind") == "usbms_fat_directory_entry" and row.get("deleted")]
    assert summary["scsi_write_transfers"] == 7
    assert any(row["first_cluster"] == 3 and row["size_bytes"] == 4320 for row in deleted)


def test_network_usbms_outputs_include_analyst_handoff(tmp_path):
    source = SAMPLES / "usb_memory_stick_create_file.pcap"
    if not source.exists():
        return
    rows, summary = write_usbms_outputs(source, tmp_path)
    assert (tmp_path / "network_usb_mass_storage.jsonl").exists()
    handoff = (tmp_path / "usb_mass_storage_analyst_handoff.md").read_text()
    assert "sparse images" in handoff
    assert summary["transfers"] == 33


def test_crewctf_recursion_usbpcap_nested_capture_handoff(tmp_path):
    source = Path("/tmp/public-forensic-corpus/ctf-archives-index/ctfs/CrewCTF/2024/forensic/Recursion/usb.pcapng.xz")
    if not source.exists():
        return
    import lzma
    capture = tmp_path / "usb.pcapng"
    capture.write_bytes(lzma.decompress(source.read_bytes()))
    rows, summary = write_usbms_outputs(capture, tmp_path / "out")
    assert summary["transfers"] == 19
    assert summary["scsi_write_transfers"] == 11
    nested = [row for row in rows if row.get("nested_depth") == 1]
    assert nested
    assert any(row.get("kind") == "usbms_transfer" for row in nested)
    names = {row.get("name") for row in nested if row.get("kind") == "usbms_fat_directory_entry"}
    assert "LAYER3.7Z" in names
    gzip_rows = [row for row in rows if row.get("kind") == "usbms_embedded_object_export" and row.get("nested_capture_path")]
    assert gzip_rows and gzip_rows[0]["nested_capture_format"] == "pcapng"

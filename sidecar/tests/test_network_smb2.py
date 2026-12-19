import sys
import tempfile
from pathlib import Path

sys.path.insert(0, '/home/ubuntu/repos/macdfir/sidecar')

import pytest

pytest.importorskip("scapy")
from macdfir_sidecar.network_worker import analyze_smb_streams, parse_smb2_netbios_messages


def smb2_frame(command=5, response=False, body=b""):
    header = bytearray(64)
    header[0:4] = b"\xfeSMB"
    header[4:6] = (64).to_bytes(2, "little")
    header[12:14] = command.to_bytes(2, "little")
    header[16:20] = (1 if response else 0).to_bytes(4, "little")
    header[24:32] = (7).to_bytes(8, "little")
    header[36:40] = (3).to_bytes(4, "little")
    header[40:48] = (9).to_bytes(8, "little")
    smb = bytes(header) + body
    return b"\x00" + len(smb).to_bytes(3, "big") + smb


def test_smb2_create_filename_lead_and_raw_stream_are_preserved():
    filename = "\\\\SECRET\\loot.txt".encode("utf-16le")
    frame = smb2_frame(command=5, body=bytes(44) + filename + b"\x00\x00")
    parsed = parse_smb2_netbios_messages(frame)
    assert parsed[0]["command"] == "create"
    assert parsed[0]["message_id"] == 7
    assert "\\\\SECRET\\loot.txt" in parsed[0]["body_strings_utf16le"]
    with tempfile.TemporaryDirectory() as tmp:
        rows = analyze_smb_streams({("10.0.0.2", 4000, "10.0.0.3", 445): (frame, False, "t")}, Path(tmp))
        assert rows[0]["kind"] == "smb2_file_activity"
        assert "loot.txt" in rows[0]["answer_candidate"]
        assert Path(rows[0]["stream_export"]).read_bytes() == frame
        assert "best-effort" in rows[0]["manual_next_step"]


def smb2_frame_full(command=5, response=False, body=b"", message_id=7):
    header = bytearray(64)
    header[0:4] = b"\xfeSMB"
    header[4:6] = (64).to_bytes(2, "little")
    header[12:14] = command.to_bytes(2, "little")
    header[16:20] = (1 if response else 0).to_bytes(4, "little")
    header[24:32] = message_id.to_bytes(8, "little")
    header[36:40] = (3).to_bytes(4, "little")
    header[40:48] = (9).to_bytes(8, "little")
    smb = bytes(header) + body
    return b"\x00" + len(smb).to_bytes(3, "big") + smb


def test_smb2_create_write_chain_reconstructs_contiguous_file():
    filename = "loot.txt".encode("utf-16le")
    create_req_body = bytearray(56)
    create_req_body[44:46] = (120).to_bytes(2, "little")
    create_req_body[46:48] = len(filename).to_bytes(2, "little")
    create_req = smb2_frame_full(5, False, bytes(create_req_body) + filename, 1)
    create_res_body = bytearray(76)
    file_id = bytes.fromhex("00112233445566778899aabbccddeeff")
    create_res_body[60:76] = file_id
    create_res = smb2_frame_full(5, True, bytes(create_res_body), 1)
    payload = b"flag{smb-file-reconstruction}"
    write_body = bytearray(48)
    write_body[2:4] = (112).to_bytes(2, "little")
    write_body[4:8] = len(payload).to_bytes(4, "little")
    write_body[8:16] = (0).to_bytes(8, "little")
    write_body[16:32] = file_id
    write_req = smb2_frame_full(9, False, bytes(write_body) + payload, 2)
    with tempfile.TemporaryDirectory() as tmp:
        rows = analyze_smb_streams({
            ("10.0.0.2", 4000, "10.0.0.3", 445): (create_req + write_req, False, "t"),
            ("10.0.0.3", 445, "10.0.0.2", 4000): (create_res, False, "t"),
        }, Path(tmp))
        recovered = [row for row in rows if row["kind"] == "smb2_reconstructed_file"]
        assert recovered
        assert recovered[0]["resolved_filename"] == "loot.txt"
        assert recovered[0]["contiguous"] is True
        assert Path(recovered[0]["export_path"]).read_bytes() == payload

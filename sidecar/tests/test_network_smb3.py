from __future__ import annotations

import json
import os
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

import pytest

pytest.importorskip("scapy")
from scapy.all import IP, TCP, rdpcap  # noqa: E402

from macdfir_sidecar.smb3_forensics import analyze_smb3_streams, derive_ntlmv2_exported_session_key, md4  # noqa: E402

PCAP = Path("/tmp/public-forensic-corpus/git/GohEeEn__CTFs-Write-Up/HackyHoliday2021/forensics/Stolen_Research/src/stolen.pcapng")
PASSWORD = "Shuttle9812983"
EXPECTED_EXPORTED_KEY = "ba05e83790ffc59a5ada30becc4ea8c8"
EXPECTED_PNG_SHA256 = "e475906877203bcd827d25ad44d279145a97c38dab3f1bccbcb20f21b4c97d0f"


def tcp_streams():
    streams = defaultdict(lambda: defaultdict(list))
    for index, packet in enumerate(rdpcap(str(PCAP))):
        if TCP not in packet or IP not in packet:
            continue
        payload = bytes(packet[TCP].payload)
        if not payload:
            continue
        src, dst = packet[IP].src, packet[IP].dst
        sport, dport = int(packet[TCP].sport), int(packet[TCP].dport)
        a, b = (src, sport), (dst, dport)
        key = (a, b) if a <= b else (b, a)
        streams[key][(src, sport, dst, dport)].append({
            "seq": int(packet[TCP].seq),
            "payload": payload,
            "timestamp": str(packet.time),
            "index": index,
        })
    return streams


@pytest.mark.skipif(not PCAP.is_file(), reason="public HackyHoliday SMB3 capture unavailable")
def test_smb3_public_capture_decrypts_and_reconstructs_file(tmp_path, monkeypatch):
    monkeypatch.setenv("MACDFIR_SMB3_PASSWORDS", PASSWORD)
    summaries, messages, files = analyze_smb3_streams(tcp_streams(), tmp_path)
    encrypted = [row for row in summaries if row.get("encrypted_transform_messages")]
    assert len(encrypted) == 1
    row = encrypted[0]
    assert row["dialect"] == "0x311"
    assert row["username"] == "Administrator"
    assert row["domain"] == "JUPITER"
    assert row["preauth_sequence"][-1] == "session_setup_type3_request"
    assert row["decryption_key_recovered"] is True
    assert row["decrypted_messages"] == 333
    assert PASSWORD not in json.dumps(row)
    assert EXPECTED_EXPORTED_KEY not in json.dumps(row)
    full = [item for item in files if item.get("filename") == "research.png" and item.get("size") == 1194750]
    assert full
    assert full[0]["sha256"] == EXPECTED_PNG_SHA256
    assert full[0]["contiguous"] is True
    assert full[0]["size_matches_create_response"] is True
    exported = tmp_path / full[0]["export_path"]
    assert exported.read_bytes().startswith(b"\x89PNG\r\n\x1a\n")
    assert exported.stat().st_size == 1194750
    controlled = tmp_path / row["key_recovery"]["controlled_key_export"]
    assert controlled.is_file()
    assert (controlled.stat().st_mode & 0o777) == 0o600
    controlled_data = json.loads(controlled.read_text())
    assert controlled_data["exported_session_key_hex"] == EXPECTED_EXPORTED_KEY
    assert "CONTROLLED SECRET EXPORT" in controlled_data["warning"]


@pytest.mark.skipif(not PCAP.is_file(), reason="public HackyHoliday SMB3 capture unavailable")
def test_smb3_ntlmv2_key_derivation_matches_public_writeup(tmp_path, monkeypatch):
    monkeypatch.setenv("MACDFIR_SMB3_PASSWORDS", PASSWORD)
    summaries, _messages, _files = analyze_smb3_streams(tcp_streams(), tmp_path)
    row = max(summaries, key=lambda item: int(item.get("encrypted_transform_messages") or 0))
    # Re-derive directly from publicly documented challenge values as an exact
    # regression for the NTLMv2/key-exchange chain.
    auth = {
        "username": "administrator",
        "domain": "JUPITER",
        "flags": 0x40000000,
        "nt_response": bytes.fromhex("c9396ea910bd92e58c60de983db0bcf7" + row["hashcat_format"].rsplit(":", 1)[-1]),
        "encrypted_session_key": bytes.fromhex("b35056d4bb7f4382ee7aabd0f055bad0"),
    }
    key, detail = derive_ntlmv2_exported_session_key(
        md4(PASSWORD.encode("utf-16le")),
        auth,
        "c7733b7ae107df0e",
    )
    assert detail["proof_verified"] is True
    assert key is not None
    assert key.hex() == EXPECTED_EXPORTED_KEY


def test_smb3_transform_decrypt_supports_ccm_and_gcm_128_and_256():
    from Crypto.Cipher import AES
    import struct
    from macdfir_sidecar.smb3_forensics import decrypt_transform

    plaintext = b"\xfeSMB" + b"semantic-payload" * 7
    for algorithm, key_bits, mode, nonce_len in ((1, 128, AES.MODE_CCM, 11), (2, 128, AES.MODE_GCM, 12), (3, 256, AES.MODE_CCM, 11), (4, 256, AES.MODE_GCM, 12)):
        key = bytes(range(key_bits // 8))
        nonce = bytes(range(1, 17))
        cipher = AES.new(key, mode, nonce[:nonce_len], mac_len=16)
        fixed_tail = struct.pack("<IHHQ", 0, 0, algorithm, 0x1122334455667788)
        aad = nonce + fixed_tail
        cipher.update(aad)
        ciphertext = cipher.encrypt(plaintext)
        tag = cipher.digest()
        message = b"\xfdSMB" + tag + aad + ciphertext
        # Put OriginalMessageSize into the correct position while preserving the
        # same fixed 32-byte AAD layout used by SMB transform headers.
        aad = nonce + struct.pack("<IHHQ", len(plaintext), 0, algorithm, 0x1122334455667788)
        cipher = AES.new(key, mode, nonce[:nonce_len], mac_len=16)
        cipher.update(aad)
        ciphertext = cipher.encrypt(plaintext)
        tag = cipher.digest()
        message = b"\xfdSMB" + tag + aad + ciphertext
        recovered, meta = decrypt_transform(message, key)
        assert recovered == plaintext
        assert meta["authenticated"] is True
        assert meta["size_matches"] is True


STONE_PCAP = Path("/tmp/public-forensic-corpus/git/MrGl1tchNu11__LappungCTF-Vol3.0-Archive/Final/Forensic/Stone World/attachments/ws01_int.pcapng")


def stone_tcp_streams():
    streams = defaultdict(lambda: defaultdict(list))
    for index, packet in enumerate(rdpcap(str(STONE_PCAP))):
        if TCP not in packet or IP not in packet:
            continue
        payload = bytes(packet[TCP].payload)
        if not payload:
            continue
        src, dst = packet[IP].src, packet[IP].dst
        sport, dport = int(packet[TCP].sport), int(packet[TCP].dport)
        a, b = (src, sport), (dst, dport)
        key = (a, b) if a <= b else (b, a)
        streams[key][(src, sport, dst, dport)].append({
            "seq": int(packet[TCP].seq),
            "payload": payload,
            "timestamp": str(packet.time),
            "index": index,
        })
    return streams


@pytest.mark.skipif(not STONE_PCAP.is_file(), reason="public Stone World SMB3 capture unavailable")
def test_smb30_public_capture_decrypts_pipe_payloads(tmp_path, monkeypatch):
    monkeypatch.setenv("MACDFIR_SMB3_PASSWORDS", "einstein1")
    summaries, messages, files = analyze_smb3_streams(stone_tcp_streams(), tmp_path)
    rows = [row for row in summaries if row.get("username") == "ishigami.senku"]
    assert len(rows) == 2
    assert {int(row["decrypted_messages"]) for row in rows} == {14, 36}
    assert all(row["dialect"] == "0x300" for row in rows)
    assert all(row["decryption_key_recovered"] is True for row in rows)
    assert len(messages) == 50
    names = {row.get("filename") for row in files if row.get("kind") == "smb3_reconstructed_file"}
    assert {"svcctl", "samr"} <= names
    assert all("einstein1" not in json.dumps(row) for row in summaries)

from __future__ import annotations

import json
import os
import zipfile
from collections import defaultdict
from pathlib import Path

import pytest
from scapy.all import IP, TCP, PcapReader

from macdfir_sidecar.winrm_forensics import analyze_winrm_streams

PCAP = Path("/tmp/winrm-sample/capture.pcap")
NT_HASH = "8bb1f8635e5708eb95aedf142054fc95"
EXPECTED_FLAG = "HTB{n0th1ng_1s_tru3_3v3ryth1ng_1s_d3crypt3d}"


def tcp_streams_for_winrm(path: Path = PCAP) -> dict:
    streams = defaultdict(lambda: defaultdict(list))
    for index, packet in enumerate(PcapReader(str(path))):
        if TCP not in packet or IP not in packet or not bytes(packet[TCP].payload):
            continue
        sport, dport = int(packet[TCP].sport), int(packet[TCP].dport)
        if 5985 not in (sport, dport):
            continue
        src, dst = packet[IP].src, packet[IP].dst
        left, right = (src, sport), (dst, dport)
        key = (left, right) if left <= right else (right, left)
        streams[key][(src, sport, dst, dport)].append({
            "seq": int(packet[TCP].seq),
            "payload": bytes(packet[TCP].payload),
            "timestamp": str(packet.time),
            "index": index,
        })
    return streams


@pytest.mark.skipif(not PCAP.exists(), reason="public WinRM sample not downloaded")
def test_winrm_ntlm_encrypted_soap_decryption_and_powershell_handoff(tmp_path, monkeypatch):
    monkeypatch.setenv("MACDFIR_WINRM_NT_HASHES", NT_HASH)
    summaries, messages, powershell_rows = analyze_winrm_streams(tcp_streams_for_winrm(), tmp_path)

    assert len(summaries) == 1
    summary = summaries[0]
    assert summary["username"] == "administrator"
    assert summary["encrypted_client_messages"] == 39
    assert summary["encrypted_server_messages"] == 38
    assert summary["decryption_key_recovered"] is True
    assert summary["decrypted_messages"] == 77
    assert summary["verified_signatures"] == 77
    assert summary["key_recovery"]["provenance"] == "ntlmv2_key_exchange_rc4"
    assert "hashcat" in summary["hashcat_format"] or summary["hashcat_format"].count(":") >= 4

    assert len(messages) == 77
    assert all(row["length_matches"] is True for row in messages)
    xml_rows = [row for row in messages if row["text_preview"].startswith("<?xml") or row["text_preview"].startswith("<s:Envelope")]
    assert len(xml_rows) == 77
    assert all(row["sha256"] for row in messages)
    assert all(Path(tmp_path / row["export_path"]).exists() for row in messages)

    flags = sorted({flag for row in powershell_rows for flag in row.get("answer_candidates", [])})
    assert EXPECTED_FLAG in flags
    commands = [value for row in powershell_rows for value in row.get("command_values", [])]
    assert any("(get-location).path" in value for value in commands)
    assert any("Set-MpPreference" in value or "DisableRealtimeMonitoring" in value for row in powershell_rows for value in row.get("string_values", []))
    assert all(Path(tmp_path / row["raw_export_path"]).exists() for row in powershell_rows)

    controlled = tmp_path / "winrm_decrypted" / "winrm_session_key.controlled.json"
    assert controlled.exists()
    assert (controlled.stat().st_mode & 0o777) == 0o600
    controlled_text = controlled.read_text()
    assert "CONTROLLED SECRET EXPORT" in controlled_text
    assert NT_HASH not in json.dumps(messages)
    assert NT_HASH not in json.dumps(powershell_rows)


@pytest.mark.skipif(not PCAP.exists(), reason="public WinRM sample not downloaded")
def test_winrm_wrong_secret_is_not_reported_decrypted(tmp_path, monkeypatch):
    monkeypatch.setenv("MACDFIR_WINRM_NT_HASHES", "00" * 16)
    summaries, messages, powershell_rows = analyze_winrm_streams(tcp_streams_for_winrm(), tmp_path)
    assert len(summaries) == 1
    assert summaries[0]["encrypted_client_messages"] == 39
    assert summaries[0]["decryption_key_recovered"] is False
    assert messages == []
    assert powershell_rows == []


LONGJIAN_ZIP = Path("/tmp/public-forensic-corpus/git/CTF-Archives__2025-LongjianCup-Finals/attachments/13.EZ_WINRM.zip")


@pytest.mark.skipif(not LONGJIAN_ZIP.exists(), reason="Longjian EZ_WINRM public fixture not downloaded")
def test_winrm_tab_indented_multipart_and_hashcat_handoff(tmp_path):
    with zipfile.ZipFile(LONGJIAN_ZIP) as archive:
        archive.extract("winrm.pcapng", tmp_path)
    summaries, messages, powershell_rows = analyze_winrm_streams(tcp_streams_for_winrm(tmp_path / "winrm.pcapng"), tmp_path / "out")
    complete = [row for row in summaries if row.get("username") == "jimmy.mcnulty"]
    assert len(complete) == 1
    summary = complete[0]
    assert summary["encrypted_client_messages"] == 22
    assert summary["encrypted_server_messages"] == 22
    assert summary["decryption_key_recovered"] is False
    assert summary["hashcat_format"].startswith("jimmy.mcnulty:::e48c2d24282cfdee:5beb0db54d0dc6f435b8fa41c1dd1917:")
    assert messages == []
    assert powershell_rows == []


@pytest.mark.skipif(not LONGJIAN_ZIP.exists(), reason="Longjian EZ_WINRM public fixture not downloaded")
def test_longjian_winrm_upload_openssl_manual_chain(tmp_path, monkeypatch):
    # Public challenge evidence credentials recovered/visible in the fixture:
    # NTLM password is weak-rockyou evidence; Omar is visibly printed in the
    # uploaded PNG. They are not user secrets.
    monkeypatch.setenv("MACDFIR_WINRM_PASSWORDS", "!StephenKing!")
    monkeypatch.setenv("MACDFIR_OPENSSL_PASSWORDS", "Omar")
    with zipfile.ZipFile(LONGJIAN_ZIP) as archive:
        archive.extract("winrm.pcapng", tmp_path)
    out = tmp_path / "out"
    summaries, messages, powershell_rows = analyze_winrm_streams(tcp_streams_for_winrm(tmp_path / "winrm.pcapng"), out)
    complete = [row for row in summaries if row.get("username") == "jimmy.mcnulty"]
    assert len(complete) == 1
    assert complete[0]["decrypted_messages"] == 44
    assert complete[0]["verified_signatures"] == 44
    assert len(messages) == 44

    uploads = [row for row in powershell_rows if row["kind"] == "winrm_uploaded_file_reconstructed"]
    assert len(uploads) == 1
    upload = uploads[0]
    assert upload["remote_file_path"] == "C:\\\\shares\\\\1.png"
    assert upload["size"] == 281005
    assert upload["md5"] == "E5745B2043056B9B347312139F4AEE0D"
    assert upload["md5_matches"] is True
    assert upload["chunk_count"] == 5
    assert (out / upload["export_path"]).read_bytes().startswith(b"\x89PNG\r\n\x1a\n")

    openssl_rows = [row for row in powershell_rows if row["kind"] == "winrm_openssl_salted_output"]
    assert len(openssl_rows) == 1
    openssl_row = openssl_rows[0]
    assert openssl_row["decryption_status"] == "decrypted-padding-validated"
    assert openssl_row["decryption_method"] == "legacy-EVP_BytesToKey-MD5"
    assert openssl_row["plaintext_preview"] == "flag{1ts_4ll_1n_th3_g4m3_th0ugh_r1ght??}"
    assert openssl_row["answer_candidates"] == ["flag{1ts_4ll_1n_th3_g4m3_th0ugh_r1ght??}"]
    assert (out / openssl_row["encrypted_export_path"]).read_bytes().startswith(b"Salted__")
    assert (out / openssl_row["plaintext_export_path"]).read_text() == "flag{1ts_4ll_1n_th3_g4m3_th0ugh_r1ght??}"
    assert "Omar" not in json.dumps(powershell_rows)
    assert "!StephenKing!" not in json.dumps(powershell_rows)

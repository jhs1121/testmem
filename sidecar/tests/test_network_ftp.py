import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

pytest.importorskip("scapy")
from macdfir_sidecar.network_worker import analyze_ftp_streams


def test_ftp_credentials_and_passive_transfer_exports_are_preserved():
    control = b"USER victim\r\nPASS Sup3rSecret!\r\nPASV\r\nRETR loot.zip\r\n"
    response = b"331 Password required\r\n230 Login successful\r\n227 Entering Passive Mode (10,0,0,3,20,00)\r\n150 Opening data\r\n226 Complete\r\n"
    server_to_client = b"PK\x03\x04ftp-file-bytes"
    assembled = {
        ("10.0.0.2", 4444, "10.0.0.3", 21): (control, False, "t"),
        ("10.0.0.3", 21, "10.0.0.2", 4444): (response, False, "t"),
        ("10.0.0.3", 5120, "10.0.0.2", 5555): (server_to_client, False, "t"),
    }
    with tempfile.TemporaryDirectory() as tmp:
        rows = analyze_ftp_streams(assembled, Path(tmp))
        credentials = [row for row in rows if row["kind"] == "ftp_plaintext_credential"]
        leads = [row for row in rows if row["kind"] == "ftp_file_transfer_lead"]
        assert credentials[0]["username"] == "victim"
        assert "Sup3rSecret!" not in str(credentials[0])
        assert credentials[0]["password_sha256"]
        assert leads[0]["command"] == "RETR"
        assert leads[0]["export_path"]
        assert Path(leads[0]["export_path"]).read_bytes() == server_to_client
        assert "ambiguous" in leads[0]["manual_next_step"]

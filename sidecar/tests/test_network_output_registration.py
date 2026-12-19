import re
from pathlib import Path

from macdfir_sidecar.network import OUTPUT_TABLES


def test_every_literal_network_jsonl_output_is_registered_for_case_ingestion():
    worker = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "network_worker.py"
    written = set(re.findall(r'write_jsonl\([^\n]*?["\'](network_[A-Za-z0-9_]+\.jsonl)["\']', worker.read_text()))
    missing = written - set(OUTPUT_TABLES)
    assert not missing
    assert OUTPUT_TABLES["network_socks_tunnels.jsonl"] == "network_socks_tunnels"
    assert OUTPUT_TABLES["network_ssh_sessions.jsonl"] == "network_ssh_sessions"
    assert OUTPUT_TABLES["network_bluetooth_acl_payloads.jsonl"] == "network_bluetooth_acl_payloads"

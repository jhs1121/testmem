import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

pytest.importorskip("scapy")
from macdfir_sidecar.network_worker import analyze_webshell_command_chains


def row(direction, payload, timestamp):
    return {
        "kind": "marker_xor_gz_webshell_decoded",
        "direction": direction,
        "payload": payload,
        "timestamp": timestamp,
        "path": "/indexa.php",
        "src": "client",
        "dst": "server",
        "sport": 1000,
        "dport": 80,
        "host": "server",
    }


def test_webshell_command_chain_synthesizes_investigation_parts():
    sources = []
    pairs = [
        ("@error_reporting(0);@system('echo 40419');", "40419", "1"),
        ("@error_reporting(0);@chdir('.')&&print(@getcwd());", "/app", "2"),
        ("chdir('/app');@error_reporting(0);@system('echo \"part2!@#\" 2>&1');", "part2!@#", "3"),
        ("chdir('/app');@error_reporting(0);@system('cat something 2>&1');", "The_Last_Part_U_Fin3", "4"),
    ]
    for request, response, timestamp in pairs:
        sources.append(row("request", request.encode(), timestamp))
        sources.append(row("response", response.encode(), timestamp))
    rows = analyze_webshell_command_chains(sources)
    summary = next(item for item in rows if item.get("kind") == "webshell_investigation_summary")
    assert summary["part1_candidate"] == "/app"
    assert summary["part2_candidate"] == "part2!@#"
    assert summary["part3_candidate"] == "The_Last_Part_U_Fin3"
    assert summary["answer_candidate"] == "flag{/app_part2!@#_The_Last_Part_U_Fin3}"

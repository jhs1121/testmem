import json
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("scapy")
from scapy.all import Ether, IP, TCP, Raw, wrpcap

from macdfir_sidecar.binary_chunk_forensics import crib_drag_repeating_xor


def chunk(seq, body):
    return seq.to_bytes(4, "big") + len(body).to_bytes(4, "big") + body


def test_binary_sequence_chunks_export_missing_sequence_handoff_and_crib_drag_xor(tmp_path):
    key = bytes.fromhex("9a4f7c2b1e8d")
    plaintext = b"[CMD]\nAUTHORIZATION_TOKEN: NX-ALPHA-9092\nPAYLOAD: CIPHERNEX{c2_reordered_protocol_unlocked}\n"
    ciphertext = bytes(byte ^ key[index % len(key)] for index, byte in enumerate(plaintext))
    results = crib_drag_repeating_xor(ciphertext)
    assert any(result["key_hex"] == key.hex() and b"CIPHERNEX{c2_reordered_protocol_unlocked}" in result["plaintext"] for result in results)

    # Even-numbered chunks in one capture, as in multi-file stream splitting.
    size = 14
    pieces = [ciphertext[index:index + size] for index in range(0, len(ciphertext), size)]
    frames = []
    for position, seq in enumerate(range(0, len(pieces) * 2, 2)):
        packet = Ether() / IP(src="192.168.40.104", dst="10.240.12.8") / TCP(sport=53724, dport=9043, seq=1 + position * 100, flags="PA") / Raw(chunk(seq, pieces[position]))
        packet.time = 1700000000 + position
        frames.append(packet)
    capture = tmp_path / "chunks.pcap"
    wrpcap(str(capture), frames)
    out = tmp_path / "out"
    worker = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "network_worker.py"
    completed = subprocess.run([sys.executable, str(worker), str(capture), str(out)], capture_output=True, text=True, timeout=60)
    assert completed.returncode == 0, completed.stderr[-1000:]
    rows = [json.loads(line) for line in (out / "network_binary_chunk_reassembly.jsonl").read_text().splitlines()]
    assert len(rows) == 1
    row = rows[0]
    assert row["chunk_count"] == len(pieces)
    assert row["missing_sequences"][:3] == [1, 3, 5]
    blob_export = next(export for export in row["exports"] if export["kind"] == "ordered-concatenated-chunk-bodies")
    assert Path(blob_export["path"]).read_bytes() == ciphertext
    manifest_export = next(export for export in row["exports"] if export["kind"] == "chunk-manifest")
    assert "missing_sequences" in Path(manifest_export["path"]).read_text()
    assert "TCP segmentation is not a protocol boundary" in row["manual_next_step"]

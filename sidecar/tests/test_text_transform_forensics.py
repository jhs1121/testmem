import base64
import codecs
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.text_transform_forensics import scan_text_file


def test_binary_hex_base64_decimal_transforms(tmp_path):
    binary_one = "".join(f"{byte:08b}" for byte in b"Missing")
    binary_two = "".join(f"{byte:08b}" for byte in b"a piece")
    encoded = (
        binary_one + "\n" + binary_two + "\n" +
        b"plainhex".hex() + "\n" +
        base64.b64encode(b"base64 secret").decode() + "\n" +
        " ".join(str(byte) for byte in b"decimal secret") + "\n"
    )
    source = tmp_path / "note.txt"
    source.write_text(encoded, encoding="utf-8")
    rows = scan_text_file(source, tmp_path / "out")
    decoded = {row["transform"]: row["decoded_text"] for row in rows}
    assert decoded["binary-ascii"] == "a piece"
    assert decoded["binary-ascii-concatenated"] == "Missing a piece"
    assert decoded["hex"] == "plainhex"
    assert decoded["base64"] == "base64 secret"
    assert decoded["decimal-ascii"] == "decimal secret"
    assert all(Path(row["exported_path"]).exists() for row in rows)


def test_transform_scan_mvs_readme(tmp_path):
    fixture = Path("/tmp/macdfir-mvs-vhdx2/case/artifacts/job_3/filesystem-tree/readme.txt")
    if not fixture.exists():
        return
    rows = scan_text_file(fixture, tmp_path)
    assert any(row["transform"] == "binary-ascii-concatenated" and row["decoded_text"] == "Missing a piece" for row in rows)


def test_base64_xor_rot13_layered_transform(tmp_path):
    plaintext = "This is a field transmission. Confirming this stage: CTF{validation_stage3}"
    key = 15
    layered = bytes(byte ^ key for byte in codecs.encode(plaintext, "rot_13").encode())
    source = tmp_path / "message.txt"
    source.write_text(base64.b64encode(layered).decode() + "\n", encoding="utf-8")
    rows = scan_text_file(source, tmp_path / "out")
    winner = next(row for row in rows if row["transform"] == "base64+xor-0x0f+rot13")
    assert winner["decoded_text"] == plaintext
    assert winner["flag_candidates"] == ["CTF{validation_stage3}"]
    assert "Single-byte XOR brute-force" in winner["manual_next_step"]


def test_x_trace_decoys_and_incident_context(tmp_path):
    source = tmp_path / "server.log"
    lines = [
        "2026-09-01T08:41:12Z DEBUG X-TRACE=" + base64.b64encode(b"SESSION-CHECKSUM-OK").decode(),
        "2026-09-01T09:05:02Z DEBUG CACHE-REF=PCAP-2026-09-01-A",
        "2026-09-01T09:05:05Z DEBUG X-TRACE=" + base64.b64encode(b"CTF{validation_stage4}").decode(),
        "2026-09-01T09:31:09Z DEBUG X-TRACE=" + base64.b64encode(b"CTF{nice_try_wrong_trace}").decode(),
    ]
    source.write_text("\n".join(lines) + "\n", encoding="utf-8")
    rows = [row for row in scan_text_file(source, tmp_path / "out") if row.get("kind") == "x_trace_decode"]
    incident = next(row for row in rows if row["decoded_text"] == "CTF{validation_stage4}")
    decoy = next(row for row in rows if row["decoded_text"] == "CTF{nice_try_wrong_trace}")
    assert incident["near_cache_ref"] is True
    assert decoy["near_cache_ref"] is False

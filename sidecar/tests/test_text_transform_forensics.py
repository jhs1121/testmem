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


def test_script_payload_chain_exports_opaque_base64_and_hex_key(tmp_path):
    import base64
    from macdfir_sidecar.text_transform_forensics import scan_text_file
    payload = bytes(range(256)) * 2
    encoded = base64.b64encode(payload).decode()
    key = "28258913b8686f0b8005c391c1f4146a"
    script = tmp_path / "inquiry.js"
    script.write_text(f'var myStr = "{encoded}"; var bb1 = base64Decode(myStr); var bb2 = rc4Decrypt(bytesFromHex("{key}"), bb1); var bb3 = lznt1Decompress(bb2); writeBytesToFile(ldrPath, bb3); runHiddenWait(ldrPath);')
    rows = scan_text_file(script, tmp_path / "out")
    row = next(row for row in rows if row["kind"] == "script_payload_transform_chain")
    assert row["hex_key_candidates"][0]["key_hex"] == key
    assert row["base64_payload_exports"][0]["decoded_size"] == len(payload)
    assert row["base64_payload_exports"][0]["sha256"] == __import__("hashlib").sha256(payload).hexdigest()
    assert (tmp_path / "out" / "script_payload_intermediates").exists()
    assert [item["marker"] for item in row["transform_chain_order"]][:3] == ["base64Decode", "rc4Decrypt", "lznt1Decompress"]


def test_script_payload_chain_rc4_lznt1_reconstructs_compressed_payload(tmp_path):
    import base64
    from macdfir_sidecar.lznt1_codec import rc4_crypt
    from macdfir_sidecar.text_transform_forensics import scan_text_file
    fixture = Path("/tmp/public-forensic-corpus/git/zeroscience__Kokino/tests/fixtures/win/lznt1-text.lznt")
    if not fixture.exists():
        import pytest
        pytest.skip("public lznt1 fixture unavailable")
    compressed = fixture.read_bytes()
    key = bytes.fromhex("28258913b8686f0b8005c391c1f4146a")
    encrypted = rc4_crypt(compressed, key)
    encoded = base64.b64encode(encrypted).decode()
    script = tmp_path / "inquiry.js"
    script.write_text(f'var myStr = "{encoded}"; var bb1 = base64Decode(myStr); var bb2 = rc4Decrypt(bytesFromHex("{key.hex()}"), bb1); var bb3 = lznt1Decompress(bb2); writeBytesToFile(ldrPath, bb3); runHiddenWait(ldrPath);')
    rows = scan_text_file(script, tmp_path / "out")
    row = next(row for row in rows if row["kind"] == "script_payload_transform_chain")
    transformed = row["rc4_lznt1_transformed_payloads"]
    assert transformed
    expected = Path("/tmp/public-forensic-corpus/git/zeroscience__Kokino/tests/fixtures/win/lznt1-text.raw").read_bytes()
    assert transformed[0]["lznt1_size"] == len(expected)
    assert Path(transformed[0]["lznt1_export"]).read_bytes() == expected


def test_reference_stegsnow_plain_and_huffman_decode(tmp_path):
    plain_fixture = base64.b64decode("aGVsbG8gY292ZXIJICAgICAgCSAgICAJIAkgICAJICAgCSAgICAJIAkgICAgCnNlY29uZCBsaW5lICAgICAgCSAgICAJICAgCSAgICAgICAJICAgICAJICAgICAJICAgCSAgICAgIAp0aGlyZCBsaW5lICAgICAgCSAgICAgIAkgCSAgIAkgICAgICAgCSAgICAgCSAgIAkgICAgICAgCiAgCSAgICAgICAJICAgCSAgICAgICAJICAJICAgIAkgCSAgICAgCSAgICAgIAkgCiAgIAkgICAgICAgCSAgCSAgICAJICAgICAgIAkgICAgIAo=")
    compressed_fixture = base64.b64decode("aGVsbG8gY292ZXIJICAgICAJICAJICAgICAgCSAgIAkgICAgIAkgICAgICAJICAgICAJICAgICAKc2Vjb25kIGxpbmUgICAgCSAgICAgICAJCQkJICAgIAkgICAgICAJCSAgICAgCnRoaXJkIGxpbmUgICAJICAgICAgIAkgICAgICAgCSAJICAgCSAgIAkgICAgICAJICAJICAgICAgIAogIAkJICAgICAgIAkgIAkgICAJCQkJICAgCSAgICAKCSAgICAgCSAgICAgICAJICAgICAgIAkgICAgCSAgICAJICAgCQkgICAgCSAgICAKICAJICAgICAgCSAgICAgCSAgIAkgCg==")
    plain = tmp_path / "plain.txt"
    compressed = tmp_path / "compressed.txt"
    plain.write_bytes(plain_fixture)
    compressed.write_bytes(compressed_fixture)

    rows = scan_text_file(plain, tmp_path / "plain-out")
    raw = next(row for row in rows if row.get("transform") == "snow-whitespace-raw")
    assert raw["decoded_preview"] == "flag{snow_test}"
    assert raw["flag_candidates"] == ["flag{snow_test}"]
    assert raw["bit_count"] == 120
    assert Path(raw["exported_path"]).read_bytes() == b"flag{snow_test}"

    rows = scan_text_file(compressed, tmp_path / "compressed-out")
    huffman = next(row for row in rows if row.get("transform") == "snow-whitespace-huffman")
    assert huffman["decoded_preview"] == "flag{snow_compressed_test}"
    assert huffman["answer_candidate"] == "flag{snow_compressed_test}"
    assert huffman["bit_count"] == 153
    assert Path(huffman["exported_path"]).read_bytes() == b"flag{snow_compressed_test}"
    assert "does not claim ICE password decryption" in huffman["manual_next_step"]


def test_gcode_toolpath_projection_exports_manual_evidence(tmp_path):
    source = tmp_path / "print.gcode"
    source.write_text(
        "; generated by test slicer\n"
        "; hidden note flag{gcode_toolpath_test}\n"
        "G21\nG90\nM104 S205\nG92 E0\n"
        "G1 X10 Y10 F1200\n"
        "G1 X10 Y80 E4.2\n"
        "G1 X10 Y45 E5.1\n"
        "G1 X45 Y45 E6.3\n"
        "G1 X10 Y45 E7.0\n"
        "G2 X20 Y20 I5 J0 E7.4\n"
        "G4 P5000\n",
        encoding="utf-8",
    )
    rows = scan_text_file(source, tmp_path / "out")
    row = next(row for row in rows if row.get("kind") == "gcode_manufacturing_projection")
    assert row["flag_candidates"] == ["flag{gcode_toolpath_test}"]
    assert row["gcode_summary"]["arc_moves"] == 1
    assert row["gcode_summary"]["dwell_count"] == 1
    assert row["gcode_summary"]["extrusion_moves"] == 5
    svg = Path(row["exported_path"])
    assert svg.exists() and "<svg" in svg.read_text()
    assert Path(row["csv_exported_path"]).exists()
    assert "travel versus extrusion" in row["manual_next_step"]


def test_picoctf_speeds_and_feeds_gcode_projects_public_fixture(tmp_path):
    fixture = Path("/tmp/public-forensic-corpus/git/picoctf2021-writeup/Reverse Engineering/speeds and feeds/instructions.gcode")
    if not fixture.exists():
        return
    rows = scan_text_file(fixture, tmp_path / "out")
    row = next(row for row in rows if row.get("kind") == "gcode_manufacturing_projection")
    assert row["gcode_summary"]["extrusion_moves"] == 706
    assert row["gcode_summary"]["travel_moves"] == 138
    assert row["gcode_summary"]["bounds_mm"]["x"] == [0.0, 199.0345]
    assert Path(row["exported_path"]).exists()
    assert Path(row["csv_exported_path"]).exists()

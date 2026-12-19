import json
import os
import struct
from pathlib import Path

from macdfir_sidecar.vmware_forensics import analyze_vmware_path, decompress_block, decrypt_encobj_file, flatten_decrypted_vmem, inspect_encobj, parse_vmx_keysafe, recover_vmware_keys, aes_cbc_encrypt

PUBLIC_VMX = Path("/tmp/public-forensic-corpus/git/archidote__VM-Password-Extractor/assets/vmware/encrypted-vmx-file-example-PBKDF2-HMAC-SHA1-and-AES-256-CBC.vmx")


def make_encobj(path: Path, plaintext: bytes, key: bytes, version: int = 2):
    data_per_page = 4064
    header = bytearray(4096)
    struct.pack_into("<IIIII", header, 0, 0x8943DD9E, version, data_per_page, 16, 16)
    struct.pack_into("<Q", header, 24, len(plaintext))
    pages = []
    padded = plaintext + b"\x00" * ((data_per_page - len(plaintext) % data_per_page) % data_per_page)
    for index in range(0, len(padded), data_per_page):
        block = padded[index:index + data_per_page]
        iv = bytes([index // data_per_page]) * 16
        encrypted = aes_cbc_encrypt(key[:32], iv, block)
        pages.append(encrypted + iv + b"M" * 16)
    path.write_bytes(bytes(header) + b"".join(pages))


def test_public_vmx_hash_and_hmac_validated_key_recovery():
    metadata = parse_vmx_keysafe(PUBLIC_VMX)
    assert metadata["status"] == "encrypted"
    assert metadata["display_name"] == "ubuntu"
    assert metadata["rounds"] == 10000
    assert metadata["salt_hex"] == "3e86b0b032c54a4b8b2c211caad9517f"
    assert metadata["hashcat_27400"].startswith("$vmx$0$10000$3e86b0b032c54a4b8b2c211caad9517f$561c7afa")
    key, config_text, _ = recover_vmware_keys(PUBLIC_VMX, "password")
    assert key.hex() == "84aa9a582017e9e3f09d25816e217061c61cc241ebaeb4f8f7cdce499205401f"
    assert 'dataFileKey' in config_text


def test_encobj_decrypts_page_payload_and_trims_logical_size(tmp_path):
    key = bytes.fromhex("84aa9a582017e9e3f09d25816e217061c61cc241ebaeb4f8f7cdce499205401f")
    plaintext = (b"VMWARE-MEMORY-TEST" * 300)[:5000]
    encrypted = tmp_path / "test.vmem"
    make_encobj(encrypted, plaintext, key)
    metadata = inspect_encobj(encrypted)
    assert metadata["is_encobj"] is True
    assert metadata["version_meaning"] == "vmem-compressed-checkpoint"
    result = decrypt_encobj_file(encrypted, tmp_path / "out.vmem", key)
    assert result["bytes_written"] == len(plaintext)
    assert Path(result["output_path"]).read_bytes() == plaintext


def test_vmware_lz_decoder_copy_and_raw_flatten(tmp_path):
    # first literal A, then eight-byte distance-one match, then one final literal A
    stream = bytes([0]) + b"A" + bytes([0xC0, 0]) + bytes([0]) + b"A"
    out = bytearray()
    consumed = decompress_block(stream, 0, out, 10)
    assert consumed == len(stream)
    assert bytes(out) == b"A" * 10

    packed = struct.pack("<IIII", 10, 0, len(stream), 0) + stream
    compressed = tmp_path / "compressed.vmem"
    compressed.write_bytes(packed)
    result = flatten_decrypted_vmem(compressed, tmp_path / "flat-compressed.vmem")
    assert Path(result["output_path"]).read_bytes() == b"A" * 10

    # csize == usize is a raw stored block in the checkpoint container.
    body = b"B" * 64
    container = struct.pack("<IIII", 64, 0, 64, 0) + body
    compressed = tmp_path / "decrypted.vmem"
    compressed.write_bytes(container)
    result = flatten_decrypted_vmem(compressed, tmp_path / "flat.vmem")
    assert result["bytes_written"] == 64
    assert Path(result["output_path"]).read_bytes() == body


def test_analyze_encobj_requires_password_but_exports_hash_and_decrypts_with_candidate(tmp_path, monkeypatch):
    source_vmx = tmp_path / "test.vmx"
    source_vmx.write_bytes(PUBLIC_VMX.read_bytes())
    encrypted = tmp_path / "test.vmem"
    make_encobj(encrypted, b"abc" * 100, bytes.fromhex("84aa9a582017e9e3f09d25816e217061c61cc241ebaeb4f8f7cdce499205401f"))
    out = tmp_path / "out"
    result = analyze_vmware_path(encrypted, out, extra_passwords=["wrong", "password"])
    rows = result["rows"]
    recovery = next(row for row in rows if row["kind"] == "vmx_password_recovery")
    assert recovery["password_recovered"] is True
    assert recovery["password_candidates_tried"] == 2
    decrypted = next(row for row in rows if row["kind"] == "vmware_encobj_decrypted")
    assert Path(decrypted["output"]["output_path"]).read_bytes() == b"abc" * 100
    assert "wrong" not in json.dumps(rows)
    assert not any("password_value" in row or "recovered_password" in row for row in rows)
    assert (out / "vmware_analyst_handoff.md").exists()


def test_case_scan_detects_encobj_recovers_key_and_registers_artifact(tmp_path):
    from macdfir_sidecar.db import connect, create_case
    from macdfir_sidecar.evidence import detect_evidence_type, import_evidence
    from macdfir_sidecar.vmware_forensics import run_vmware_scan

    case_dir = tmp_path / "case"
    create_case(str(case_dir), "vmware")
    work = tmp_path / "vm"
    work.mkdir()
    (work / "test.vmx").write_bytes(PUBLIC_VMX.read_bytes())
    vmem = work / "test.vmem"
    make_encobj(vmem, b"abc" * 100, bytes.fromhex("84aa9a582017e9e3f09d25816e217061c61cc241ebaeb4f8f7cdce499205401f"))
    detected, _meta = detect_evidence_type(vmem)
    assert detected == "vmware_encrypted_checkpoint"
    evidence = import_evidence(str(case_dir), str(vmem), "encrypted vmem")
    result = run_vmware_scan(str(case_dir), int(evidence["id"]), passwords=["password"])
    assert result["status"] == "completed"
    assert result["decrypted"] == 1
    assert result["password_recovered"] == 1
    conn = connect(str(case_dir))
    row = conn.execute("SELECT * FROM artifacts WHERE artifact_type='vmware_forensics'").fetchone()
    assert row is not None
    assert row["row_count"] >= 4
    assert (Path(result["output_dir"]) / "vmware_analyst_handoff.md").exists()


def test_encrypted_checkpoint_chain_flattens_vmem_and_pairs_same_basename_vmsn(tmp_path):
    from macdfir_sidecar.db import create_case
    from macdfir_sidecar.evidence import import_evidence
    from macdfir_sidecar.vmware_forensics import run_vmware_scan

    case_dir = tmp_path / "case"
    create_case(str(case_dir), "vmware-chain")
    work = tmp_path / "vm-chain"
    work.mkdir()
    (work / "test.vmx").write_bytes(PUBLIC_VMX.read_bytes())
    key, _config, _meta = recover_vmware_keys(PUBLIC_VMX, "password")
    lz = bytes([0]) + b"A" + bytes([0xC0, 0]) + bytes([0]) + b"A"
    checkpoint_plaintext = struct.pack("<IIII", 10, 0, len(lz), 0) + lz
    vmem = work / "test.vmem"
    vmsn = work / "test.vmsn"
    make_encobj(vmem, checkpoint_plaintext, key, version=2)
    make_encobj(vmsn, struct.pack("<I", 0xBED2BED2) + b"snapshot-metadata", key, version=1)
    evidence = import_evidence(str(case_dir), str(vmem), "encrypted checkpoint")
    result = run_vmware_scan(str(case_dir), int(evidence["id"]), passwords=["password"])
    assert result["flattened"] == 1
    flat = Path(result["output_dir"]) / "test.flat.vmem"
    paired = Path(result["output_dir"]) / "test.flat.vmsn"
    assert flat.read_bytes() == b"A" * 10
    assert paired.read_bytes().startswith(struct.pack("<I", 0xBED2BED2))
    assert result["child_memory_evidence_id"] is not None

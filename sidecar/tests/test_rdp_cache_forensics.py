import hashlib
import json
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.evidence import detect_evidence_type
from macdfir_sidecar.rdp_cache_forensics import export_cache, rle_decompress

FIXTURE_ROOT = Path("/tmp/public-forensic-corpus/git/Sootmark__imagecache/tests/fixtures/synthetic/rdp")
ORACLE = Path("/tmp/public-forensic-corpus/git/Sootmark__imagecache/tests/oracle/synthetic-tiles.tsv")


def test_interleaved_rle_reference_vectors():
    assert rle_decompress(bytes([0x02, 0x02]), 4, 1, 1) == bytes([0, 0, 0xFF, 0])
    assert rle_decompress(bytes([0x82, 0x11, 0x22, 0x01, 0xC1, 0x0F]), 2, 2, 1) == bytes([0x11, 0x22, 0x11, 0x22 ^ 0x0F])
    assert rle_decompress(bytes([0xD1, 0x07, 0xA5]), 8, 1, 1) == bytes([7, 0, 7, 0, 0, 7, 0, 7])


def test_synthetic_public_fixtures_match_bmc_tools_oracle_hashes(tmp_path):
    if not FIXTURE_ROOT.exists() or not ORACLE.exists():
        return
    expected = {}
    for line in ORACLE.read_text().splitlines()[1:]:
        file_name, offset, key, width, height, compressed, digest = line.split("\t")
        expected.setdefault(file_name, []).append((int(offset), digest, compressed == "true"))
    assert len(expected) == 5
    total = 0
    for file_name, oracle_rows in expected.items():
        result = export_cache(FIXTURE_ROOT / file_name, tmp_path / file_name)
        manifest = json.loads(Path(result["manifest_path"]).read_text())
        assert len(manifest) == len(oracle_rows)
        for tile, (offset, digest, compressed) in zip(manifest, oracle_rows):
            assert tile["source_offset"] == offset
            assert tile["compressed"] == compressed
            assert tile["pixel_sha256"] == digest
            total += 1
        assert Path(result["collage_path"]).read_bytes().startswith(b"\x89PNG")
        with zipfile.ZipFile(result["zip_path"]) as archive:
            assert any(name.endswith(".png") for name in archive.namelist())
    assert total == 21


def test_rdp_cache_file_type_detection(tmp_path):
    source = tmp_path / "Cache0000.bin"
    source.write_bytes(b"RDP8bmp\x00" + b"\x06\x00\x00\x00")
    evidence_type, metadata = detect_evidence_type(source)
    assert evidence_type == "rdp_bitmap_cache"
    legacy = tmp_path / "bcache24.bmc"
    legacy.write_bytes(b"\x00" * 32)
    assert detect_evidence_type(legacy)[0] == "rdp_bitmap_cache"


def test_windows_worker_parser_matches_public_oracle_hashes():
    if not FIXTURE_ROOT.exists() or not ORACLE.exists():
        return
    from macdfir_sidecar.windows_worker import parse_rdp_bitmap_cache

    expected = {}
    for line in ORACLE.read_text().splitlines()[1:]:
        file_name, offset, key, width, height, compressed, digest = line.split("\t")
        expected.setdefault(file_name, []).append((int(offset), digest, compressed == "true"))
    for file_name, oracle_rows in expected.items():
        parsed, error = parse_rdp_bitmap_cache(FIXTURE_ROOT / file_name)
        assert error == ""
        assert len(parsed["tiles"]) == len(oracle_rows)
        for tile, (offset, digest, compressed) in zip(parsed["tiles"], oracle_rows):
            assert tile["offset"] == offset
            assert bool(tile.get("compressed")) == compressed
            stride = tile["width"] * 4
            rows = [tile["bgrx"][row * stride:(row + 1) * stride] for row in range(tile["height"])]
            assert hashlib.sha256(b"".join(reversed(rows))).hexdigest() == digest

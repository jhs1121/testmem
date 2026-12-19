import base64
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

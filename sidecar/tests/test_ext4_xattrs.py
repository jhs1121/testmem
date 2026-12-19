import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.ext4_forensics import scan_ext4_image


@pytest.mark.skipif(shutil.which("mkfs.ext4") is None or shutil.which("debugfs") is None, reason="e2fsprogs unavailable")
def test_ext4_inode_body_xattr_carving(tmp_path):
    source = tmp_path / "message.txt"
    source.write_text("noise", encoding="utf-8")
    value = tmp_path / "value.bin"
    value.write_bytes(b"unauthorized user deleted")
    image = tmp_path / "fs.img"
    image.write_bytes(b"\x00" * 10 * 1024 * 1024)
    subprocess.run(["mkfs.ext4", "-q", "-F", str(image)], check=True)
    subprocess.run(["debugfs", "-w", "-R", f"write {source} message.txt", str(image)], check=True, capture_output=True)
    subprocess.run(["debugfs", "-w", "-R", f"ea_set -f {value} message.txt user.comment", str(image)], check=True, capture_output=True)
    output = tmp_path / "out"
    summary = scan_ext4_image(image, output)
    assert summary["xattr_rows"] == 1
    rows = [json.loads(line) for line in (output / "ext4_xattr_rows.jsonl").read_text().splitlines()]
    row = rows[0]
    assert row["inode"] == 12
    assert row["storage_kind"] == "inode-body"
    assert row["attribute"] == "user.comment"
    assert row["text_preview"] == "unauthorized user deleted"
    assert Path(row["exported_path"]).read_bytes() == b"unauthorized user deleted"
    assert row["sha256"] == "264fee53f7246271040481265f9d129b2ce2ddfcb29e4dd7996e3396827752df"

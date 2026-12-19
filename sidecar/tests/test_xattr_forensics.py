import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import create_case
from macdfir_sidecar.evidence import import_evidence
from macdfir_sidecar.xattr_forensics import run_xattr_scan, scan_xattrs


def test_xattr_export_and_decodes(tmp_path):
    source = tmp_path / "message.txt"
    source.write_text("noise", encoding="utf-8")
    try:
        os.setxattr(source, "user.comment", b"unauthorized user deleted")
        os.setxattr(source, "user.encoded", b"aGVsbG8geGF0dHI=")
    except OSError:
        pytest.skip("filesystem does not support user xattrs")
    rows = scan_xattrs(tmp_path, tmp_path / "out")
    by_name = {row["attribute"]: row for row in rows if row["kind"] == "extended_attribute"}
    assert by_name["user.comment"]["text_preview"] == "unauthorized user deleted"
    assert by_name["user.encoded"]["base64_decoded_text"] == "hello xattr"
    assert Path(by_name["user.comment"]["export_path"]).read_bytes() == b"unauthorized user deleted"
    assert "fragile evidence" in by_name["user.comment"]["manual_next_step"]


def test_xattr_case_scan_registers_handoff(tmp_path):
    source = tmp_path / "evidence"
    source.mkdir()
    file_path = source / "message.txt"
    file_path.write_text("noise", encoding="utf-8")
    try:
        os.setxattr(file_path, "user.comment", b"unauthorized user deleted")
    except OSError:
        pytest.skip("filesystem does not support user xattrs")
    case = tmp_path / "case"
    create_case(str(case), "xattr")
    evidence = import_evidence(str(case), str(source), "directory")
    result = run_xattr_scan(str(case), evidence["id"])
    assert result["rows"] == 1
    handoff = (Path(result["output_dir"]) / "xattr_analyst_handoff.md").read_text(encoding="utf-8")
    assert "unauthorized user deleted" in handoff
    assert "easily stripped" in handoff

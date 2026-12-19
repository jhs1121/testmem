import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import create_case
from macdfir_sidecar.disk import scan_disk_image
from macdfir_sidecar.evidence import import_evidence


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker unavailable")
def test_dfvfs_vss_snapshot_reconstruction_and_exports(tmp_path):
    fixture = Path("/tmp/public-forensic-corpus/downloads/dfvfs/vss.raw")
    if not fixture.exists():
        pytest.skip("public dfvfs vss.raw fixture unavailable")
    probe = subprocess.run(["docker", "run", "--rm", "macdfir/sleuthkit:4.12", "vshadowinfo", "-V"], capture_output=True, timeout=30)
    if probe.returncode != 0:
        pytest.skip("vshadowinfo unavailable in sleuthkit image")
    case = tmp_path / "case"
    create_case(str(case), "vss-test")
    evidence = import_evidence(str(case), str(fixture), "disk")
    result = scan_disk_image(str(case), evidence["id"], timeout=600)
    vss = result["vss_forensics"]
    assert vss["stores"] == 2
    assert vss["file_entries"] == 86
    assert vss["exported_files"] >= 10
    assert not vss["errors"]
    exports = [json.loads(line) for line in Path(vss["exports_path"]).read_text().splitlines() if line.strip()]
    passwords = [row for row in exports if row["path"] == "/passwords.txt"]
    assert len(passwords) == 3  # live plus two reconstructed snapshots
    assert {row["sha256"] for row in passwords} == {"677ff39b3f70e7173580976e587b9ec30c73703d9947a36808b22fe29ed49ab8"}
    differences = [json.loads(line) for line in Path(vss["differences_path"]).read_text().splitlines() if line.strip()]
    by_path = {row["path"]: row for row in differences}
    assert by_path["/vss1"]["presence"] == {"live": True, "vss1": False, "vss2": True}
    assert by_path["/vss2"]["presence"] == {"live": True, "vss1": False, "vss2": False}
    handoff = Path(vss["content_handoff_path"]).read_text(encoding="utf-8")
    assert "vshadowmount" in handoff and "not a full historical-image acquisition" in handoff

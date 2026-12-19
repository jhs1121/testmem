import json
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import create_case
from macdfir_sidecar.encrypted_containers import parse_luks_metadata, run_container_metadata_scan
from macdfir_sidecar.evidence import import_evidence


def test_luks_fixture_metadata_layouts():
    base = Path("/tmp/public-forensic-corpus/git/gagami__LovelyCarve/src-tauri/tests/data/encrypted")
    if not (base / "luks1.img").exists():
        pytest.skip("public LUKS fixtures unavailable")
    luks1 = parse_luks_metadata(base / "luks1.img")
    assert luks1["luks_version"] == 1
    assert luks1["cipher_name"] == "aes"
    assert luks1["cipher_mode"] == "xts-plain64"
    assert luks1["keyslots"][0]["enabled"] is True
    luks2 = parse_luks_metadata(base / "luks2.img")
    assert luks2["luks_version"] == 2
    assert luks2["keyslots"][0]["kdf_type"] == "argon2id"
    assert luks2["segments"][0]["encryption"] == "aes-xts-plain64"


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker unavailable")
def test_veracrypt_metadata_hash_handoff(tmp_path):
    fixture = Path("/tmp/public-forensic-corpus/git/gagami__LovelyCarve/src-tauri/tests/data/encrypted/veracrypt.hc")
    if not fixture.exists():
        pytest.skip("public VeraCrypt fixture unavailable")
    probe = subprocess.run(["docker", "image", "inspect", "macdfir/john:jumbo"], capture_output=True)
    if probe.returncode != 0:
        pytest.skip("john image unavailable")
    case = tmp_path / "case"
    create_case(str(case), "metadata")
    evidence = import_evidence(str(case), str(fixture), "encrypted")
    result = run_container_metadata_scan(str(case), evidence["id"])
    assert result["hash_extracted"] is True
    rows = [json.loads(line) for line in (Path(result["output_dir"]) / "rows.jsonl").read_text().splitlines()]
    hash_row = next(row for row in rows if row["kind"] == "password_hash_export")
    hash_path = Path(hash_row["hash_path"])
    assert stat.S_IMODE(hash_path.stat().st_mode) == 0o600
    assert "truecrypt_RIPEMD_160" in hash_path.read_text()
    handoff = (Path(result["output_dir"]) / "encrypted_container_metadata_handoff.md").read_text(encoding="utf-8")
    assert "not recovered passwords" in handoff

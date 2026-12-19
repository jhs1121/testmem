import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import create_case
from macdfir_sidecar.encrypted_containers import decrypt_container
from macdfir_sidecar.evidence import import_evidence


@pytest.mark.skipif(shutil.which("cryptsetup") is None, reason="cryptsetup unavailable")
def test_veracrypt_outer_and_hidden_fixture_decryption(tmp_path):
    base = Path("/tmp/public-forensic-corpus/git/gagami__LovelyCarve/src-tauri/tests/data/encrypted")
    fixtures = [base / "veracrypt.hc", base / "hidden.hc", base / "plain.img"]
    if not all(path.exists() for path in fixtures):
        pytest.skip("public encrypted-container fixtures unavailable")
    sudo = subprocess.run(["sudo", "-n", "true"], capture_output=True)
    if sudo.returncode != 0:
        pytest.skip("passwordless sudo unavailable")
    expected = hashlib.sha256(fixtures[2].read_bytes()).hexdigest()
    for name, hidden in [("veracrypt.hc", False), ("hidden.hc", True)]:
        case = tmp_path / name
        create_case(str(case), "container-test")
        evidence = import_evidence(str(case), str(base / name), "encrypted")
        result = decrypt_container(str(case), evidence["id"], "lovelycarve-test", hidden=hidden, pim=1, recursive=False)
        assert result["status"] == "completed"
        decrypted = case / "artifacts" / "job_1" / "decrypted-container.raw"
        assert hashlib.sha256(decrypted.read_bytes()).hexdigest() == expected
        assert result["decrypted_size_bytes"] == 65536

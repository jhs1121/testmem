import json
import tempfile

import pytest
from pathlib import Path

from macdfir_sidecar.windows_artifacts import write_windows_analyst_handoff


def test_windows_handoff_preserves_source_paths_and_next_steps():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        evtx = root / "Security.evtx"
        evtx.write_bytes(b"evtx")
        out = root / "out"
        out.mkdir()
        (out / "windows_artifact_sources.jsonl").write_text(json.dumps({"path": str(evtx), "kind": "evtx", "size_bytes": 4, "rows": 2}) + "\n", encoding="utf-8")
        result = write_windows_analyst_handoff(out, {"candidate_files": 1, "parsed_files": 1, "evtx_events": 2})
        text = (out / "windows_analyst_handoff.md").read_text(encoding="utf-8")
        assert result["sources"] == 1
        assert str(evtx) in text
        assert "4624/4625" in text
        assert (out / "windows_analyst_handoff.json").exists()

def test_parse_simple_john_show():
    from macdfir_sidecar.password_crack import parse_simple_john_show
    rows = parse_simple_john_show("alice:password123\nbob:Secret!2026\n\n1 password hash cracked, 0 left\n")
    assert rows == [{"username": "alice", "password": "password123"}, {"username": "bob", "password": "Secret!2026"}]

def test_vnc_legacy_password_decrypt_redaction_vector():
    pytest.importorskip("evtx")
    pytest.importorskip("Crypto.Cipher")
    from macdfir_sidecar.windows_worker import decrypt_vnc_password_blob
    assert decrypt_vnc_password_blob(bytes.fromhex("7e9b311248b7c8a8")) == b"Slay4U!!"

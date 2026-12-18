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


def test_chromium_simple_cache_real_sample_exports_decoded_body(tmp_path):
    pytest.importorskip("ccl_chromium_reader.ccl_chromium_cache")
    sample = Path("/tmp/public-forensic-corpus/git/atlantsecurity__atlantiraptor/artifacts/testdata/files/chromium_cache/simple")
    if not sample.exists():
        pytest.skip("public Chromium cache sample unavailable")
    from macdfir_sidecar.browser_cache import parse_cache_directory
    rows = parse_cache_directory(sample, tmp_path, max_entries=10)
    assert len(rows) == 2
    robots = next(row for row in rows if row["url"].endswith("robots.txt"))
    assert robots["content_encoding"] == "gzip"
    assert robots["decoded_bytes"] == 34
    assert Path(robots["decoded_export_path"]).read_text() == "User-agent: *\nDisallow: /\n"
    chatgpt = next(row for row in rows if "chatgpt.com" in row["url"])
    assert chatgpt["content_encoding"] == "brotli"
    assert Path(chatgpt["decoded_export_path"]).read_bytes().startswith(b"{")


def test_firefox_cache2_exports_decoded_body(tmp_path):
    import gzip
    import struct
    from macdfir_sidecar.browser_cache import scan_firefox_cache2_directory
    entries = tmp_path / "cache2" / "entries"
    entries.mkdir(parents=True)
    body = gzip.compress(b"flag{firefox-cache2}")
    url = "https://example.org/secret.txt"
    key = (":" + url).encode() + b"\x00"
    chunks = (len(body) + 256 * 1024 - 1) // (256 * 1024)
    header = struct.pack(">8I", 3, 2, 1700000000, 1700000001, 0, 1700001000, len(key), 0)
    response = ("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\n\r\n").encode("latin-1")
    elements = b"request-method\x00GET\x00response-head\x00" + response + b"\x00"
    meta = b"\x00\x00" * chunks + header + key + elements
    (entries / "ABCDEF").write_bytes(body + meta + struct.pack(">I", len(body)))
    rows = scan_firefox_cache2_directory(tmp_path / "cache2", tmp_path / "out")
    assert len(rows) == 1
    row = rows[0]
    assert row["url"] == url
    assert row["content_encoding"] == "gzip"
    assert row["status"] == 200
    assert Path(row["decoded_export_path"]).read_text() == "flag{firefox-cache2}"


def test_browser_extension_manifest_locale_and_risk(tmp_path):
    from macdfir_sidecar.browser_extensions import scan_browser_extensions
    ext = tmp_path / "profile" / "Extensions" / "aaaabbbbccccddddeeeeffffgggghhhh" / "1.0_0"
    (ext / "_locales" / "en").mkdir(parents=True)
    (ext / "manifest.json").write_text('{"manifest_version":3,"name":"__MSG_appName__","default_locale":"en","version":"1.0","permissions":["scripting","tabs"],"host_permissions":["<all_urls>"],"content_scripts":[{"matches":["https://bank.example/*"],"js":["content.js"]}]}', encoding="utf-8")
    (ext / "_locales" / "en" / "messages.json").write_text('{"appName":{"message":"Example V3 Extension"}}', encoding="utf-8")
    (ext / "content.js").write_text("console.log('content')", encoding="utf-8")
    rows = scan_browser_extensions(tmp_path, tmp_path / "out")
    assert len(rows) == 1
    row = rows[0]
    assert row["name"] == "Example V3 Extension"
    assert "broad-or-sensitive-permission:<all_urls>" in row["risk_indicators"]
    assert "target-keyword:bank" in row["risk_indicators"]
    assert row["exported_scripts"] and Path(row["exported_scripts"][0]["export_path"]).exists()

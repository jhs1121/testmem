from pathlib import Path

from macdfir_sidecar.safari_forensics import parse_safari_binarycookies


def test_safari_binarycookies_legacy_real_sample_when_available():
    sample = Path("/tmp/public-forensic-corpus/git/macfor-io__macfor-community/testdata/safari/Cookies.binarycookies")
    if not sample.exists():
        import pytest
        pytest.skip("public Safari binarycookies sample unavailable")
    rows = parse_safari_binarycookies(sample, str(sample))
    assert len(rows) == 3
    github = next(row for row in rows if row["domain"] == ".github.com")
    assert github["cookie_layout"] == "legacy"
    assert github["name"] == "_gh_sess"
    assert github["value"] == "session_token_example_12345"
    assert github["secure"] and github["httponly"]


def test_safari_binarycookies_modern_real_sample_when_available():
    sample = Path("/tmp/public-forensic-corpus/git/w0h1v__nixcavate/test_files/web-cache/Cookies.binarycookies")
    if not sample.exists():
        import pytest
        pytest.skip("public Safari binarycookies sample unavailable")
    rows = parse_safari_binarycookies(sample, str(sample))
    assert len(rows) == 2
    assert {row["cookie_layout"] for row in rows} == {"modern"}
    assert any(row["value"] == "PLANTED-COOKIE-VALUE" for row in rows)


def test_safari_cache_db_real_sample_when_available(tmp_path):
    sample = Path("/tmp/public-forensic-corpus/git/w0h1v__nixcavate/test_files/web-cache/Cache.db")
    if not sample.exists():
        import pytest
        pytest.skip("public Safari Cache.db sample unavailable")
    from macdfir_sidecar.safari_forensics import parse_safari_cache_db
    rows = parse_safari_cache_db(sample, str(sample), tmp_path)
    assert len(rows) == 3
    entry = next(row for row in rows if row["url"] == "https://example.com/a.js")
    assert entry["status_code"] == 200
    assert entry["content_type"] == "text/html"
    assert entry["response_headers"]["Set-Cookie"] == "PLANTED-SET-COOKIE=1"
    assert entry["body_bytes"] == 120
    assert entry["body_export_path"] and Path(entry["body_export_path"]).read_bytes().startswith(b"PLANTED-BODY")


def test_safari_history_real_schema_variants_when_available():
    root = Path("/tmp/public-forensic-corpus/git/macfor-io__macfor-community/testdata/safari")
    if not (root / "History.db").exists():
        import pytest
        pytest.skip("public Safari History samples unavailable")
    from macdfir_sidecar.safari_forensics import parse_safari_history_db
    rows = parse_safari_history_db(root / "History.db", str(root / "History.db"))
    assert len(rows) == 14
    assert rows[0]["url"] == "https://www.google.com/search?q=golang+tutorial"
    assert rows[0]["timestamp_utc"] == "2024-01-15T10:00:00+00:00"
    unicode_rows = parse_safari_history_db(root / "History_unicode.db", str(root / "History_unicode.db"))
    assert len(unicode_rows) == 6
    assert any("プログラミング言語" in row["url"] for row in unicode_rows)
    large_rows = parse_safari_history_db(root / "History_large.db", str(root / "History_large.db"))
    assert len(large_rows) == 1000


def test_safari_bookmarks_and_downloads_real_samples_when_available():
    root = Path("/tmp/public-forensic-corpus/git/macfor-io__macfor-community/testdata/safari")
    if not (root / "Bookmarks.plist").exists():
        import pytest
        pytest.skip("public Safari plist samples unavailable")
    from macdfir_sidecar.safari_forensics import parse_safari_plist
    bookmarks = parse_safari_plist(root / "Bookmarks.plist", str(root / "Bookmarks.plist"))
    assert len(bookmarks) == 7
    assert bookmarks[0]["title"] == "GitHub"
    reading = next(row for row in bookmarks if row["folder"] == "com.apple.ReadingList")
    assert reading["reading_list_preview"]
    downloads = parse_safari_plist(root / "Downloads.plist", str(root / "Downloads.plist"))
    assert len(downloads) == 3
    assert downloads[0]["download_path"].endswith("claude-code-v1.0.0.zip")
    assert downloads[0]["bytes_so_far"] == downloads[0]["total_bytes"] == 5242880


def test_safari_session_extensions_and_topsites_real_samples_when_available():
    root = Path("/tmp/public-forensic-corpus/git/macfor-io__macfor-community/testdata/safari")
    if not (root / "LastSession.plist").exists():
        import pytest
        pytest.skip("public Safari session samples unavailable")
    from macdfir_sidecar.safari_forensics import parse_safari_plist
    extensions = parse_safari_plist(root / "Extensions.plist", str(root / "Extensions.plist"))
    session = parse_safari_plist(root / "LastSession.plist", str(root / "LastSession.plist"))
    top = parse_safari_plist(root / "TopSites.plist", str(root / "TopSites.plist"))
    assert len(extensions) == 3 and extensions[0]["bundle_identifier"] == "com.agilebits.onepassword-safari"
    assert len(session) == 4 and session[0]["url"] == "https://github.com"
    assert session[1]["selected_tab"] is True
    assert len(top) == 4 and any(row["built_in"] for row in top)

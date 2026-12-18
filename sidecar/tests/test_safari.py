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

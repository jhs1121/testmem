import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.log_correlation import scan_log_correlation


def test_sqli_not_equal_ascii_inference(tmp_path):
    values = [int(value) for value in b"clag{test_flag}".decode().encode()]
    assert values
    text = "\n".join(f"SELECT x))!={value}" for value in values)
    path = tmp_path / "access.log"
    path.write_text(text, encoding="utf-8")
    rows, summary = scan_log_correlation(path)
    row = next(item for item in rows if item.get("kind") == "sqli_ascii_inference")
    assert row["decoded_text"] == "clag{test_flag}"
    assert row["normalized_flag_candidates"] == ["flag{test_flag}"]
    assert summary["sqli_ascii_inference_files"] == 1

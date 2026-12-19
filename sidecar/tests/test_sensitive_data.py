import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.sensitive_data import scan_sensitive_data


def test_sensitive_data_batch_hashes(tmp_path):
    path = tmp_path / "mixed.txt"
    path.write_text("noise a@example.com 192.0.2.10 13800138000 123456789012345 more b@example.org 10.0.0.1 13900139000 1234567890123456", encoding="utf-8")
    rows, summary = scan_sensitive_data(path)
    assert summary["email_count"] == 2
    assert summary["ipv4_count"] == 2
    assert summary["phone_or_id_11_15_count"] == 3
    assert summary["long_digit_15_18_count"] == 2
    assert summary["email_md5"] == hashlib.md5(b"a@example.com,b@example.org").hexdigest()
    assert rows[0]["kind"] == "sensitive_data_batch_summary"
    assert sum(row["kind"] == "sensitive_data_file_summary" for row in rows) == 1

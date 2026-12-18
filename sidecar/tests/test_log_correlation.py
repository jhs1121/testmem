import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.log_correlation import scan_log_correlation


def test_access_log_audit_request_correlation(tmp_path):
    (tmp_path / "access.log").write_text(
        '192.0.2.44 - - [18/Oct/2026:09:18:31 +0800] "GET /exports/42.zip HTTP/1.1" 200 2048 "-" "TrainingBrowser/1.0" rid=r-103\n',
        encoding="utf-8",
    )
    (tmp_path / "audit.jsonl").write_text(
        json.dumps({"timestamp": "2026-10-18T01:18:31Z", "event": "download_completed", "user": "trainee", "client_ip": "192.0.2.44", "request_id": "r-103", "file_name": "case_notes.zip"}) + "\n",
        encoding="utf-8",
    )

    rows, summary = scan_log_correlation(tmp_path)

    assert summary["correlated_requests"] == 1
    candidates = [row for row in rows if row.get("kind") == "download_answer_candidate"]
    assert candidates[0]["flag_format_candidate"] == "flag{192.0.2.44_091831}"
    assert candidates[0]["evidence"]["access_log"]["line_number"] == 1

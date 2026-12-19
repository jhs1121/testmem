import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

from macdfir_sidecar.windows_worker import analyze_mft_timestamp_discrepancies


def test_mft_timestamp_discrepancy_prioritizes_created_time_lead_without_copy_noise():
    rows = [
        {
            "record_number": 39,
            "path": "cover.txt",
            "name": "cover.txt",
            "standard_created": "1980-01-01T07:00:00+00:00",
            "filename_created": "2025-03-21T20:55:15.972632+00:00",
            "standard_modified": "2025-03-21T21:34:29.631539+00:00",
            "filename_modified": "2025-03-21T20:55:15.972632+00:00",
        },
        {
            "record_number": 55,
            "path": "ordinary-copy.txt",
            "name": "ordinary-copy.txt",
            "standard_created": "2025-03-21T20:59:21.940765+00:00",
            "filename_created": "2025-03-21T20:59:21.940765+00:00",
            "standard_modified": "2024-08-19T06:01:53.990940+00:00",
            "filename_modified": "2025-03-21T20:59:21.940765+00:00",
        },
    ]
    findings = analyze_mft_timestamp_discrepancies(rows)
    assert len(findings) == 1
    finding = findings[0]
    assert finding["name"] == "cover.txt"
    assert finding["severity"] == "high"
    assert finding["answer_candidate"] == "01/01/1980 07:00:00 AM"
    assert finding["record_offset"] == 39 * 1024
    assert finding["temporal_direction"] == "standard-earlier-than-filename"
    assert "lead rather than proof" in finding["manual_next_step"]


def test_public_nascon_timemachine_mft_exact_answer(tmp_path):
    pytest.importorskip("mft")
    source = Path("/tmp/public-forensic-corpus/git/saadbukhari00__Nascon-2025/Forensics/Timemachine/dist/challenge.$MFT")
    if not source.exists():
        return
    worker = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "windows_worker.py"
    subprocess.run([sys.executable, str(worker), str(source), str(tmp_path)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
    rows = [json.loads(line) for line in (tmp_path / "windows_mft_timestomp.jsonl").read_text().splitlines()]
    assert len(rows) == 1
    row = rows[0]
    assert row["name"] == "cover.txt"
    assert row["record_number"] == 39
    assert row["answer_candidate"] == "01/01/1980 07:00:00 AM"
    assert row["standard_created"] == "1980-01-01T07:00:00+00:00"
    assert row["filename_created"].startswith("2025-03-21T20:55:15")
    entries = [json.loads(line) for line in (tmp_path / "windows_mft_entries.jsonl").read_text().splitlines()]
    cover = next(row for row in entries if row.get("name") == "cover.txt")
    assert cover["standard_created"] == "1980-01-01T07:00:00+00:00"
    assert cover["filename_created"].startswith("2025-03-21")

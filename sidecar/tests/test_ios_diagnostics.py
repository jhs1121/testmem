import json

from macdfir_sidecar.mobile_apps import scan_mobile_root


def test_ios_ips_crash_report_projection(tmp_path):
    root = tmp_path / "diag"; root.mkdir()
    header = {"app_name": "Demo", "timestamp": "2024-01-02 03:04:05.00 +0800", "bundleID": "com.example.demo", "incident_id": "INC", "bug_type": "309", "os_version": "iPhone OS 17.0"}
    payload = {"osVersion": {"train": "iPhone OS 17.0", "build": "21A"}, "captureTime": "2024-01-02 03:04:04.00 +0800", "procName": "Demo", "exception": {"type": "EXC_CRASH", "signal": "SIGKILL"}, "termination": {"namespace": "FRONTBOARD", "code": 1, "reasons": ["watchdog"]}, "faultingThread": 0, "threads": [{"id": 1, "triggered": True, "frames": [{"imageIndex": 0, "symbol": "main", "symbolLocation": 12}]}], "usedImages": [{"name": "Demo", "path": "/app/Demo", "uuid": "u", "arch": "arm64", "base": 1, "size": 2}]}
    (root / "Demo.ips").write_text(json.dumps(header) + "\n" + json.dumps(payload))
    out = tmp_path / "out"; scan_mobile_root(root, out)
    rows = [json.loads(line) for line in (out / "mobile_app_specialized.jsonl").read_text().splitlines()]
    summary = next(row for row in rows if row.get("record_type") == "ios_crash_report_summary")
    frame = next(row for row in rows if row.get("record_type") == "ios_crash_frame")
    assert summary["bundle_id"] == "com.example.demo"
    assert summary["was_unlocked_since_boot"] == ""
    assert "Demo main" in frame["frame_text"]

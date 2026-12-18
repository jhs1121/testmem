import json

from macdfir_sidecar.mobile_apps import scan_mobile_root


def test_ios_hangtracer_and_spindump_projection(tmp_path):
    root = tmp_path / "diag"; root.mkdir()
    (root / "hangtracer_log.txt").write_text("2024-01-02 03:04:05.123 Df Demo[123:abc] [com.apple.hangtracer:] Hang detected: 1.25s (always-on hang reporting)\n")
    (root / "spindump.txt").write_text("Date/Time:        2024-01-02 03:04:06.000 +0800\nOS Version:       iPhone OS 17.0\nDuration:         2.00s\nProcess:          Demo [123]\nIdentifier:       com.example.demo\nVersion:          1.0\n  Thread 0xabc    DispatchQueue \"com.apple.main-thread\"(1)    8 samples\n")
    out = tmp_path / "out"; scan_mobile_root(root, out)
    rows = [json.loads(line) for line in (out / "mobile_app_specialized.jsonl").read_text().splitlines()]
    event = next(row for row in rows if row.get("record_type") == "ios_hangtracer_event")
    summary = next(row for row in rows if row.get("record_type") == "ios_spindump_summary")
    assert event["hang_seconds"] == 1.25
    assert summary["identifier"] == "com.example.demo"
    assert (out / "ios_hang_logs").exists()

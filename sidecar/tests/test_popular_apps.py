import json
import sqlite3

from macdfir_sidecar.mobile_apps import scan_mobile_root


def test_popular_chinese_app_database_and_behavior_log_projection(tmp_path):
    root = tmp_path / "phone"
    dbdir = root / "data/data/com.ss.android.ugc.aweme/databases"
    logdir = root / "data/data/com.ss.android.ugc.aweme/files/applog_v2/queue"
    dbdir.mkdir(parents=True); logdir.mkdir(parents=True)
    db = dbdir / "pcache.db"
    conn = sqlite3.connect(db)
    conn.execute("create table search_history(keyword text,search_time int)")
    conn.execute("insert into search_history values(?,?)", ("forensic keyword", 1700000000000))
    conn.commit(); conn.close()
    (logdir / "events.log").write_text(json.dumps({"event": "video_play", "timestamp": 1700000000000, "params": {"aweme_id": "1"}}) + "\n")
    out = tmp_path / "out"; scan_mobile_root(root, out)
    rows = [json.loads(line) for line in (out / "mobile_app_specialized.jsonl").read_text().splitlines()]
    dbrow = next(row for row in rows if row.get("record_type") == "douyin_sqlite_row")
    assert dbrow["values"]["keyword"] == "forensic keyword"
    assert dbrow["timestamp_utc_guess"].startswith("2023-11-14")
    event = next(row for row in rows if row.get("record_type") == "douyin_behavior_event")
    assert event["event_name"] == "video_play"
    assert event["params_sha256"]

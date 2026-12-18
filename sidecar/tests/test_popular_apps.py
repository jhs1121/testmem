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


def test_douyin_aweme_id_projection(tmp_path):
    root = tmp_path / "phone"
    cache = root / "data/user/0/com.ss.android.ugc.aweme/cache/aweme_video_cache"
    cache.mkdir(parents=True)
    aweme = (1700000000000 - 1262304000000) << 22
    (cache / f"{aweme}.mp4").write_bytes(b"video")
    out = tmp_path / "out"
    scan_mobile_root(root, out)
    rows = [json.loads(line) for line in (out / "mobile_app_specialized.jsonl").read_text().splitlines()]
    row = next(item for item in rows if item.get("record_type") == "douyin_aweme_id_evidence")
    assert row["aweme_id"] == str(aweme)
    assert row["approximate_publish_time_utc"].startswith("2023-11-14")


def test_popular_app_blob_schema_less_projection(tmp_path):
    root = tmp_path / "phone"
    appdir = root / "data/user/0/com.eg.android.AlipayGphone/databases"
    appdir.mkdir(parents=True)
    import sqlite3
    conn = sqlite3.connect(appdir / "socialChat_123.db")
    conn.execute("create table chatmsg(msg blob)")
    conn.execute("insert into chatmsg values(?)", (b"\x0a\x05hello",))
    conn.commit(); conn.close()
    out = tmp_path / "out"
    scan_mobile_root(root, out)
    rows = [json.loads(line) for line in (out / "mobile_app_specialized.jsonl").read_text().splitlines()]
    row = next(item for item in rows if item.get("record_type") == "alipay_sqlite_row")
    blob = row["values"]["msg"]
    assert blob["protobuf_schema_less"] is True
    assert "hello" in blob["protobuf_text_values"]


def test_popular_app_semantic_search_projection(tmp_path):
    root = tmp_path / "phone"
    appdir = root / "data/user/0/com.sankuai.meituan/databases"
    appdir.mkdir(parents=True)
    import sqlite3
    conn = sqlite3.connect(appdir / "searchhistory.db")
    conn.execute("create table search_history(keyword text, search_time integer)")
    conn.execute("insert into search_history values('火锅店',1700000000000)")
    conn.commit(); conn.close()
    out = tmp_path / "out"; scan_mobile_root(root, out)
    rows = [json.loads(line) for line in (out / "mobile_app_specialized.jsonl").read_text().splitlines()]
    row = next(item for item in rows if item.get("record_type") == "meituan_semantic_event")
    assert "search-or-query" in row["semantic_categories"]
    assert row["key_facts"]["keyword"] == "火锅店"

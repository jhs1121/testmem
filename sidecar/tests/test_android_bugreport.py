import json

from macdfir_sidecar.mobile_apps import scan_mobile_root


def test_android_bugreport_targeted_projection(tmp_path):
    root = tmp_path / "extracted"; root.mkdir()
    (root / "bugreport-test.txt").write_text("""========================================================
== dumpstate: 2024-01-02 03:04:05
========================================================
Build fingerprint: 'example:16/test:user/release-keys'
Android SDK version: 34
[ro.boot.serialno]: [SERIAL]
[persist.sys.timezone]: [Asia/Shanghai]
DUMP OF SERVICE account:
User UserInfo{0:Owner:4c13}:
  Accounts: 1
    Account {name=person@example.test, type=com.example.auth}
  1,action_account_add,2024-01-01 01:02:03,10101,accounts,1
DUMP OF SERVICE user:
Users:
  UserInfo{10:Work Profile:8671931} serialNo=10 isPrimary=false parentId=0
    Type: android.os.usertype.profile.MANAGED
    Flags: 84822976 (INITIALIZED|PROFILE)
    State: RUNNING_LOCKED
DUMP OF SERVICE battery:
Current Battery Service state:
  status: 3
  level: 15
  scale: 100
""")
    out = tmp_path / "out"; scan_mobile_root(root, out)
    rows = [json.loads(line) for line in (out / "mobile_app_specialized.jsonl").read_text().splitlines()]
    assert next(row for row in rows if row.get("record_type") == "android_bugreport_account")["account_name"] == "person@example.test"
    user = next(row for row in rows if row.get("record_type") == "android_bugreport_user")
    assert user["user_id"] == "10" and user["state"] == "RUNNING_LOCKED"
    assert next(row for row in rows if row.get("record_type") == "android_bugreport_battery_state")["level"] == "15"
    assert (out / "android_bugreport_sections").exists()


def test_android_bugreport_zip_direct_projection(tmp_path):
    import zipfile
    archive = tmp_path / "bugreport-device.zip"
    text = "== dumpstate: 2024-01-02 03:04:05\nDUMP OF SERVICE account:\n    Account {name=zip@example.test, type=com.example.auth}\n"
    with zipfile.ZipFile(archive, "w") as zf: zf.writestr("Dump/dumpstate.txt", text)
    out = tmp_path / "out"; scan_mobile_root(archive, out)
    rows = [json.loads(line) for line in (out / "mobile_app_specialized.jsonl").read_text().splitlines()]
    row = next(item for item in rows if item.get("record_type") == "android_bugreport_account")
    assert row["account_name"] == "zip@example.test"
    assert "::Dump/dumpstate.txt" in row["source_file"]


def test_android_bugreport_sensor_media_projection(tmp_path):
    root = tmp_path / "extracted"; root.mkdir()
    (root / "bugreport-test.txt").write_text("""== dumpstate: 2024-01-02 03:04:05
DUMP OF SERVICE location:
      user 0:
        last location=Location[fused 12.345678,-45.678901 hAcc=25.0 et=+2h3m4s500ms]
  Event Log:
    11-02 08:30:00.123: passive provider [u0] enabled
DUMP OF SERVICE media.camera:
  11-02 09:30:30 : CONNECT device 0 client for package com.example.camera (PID 4321)
DUMP OF SERVICE audio:
11-02 08:52:56:782 rec start riid:-1 uid:10301 session:137 src:HOTWORD not silenced pack:
DUMP OF SERVICE sensorservice:
08:01:00 + 0x00000001 pid= 4321 uid=10300 samplingPeriod=   20000us batchingPeriod= 5000000us result=OK (sensor, package): (example_acc Accelerometer Non-wakeup, com.example.scanner)
""")
    out = tmp_path / "out"; scan_mobile_root(root, out)
    rows = [json.loads(line) for line in (out / "mobile_app_specialized.jsonl").read_text().splitlines()]
    assert next(row for row in rows if row.get("record_type") == "android_bugreport_location_state")["latitude"] == "12.345678"
    assert next(row for row in rows if row.get("record_type") == "android_bugreport_camera_event")["package"] == "com.example.camera"
    assert next(row for row in rows if row.get("record_type") == "android_bugreport_audio_event")["event_text"].startswith("rec start")
    assert next(row for row in rows if row.get("record_type") == "android_bugreport_sensor_registration")["package"] == "com.example.scanner"


def test_android_bugreport_usage_events_projection(tmp_path):
    root = tmp_path / "extracted"; root.mkdir()
    (root / "bugreport-test.txt").write_text("""== dumpstate: 2024-01-02 03:04:05
DUMP OF SERVICE usagestats:
user=0
  Last 24 hour events:
    time=1704154645000 type=ACTIVITY_RESUMED package=com.example.chat class=.Main flags=0x0 instance=1
------ CHECKIN USAGESTATS ------
user=0
  Last 24 hour events:
    time=2024-01-02 03:04:05 type=DEVICE_SHUTDOWN package=android flags=0x0
""")
    out = tmp_path / "out"; scan_mobile_root(root, out)
    rows = [json.loads(line) for line in (out / "mobile_app_specialized.jsonl").read_text().splitlines()]
    events = [row for row in rows if row.get("record_type") == "android_bugreport_usage_event"]
    assert len(events) == 2
    assert events[0]["timestamp_utc"].startswith("2024-01-02T00:17")
    assert events[1]["timestamp_utc"] == ""
    assert events[1]["event_type"] == "DEVICE_SHUTDOWN"


def test_android_bugreport_settings_change_projection(tmp_path):
    root = tmp_path / "extracted"; root.mkdir()
    (root / "bugreport-test.txt").write_text("""== dumpstate: 2024-01-02 03:04:05
DUMP OF SERVICE settings:
SECURE SETTINGS (user 0)
History (adb_enabled)
time:10-25 03:07:36.010 mode:update oldValue:0 newValue:1 package:com.android.shell caller:shell
""")
    out = tmp_path / "out"; scan_mobile_root(root, out)
    rows = [json.loads(line) for line in (out / "mobile_app_specialized.jsonl").read_text().splitlines()]
    row = next(item for item in rows if item.get("record_type") == "android_bugreport_setting_change")
    assert row["setting_name"] == "adb_enabled"
    assert row["new_value"] == "1"
    assert row["namespace"] == "secure"


def test_android_bugreport_boot_reason_projection(tmp_path):
    root = tmp_path / "extracted"; root.mkdir()
    (root / "bugreport-test.txt").write_text("""== dumpstate: 2024-01-02 03:04:05
[persist.sys.boot.reason.history]: [reboot,userrequested,1704153600]
""")
    out = tmp_path / "out"; scan_mobile_root(root, out)
    rows = [json.loads(line) for line in (out / "mobile_app_specialized.jsonl").read_text().splitlines()]
    row = next(item for item in rows if item.get("record_type") == "android_bugreport_boot_reason")
    assert row["reason"] == "reboot"
    assert row["sub_reason"] == "userrequested"
    assert row["timestamp_utc"].startswith("2024-01-02T00:00")

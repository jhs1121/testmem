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

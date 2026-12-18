import hashlib
import json
import sqlite3

from macdfir_sidecar.mobile_apps import scan_mobile_root


def test_legacy_android_gesture_and_pin_recovery(tmp_path):
    root = tmp_path / "phone"
    system = root / "data/system"
    system.mkdir(parents=True)
    (system / "gesture.key").write_bytes(hashlib.sha1(bytes([0, 1, 2, 3])).digest())
    salt_number = 123456789
    pin = "1337"
    salt = f"{salt_number & 0xffffffffffffffff:016x}".encode()
    digest = hashlib.sha1(pin.encode() + salt).hexdigest() + hashlib.md5(pin.encode() + salt).hexdigest()
    (system / "password.key").write_bytes(digest.encode())
    conn = sqlite3.connect(system / "locksettings.db")
    conn.execute("create table locksettings(name text,value text)")
    conn.execute("insert into locksettings values('lockscreen.password_salt',?)", (str(salt_number),))
    conn.commit(); conn.close()
    out = tmp_path / "out"; scan_mobile_root(root, out)
    rows = [json.loads(line) for line in (out / "mobile_app_specialized.jsonl").read_text().splitlines()]
    gesture = next(row for row in rows if row.get("artifact_kind") == "gesture.key")
    password = next(row for row in rows if row.get("artifact_kind") == "password.key")
    assert gesture["pattern"] == [0, 1, 2, 3]
    assert password["pin"] == "1337"
    assert password["cracked"] is True

import json

from macdfir_sidecar.mobile_apps import scan_mobile_root


def test_android_private_space_user_flags_projection(tmp_path):
    root = tmp_path / "phone"
    users = root / "data/system/users"
    users.mkdir(parents=True)
    (users / "userlist.xml").write_text('<users><user id="999" flags="1024" created="1700000000000"/></users>')
    (users / "999.xml").write_text('<user id="999" name="Private" flags="1024" serialNumber="999" created="1700000000000"/>')
    out = tmp_path / "out"; scan_mobile_root(root, out)
    rows = [json.loads(line) for line in (out / "mobile_app_specialized.jsonl").read_text().splitlines()]
    profile = next(row for row in rows if row.get("record_type") == "android_user_profile")
    assert "CLONE_PROFILE" in profile["flag_interpretations"]
    assert "possible-oem-private-second-space-id-heuristic" in profile["flag_interpretations"]
    assert profile["created_utc"].startswith("2023-11-14")

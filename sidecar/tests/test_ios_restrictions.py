import base64
import hashlib
import json

from macdfir_sidecar.mobile_apps import scan_mobile_root


def test_ios_legacy_restrictions_pin_recovery_from_controlled_export(tmp_path):
    root = tmp_path / "phone"; root.mkdir()
    out = tmp_path / "out"; out.mkdir()
    pin = "1337"; salt = b"salt1234"
    key = hashlib.pbkdf2_hmac("sha1", pin.encode(), salt, 1000, 20)
    (out / "ios_keychain_decrypted_entries.json").write_text(json.dumps([{"acct": "restrictions", "RestrictionsPasswordKey": base64.b64encode(key).decode(), "RestrictionsPasswordSalt": base64.b64encode(salt).decode()}]))
    scan_mobile_root(root, out)
    rows = [json.loads(line) for line in (out / "mobile_app_specialized.jsonl").read_text().splitlines()]
    row = next(item for item in rows if item.get("record_type") == "ios_restrictions_password_recovery")
    assert row["pin"] == "1337"
    assert row["cracked"] is True
    assert row["key_sha256"]

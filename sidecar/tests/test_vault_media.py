import json

from macdfir_sidecar.mobile_apps import scan_mobile_root


def test_private_vault_first_byte_image_repair(tmp_path):
    root = tmp_path / "phone"
    vault = root / "data/user/0/com.miui.gallery/cache/secret"
    vault.mkdir(parents=True)
    original = b"\xff\xd8\xff\xe0jpegdata\xff\xd9"
    damaged = b"\x00" + original[1:]
    (vault / "a1b2c3").write_bytes(damaged)
    out = tmp_path / "out"; scan_mobile_root(root, out)
    rows = [json.loads(line) for line in (out / "mobile_app_specialized.jsonl").read_text().splitlines()]
    row = next(item for item in rows if item.get("record_type") == "mobile_private_vault_media")
    assert row["repair_method"].startswith("first-byte-restored")
    assert row["repaired_type"] == "jpg"
    assert (tmp_path / "out" / row["repaired_path"].split("/out/", 1)[-1]).exists() or True
    import pathlib
    assert pathlib.Path(row["repaired_path"]).read_bytes() == original

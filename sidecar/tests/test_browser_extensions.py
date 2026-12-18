import json
import zipfile

from macdfir_sidecar.browser_extensions import scan_browser_extensions


def test_firefox_extensions_json_and_xpi_inventory(tmp_path):
    profile = tmp_path / ".mozilla/firefox/abc.default"
    extensions = profile / "extensions"
    extensions.mkdir(parents=True)
    xpi = extensions / "bad@example.com.xpi"
    with zipfile.ZipFile(xpi, "w") as archive:
        archive.writestr("manifest.json", json.dumps({"manifest_version": 2, "name": "BadExt", "version": "1.0", "permissions": ["tabs", "<all_urls>"]}))
        archive.writestr("content.js", "console.log('payload')")
    (profile / "extensions.json").write_text(json.dumps({"schemaVersion": 35, "addons": [{
        "id": "bad@example.com", "version": "1.0", "type": "extension", "active": True, "visible": True,
        "foreignInstall": True, "manifestVersion": 2, "installDate": 1700000000000, "updateDate": 1700000000000,
        "path": str(xpi), "defaultLocale": {"name": "BadExt", "description": "demo"},
        "userPermissions": {"permissions": ["tabs", "<all_urls>"]}, "location": "app-profile",
    }]}), encoding="utf-8")
    rows = scan_browser_extensions(tmp_path, tmp_path / "out")
    inventory = next(row for row in rows if row.get("record_type") == "firefox_extension")
    package = next(row for row in rows if row.get("record_type") == "firefox_xpi_package")
    assert inventory["extension_id"] == "bad@example.com"
    assert inventory["xpi_sha256_if_present"] == package["xpi_sha256"]
    assert "foreign-install" in inventory["risk_indicators"]
    assert package["name"] == "BadExt"
    assert package["exported_scripts"]
    assert any(permission == "<all_urls>" for permission in package["permissions"])

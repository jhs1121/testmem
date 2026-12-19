import sys
import unittest

try:
    import evtx  # noqa: F401
except ImportError:
    raise unittest.SkipTest("evtx dependency unavailable")
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.windows_worker import analyze_browser_behavior


class BrowserBehaviorTest(unittest.TestCase):
    def test_cookie_history_gap_burst_and_download_risk(self):
        base = "2026-01-01T02:00:"
        history = [
            {"browser": "chromium", "timestamp": f"{base}{index:02d}+00:00", "url": "http://1.2.3.4/payload", "title": "payload", "typed_count": 1, "source_file": "History"}
            for index in range(8)
        ]
        downloads = [{"browser": "chromium", "url": "http://evil.example/setup.exe", "target_path": "C:/Users/u/Downloads/setup.exe", "danger_type": 1, "source_file": "History"}]
        cookies = [{"browser": "chromium", "host_key": ".hidden.example", "name": "sessionid", "expires": "2020-01-01T00:00:00+00:00", "is_secure": 0, "source_file": "Cookies"}, {"browser": "chromium", "host_key": ".login.microsoftonline.com", "name": "ESTSAUTH", "expires": "2027-01-01T00:00:00+00:00", "is_secure": 1, "encrypted_base64": "djEwAAAA", "source_file": "Cookies"}]
        rows = analyze_browser_behavior(history, downloads, cookies)
        kinds = {(row["kind"], row.get("anomaly", "")) for row in rows}
        self.assertIn(("browser_anomaly", "history_cleared_cookies_survive"), kinds)
        self.assertIn(("browser_anomaly", "burst_activity"), kinds)
        self.assertTrue(any(row["kind"] == "browser_download_risk" and "executable/script download type" in row["risk_reasons"] for row in rows))
        self.assertTrue(any(row["kind"] == "browser_history_risk" and "bare IP host" in row["risk_reasons"] for row in rows))
        cookie_row = next(row for row in rows if row["kind"] == "browser_cookie_classification")
        self.assertEqual(cookie_row["cookie_class"], "auth_or_session")
        self.assertIn("surviving pivot", next(row for row in rows if row.get("anomaly") == "history_cleared_cookies_survive")["manual_next_step"])
        identity = next(row for row in rows if row.get("anomaly") == "identity_session_cookie_present")
        self.assertEqual(identity["identity_provider"], "microsoft_entra")
        self.assertEqual(identity["cookie_name"], "ESTSAUTH")
        self.assertTrue(identity["encrypted"])
        self.assertIn("revoke server-side sessions", identity["manual_next_step"])


if __name__ == "__main__":
    unittest.main()

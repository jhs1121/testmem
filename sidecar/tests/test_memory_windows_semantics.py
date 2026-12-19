import unittest

from macdfir_sidecar.volatility import analyze_windows_memory_semantics


class MemoryWindowsSemanticsTest(unittest.TestCase):
    def test_microsoft_impersonating_service_path_is_flagged(self):
        rows, controlled = analyze_windows_memory_semantics(None, {
            "windows.svcscan.SvcScan": [{"Name": "Microsoft Updater", "Display": "Microsoft Updater", "Binary": '"C:\\Temp\\Microsoft Cache\\updater.exe"', "State": "SERVICE_STOPPED", "Start": "SERVICE_AUTO_START"}],
            "windows.registry.hashdump.Hashdump": [],
        })
        row = next(item for item in rows if item["kind"] == "memory_suspicious_windows_service")
        self.assertEqual(row["answer_candidate"], "C:\\Temp\\Microsoft Cache\\updater.exe")
        self.assertEqual(row["severity"], "critical")
        self.assertIn("does not prove autostart", row["manual_next_step"])
        self.assertEqual(controlled, [])

    def test_hashdump_exact_hash_is_controlled_not_redacted_row(self):
        rows, controlled = analyze_windows_memory_semantics(None, {
            "windows.svcscan.SvcScan": [],
            "windows.registry.hashdump.Hashdump": [{"User": "m.thorne", "rid": "1001", "nthash": "3716e9804c41b32fe09dcb2aa4c98071"}],
        })
        row = next(item for item in rows if item["kind"] == "memory_ntlm_hash_credential")
        self.assertNotIn("3716e9804c41b32fe09dcb2aa4c98071", str(row))
        self.assertEqual(controlled[0]["nt_hash"], "3716e9804c41b32fe09dcb2aa4c98071")


if __name__ == "__main__":
    unittest.main()

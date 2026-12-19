import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.binary_forensics import infer_binary_behavior, scan_binary

FIXTURE = Path("/tmp/public-forensic-corpus/git/salmontts__DEADWEIGHT-Forensic-System-Purge/deadweight.exe")


class PeImportTlsTest(unittest.TestCase):
    @unittest.skipUnless(FIXTURE.exists(), "public PE fixture unavailable")
    def test_real_pe_import_table_and_tls_callbacks_are_decoded(self):
        result = scan_binary(FIXTURE, max_strings=20000)
        rows = result["rows"]
        imports = [row for row in rows if row.get("kind") == "pe_import"]
        functions = {function.get("name") for row in imports for function in row.get("functions", [])}
        self.assertGreaterEqual(len(imports), 8)
        self.assertIn("CreateToolhelp32Snapshot", functions)
        self.assertIn("OpenProcess", functions)
        tls = [row for row in rows if row.get("kind") == "pe_tls_callbacks"]
        self.assertTrue(tls)
        self.assertGreaterEqual(tls[0]["callback_count"], 1)
        behavior = next(row for row in rows if row.get("kind") == "binary_behavior_inference")
        self.assertTrue(behavior["tls_callbacks_present"])
        self.assertIn("before main", behavior["manual_next_step"])

    def test_remote_thread_import_chain_is_critical_inference(self):
        names = ["CreateToolhelp32Snapshot", "OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "ExitProcess"]
        rows = [{"kind": "pe_import", "functions": [{"name": name} for name in names]}, {"kind": "pe_tls_callbacks", "callback_count": 1}]
        output = infer_binary_behavior(rows, ["notepad.exe"])
        self.assertEqual(output[0]["severity"], "critical")
        self.assertEqual(output[0]["probable_targets"], ["notepad.exe"])
        self.assertIn("shellcode buffer size", output[0]["manual_next_step"])


if __name__ == "__main__":
    unittest.main()

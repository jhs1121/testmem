import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.office_worker import analyze_vba_code


class OfficeVbaTest(unittest.TestCase):
    def test_split_base64_xor_payload(self):
        code = '''
Dim p1, p2, p3, p4
p1 = "aX5s"
p2 = "UU1N"
p3 = "T1B1R0tJ"
p4 = "WEV1Q1l1TF9EVw=="
encoded_payload = p1 & p2 & p3 & p4
'''.replace("Q1l1", "Q1l1")
        rows = analyze_vba_code(code, "Module1", "test.docm")
        joined = [row for row in rows if row["kind"] == "vba_joined_string"]
        xor_rows = [row for row in rows if row["kind"] == "vba_xor_candidate"]
        self.assertTrue(joined)
        self.assertTrue(any("CTF{ggez_macro_is_fun}" in row.get("decoded_preview", "") for row in xor_rows))


if __name__ == "__main__":
    unittest.main()

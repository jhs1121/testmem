import base64
import os
import tempfile
import unittest
import hashlib
from pathlib import Path

from macdfir_sidecar.sqlcipher import decrypt_sqlcipher_auto, is_probable_sqlcipher, sqlcipher_passphrase_candidates

FIXTURE_B64 = """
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
UVJO81J32M4g68yRB62Tq5o=
"""


class SQLCipherTest(unittest.TestCase):
    def write_fixture(self, directory: str) -> Path:
        path = Path(directory) / "encrypted.db"
        path.write_bytes(base64.b64decode(FIXTURE_B64))
        return path

    def test_detects_high_entropy_sqlcipher_database(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_fixture(directory)
            probable, metadata = is_probable_sqlcipher(path)
            self.assertTrue(probable)
            self.assertGreater(metadata["first_page_entropy"], 7.4)

    def test_decrypts_sqlcipher4_default_database(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_fixture(directory)
            result = decrypt_sqlcipher_auto(path, Path(directory) / "out", passphrase="secret")
            self.assertEqual(result["status"], "decrypted")
            self.assertEqual(result["selected"]["profile"], "sqlcipher4-default-p4096")
            self.assertGreaterEqual(result["selected"]["table_count"], 1)


    def test_decrypts_legacy_wechat_no_hmac_profile(self):
        try:
            from Crypto.Cipher import AES
        except ImportError:
            self.skipTest("pycryptodome unavailable")
        with tempfile.TemporaryDirectory() as directory:
            page_size = 1024
            plaintext = bytearray(page_size * 2)
            plaintext[:16] = b"SQLite format 3\x00"
            plaintext[16:18] = page_size.to_bytes(2, "big")
            plaintext[18:24] = b"\x01\x01\x00\x40\x20\x20"
            plaintext[100] = 0x0D
            plaintext[page_size + 100] = 0x0D
            passphrase = "abc1234"
            encrypted = bytearray()
            for page_index in range(2):
                salt = bytes([page_index + 1]) * 16
                iv = bytes([page_index + 2]) * 16
                key = hashlib.pbkdf2_hmac("sha1", passphrase.encode(), salt, 4000, 32)
                start = 16 if page_index == 0 else 0
                plain_body = bytes(plaintext[page_index * page_size + start:(page_index + 1) * page_size - 16])
                encrypted += (salt if page_index == 0 else b"") + AES.new(key, AES.MODE_CBC, iv).encrypt(plain_body) + iv
            path = Path(directory) / "EnMicroMsg.db"
            path.write_bytes(bytes(encrypted))
            result = decrypt_sqlcipher_auto(path, Path(directory) / "out", passphrase=passphrase)
            self.assertEqual(result["status"], "decrypted")
            self.assertEqual(result["selected"]["profile"], "android-wechat-legacy-no-hmac-p1024")
            output = Path(result["selected"]["output_path"]).read_bytes()
            self.assertEqual(output[:16], b"SQLite format 3\x00")
            self.assertEqual(output[16:1008], bytes(plaintext[16:1008]))

    def test_wechat_imei_uin_key_derivation_candidates(self):
        values = [value for value, _ in sqlcipher_passphrase_candidates("123456789012345:987654321")]
        derivations = [derivation for _, derivation in sqlcipher_passphrase_candidates("123456789012345:987654321")]
        self.assertIn("wechat-md5-imei-uin-first7", derivations)
        self.assertEqual(len(values[1]), 7)


if __name__ == "__main__":
    unittest.main()

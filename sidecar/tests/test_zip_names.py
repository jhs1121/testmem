import unittest

from macdfir_sidecar.zip_names import zip_member_display_name


class ZipNamesTest(unittest.TestCase):
    def test_gbk_zip_filename_is_recovered(self):
        mangled = "人工智能检材/".encode("gb18030").decode("cp437")
        self.assertEqual(zip_member_display_name(mangled), "人工智能检材/")

    def test_ascii_and_utf8_names_are_unchanged(self):
        self.assertEqual(zip_member_display_name("evidence/file.txt"), "evidence/file.txt")
        self.assertEqual(zip_member_display_name("证据/文件.txt"), "证据/文件.txt")


if __name__ == "__main__":
    unittest.main()

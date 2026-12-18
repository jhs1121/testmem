import shutil
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import connect, create_case
from macdfir_sidecar.evidence import import_evidence
from macdfir_sidecar.memory_carve import run_memory_carve


class MemoryCarveTest(unittest.TestCase):
    def test_dkom_self_link_and_root_blob(self):
        root = Path("/tmp/macdfir-memory-carve-unit")
        shutil.rmtree(root, ignore_errors=True)
        root.mkdir()
        image = bytearray(0x5000)
        process_offset = 0x1000
        struct.pack_into("<15s", image, process_offset + 0x174, b"evil.exe\x00")
        struct.pack_into("<I", image, process_offset + 0xBC, 1337)
        entry_address = 0x80000000 + process_offset + 0xC0
        struct.pack_into("<II", image, process_offset + 0xC0, entry_address, entry_address)
        flag = b"flag{dkom-test}"
        key = 0x41
        encoded = bytes(byte ^ key for byte in flag)
        struct.pack_into("<4sIII", image, 0x3000, b"ROOT", 1337, key, len(encoded))
        image[0x3010:0x3010 + len(encoded)] = encoded
        memory_path = root / "memory.raw"
        memory_path.write_bytes(image)
        create_case(str(root / "case"), "memory")
        evidence = import_evidence(str(root / "case"), str(memory_path), "memory")
        result = run_memory_carve(str(root / "case"), evidence["id"])
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["hidden_processes"], ["evil.exe"])
        self.assertEqual(result["flags"], ["flag{dkom-test}"])
        conn = connect(str(root / "case"))
        row_count = conn.execute("SELECT SUM(row_count) FROM artifacts WHERE artifact_type='memory_carve'").fetchone()[0]
        self.assertGreaterEqual(row_count, 3)
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

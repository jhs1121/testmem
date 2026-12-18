import shutil
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import create_case
from macdfir_sidecar.evidence import detect_evidence_type, import_evidence
from macdfir_sidecar.vehicle import run_vehicle_scan


class VehicleForensicsTest(unittest.TestCase):
    def test_candump_detection_and_uds_scan(self):
        root = Path("/tmp/macdfir-vehicle-unit")
        shutil.rmtree(root, ignore_errors=True)
        root.mkdir()
        log = root / "candump.log"
        lines = []
        for index in range(12):
            lines.append(f"(1700000000.{index:06d}) can0 7E0#02271{index % 10}0000000000")
            lines.append(f"(1700000001.{index:06d}) can0 7E8#06671{index % 10}1122334455")
        lines.append("(1700000002.000000) can0 123#0102030405060708")
        log.write_text("\n".join(lines) + "\n", encoding="utf-8")
        detected, _ = detect_evidence_type(log)
        self.assertEqual(detected, "vehicle_can_log")
        create_case(str(root / "case"), "vehicle")
        evidence = import_evidence(str(root / "case"), str(log), "candump")
        result = run_vehicle_scan(str(root / "case"), evidence["id"])
        self.assertEqual(result["frames"], 25)
        self.assertEqual(result["uds_frames"], 24)
        self.assertGreaterEqual(len(result["artifacts"]), 3)
        shutil.rmtree(root, ignore_errors=True)

    def test_multiframe_ascii_vin_reassembly(self):
        root = Path("/tmp/macdfir-vehicle-vin-unit")
        shutil.rmtree(root, ignore_errors=True)
        root.mkdir()
        log = root / "candump.log"
        fragments = {
            0: bytes.fromhex("0000000004000013"),
            1: b"\x01JHMFA3%",
            2: b"\x026229S09",
            3: b"\x0313849\x00\x0d",
        }
        lines = []
        for cycle in range(12):
            for sequence in (0, 1, 2, 3):
                lines.append(f"(1700000100.{cycle * 4 + sequence:06d}) vcan0 40C#{fragments[sequence].hex()}")
        log.write_text("\n".join(lines) + "\n", encoding="utf-8")
        create_case(str(root / "case"), "vehicle")
        evidence = import_evidence(str(root / "case"), str(log), "candump")
        result = run_vehicle_scan(str(root / "case"), evidence["id"])
        rows = result["multiframe_ascii_rows"]
        self.assertEqual(rows[0]["assembled_text"], "JHMFA3%6229S0913849")
        self.assertTrue(rows[0]["vin_like"])
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

import shutil
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import create_case, connect
from macdfir_sidecar.evidence import import_evidence
from macdfir_sidecar.triage import triage_evidence


class DroneForensicsTest(unittest.TestCase):
    def analyze(self, path, label):
        root = Path("/tmp/macdfir-drone-unit")
        shutil.rmtree(root, ignore_errors=True)
        root.mkdir()
        create_case(str(root / "case"), "drone")
        evidence = import_evidence(str(root / "case"), str(path), label)
        result = triage_evidence(str(root / "case"), evidence["id"], execute=True)
        self.assertFalse(result["errors"])
        conn = connect(str(root / "case"))
        text = "\n".join(Path(row[0]).read_text(encoding="utf-8", errors="replace") for row in conn.execute("SELECT storage_path FROM artifacts") if Path(row[0]).exists())
        shutil.rmtree(root, ignore_errors=True)
        return evidence["evidence_type"], text

    def test_dataflash_text_gps(self):
        path = Path("/tmp/macdfir-drone-unit.log")
        path.write_text(
            "FMT, 129, 89, GPS, BIHBcLLeeEefI, TimeUS,Status,GMS,GWk,NSats,HDop,Lat,Lng,Alt,Spd,GCrs,VZ,U\n"
            "GPS, 1000000,1,1200,2024,12,0.8,473001234,85567890,100.5,3.2,90.0,0.1,1\n",
            encoding="utf-8",
        )
        evidence_type, text = self.analyze(path, "log")
        self.assertEqual(evidence_type, "drone_log")
        self.assertIn("47.3001234", text)
        path.unlink(missing_ok=True)

    def test_legacy_dji_flightrecord_real_sample_when_available(self):
        sample = Path("/tmp/public-forensic-corpus/git/wakawakalululu__DroneXtract/test-data/TXT-Files/DJIFlightRecord_2016-09-26_[14-55-58].txt")
        if not sample.exists():
            self.skipTest("public DJI FlightRecord corpus sample unavailable")
        from macdfir_sidecar.drone import scan_drone_evidence
        result = scan_drone_evidence(sample, max_rows=4000, worker_output_dir=Path("/tmp/macdfir-dji-worker-test"))
        self.assertEqual(result["summary"]["rows"], 3310)
        self.assertEqual(result["summary"]["position_rows"], 3310)
        self.assertEqual(result["telemetry_rows"][0]["osd_gps_num"], 11)
        self.assertAlmostEqual(result["telemetry_rows"][-1]["osd_fly_time"], 358.4, places=1)


    def test_mavlink_gps_raw_int(self):
        payload = struct.pack("<QiiiHHHHBB", 1000000, int(47.3001234e7), int(8.556789e7), 100000, 10, 20, 30, 40, 3, 12)
        frame = bytes([0xFE, len(payload), 0, 1, 1, 24]) + payload + b"\0\0"
        path = Path("/tmp/macdfir-drone-unit.tlog")
        path.write_bytes(frame)
        evidence_type, text = self.analyze(path, "tlog")
        self.assertEqual(evidence_type, "drone_log")
        self.assertIn("GPS_RAW_INT", text)
        self.assertIn("47.3001234", text)
        path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()

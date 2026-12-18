import bz2
import io
import json
import lzma
import os
import plistlib
import sqlite3
import stat
import subprocess
import tempfile
import time
import unittest
import struct
import tarfile
import zlib
import zipfile
from pathlib import Path
from unittest.mock import patch

from macdfir_sidecar.ai_agent import ask_ai
from macdfir_sidecar.analysis import build_search_index, build_timeline, export_artifact, generate_report, parse_timestamp, process_tree, reset_analysis, search_case, timeline_summary
from macdfir_sidecar.android_backup import extract_android_backup
from macdfir_sidecar.android_live import run_android_live_scan
from macdfir_sidecar.network import run_network_analysis
from macdfir_sidecar.email_forensics import run_email_forensics
from macdfir_sidecar.archive_extract import extract_archive
from macdfir_sidecar.background import start_background_task
from macdfir_sidecar.casepack import export_case, import_case
from macdfir_sidecar.db import connect, create_case, get_case_id, utc_now
from macdfir_sidecar.detections import scan_detections
from macdfir_sidecar.disk import analysis_image_path, parse_fls, parse_partitions
from macdfir_sidecar.evidence import detect_evidence_type, import_evidence, list_evidence, remove_evidence, verify_evidence
from macdfir_sidecar.filetools import carve_evidence
from macdfir_sidecar.findings import add_finding
from macdfir_sidecar.git_forensics import run_git_forensics
from macdfir_sidecar.ioc import competition_highlights, entity_correlations, extract_iocs, scan_bytes, valid_btc_address, valid_cn_id_card
from macdfir_sidecar.jobs import list_jobs
from macdfir_sidecar.jobs import create_job, update_job
from macdfir_sidecar.leapp import input_type_for_evidence
from macdfir_sidecar.linux_artifacts import run_linux_artifact_scan, scan_linux_root
from macdfir_sidecar.media_analysis import run_media_analysis
from macdfir_sidecar.mysql_forensics import parse_binlog, run_mysql_forensics
from macdfir_sidecar.zeek import parse_zeek_log, run_zeek_scan
from macdfir_sidecar.memnixfs import rows_from_export_file
from macdfir_sidecar.mobile_apps import run_mobile_app_scan
from macdfir_sidecar.mobile_zip_scan import run_mobile_zip_scan
from macdfir_sidecar.mobile_acquisition import run_mobile_acquisition_metadata
from macdfir_sidecar.mvtscan import rows_from_json
from macdfir_sidecar.offlinepack import export_toolchain_package, import_toolchain_package
from macdfir_sidecar.plist_scan import run_plist_scan
from macdfir_sidecar.toolchain import tool_python
from macdfir_sidecar.windows_artifacts import run_windows_artifact_scan
from macdfir_sidecar.windows_behavior import build_windows_behavior
from macdfir_sidecar.reverse_analysis import run_reverse_analysis
from macdfir_sidecar.rpc import handle
from macdfir_sidecar.sqlite_extract import extract_sqlite_database
from macdfir_sidecar.toolchain import list_tools
from macdfir_sidecar.triage import triage_evidence
from macdfir_sidecar.volatility import artifact_rows, discover_plugins, run_plugin


HELP_OUTPUT = """
usage: vol [options] PLUGIN

Plugins:
  PLUGIN
    banners.Banners     Attempts to identify banners
    windows.pslist.PsList  Lists processes
    mac.pslist.PsList      Lists mac processes
"""


class SidecarTest(unittest.TestCase):
    def test_case_and_evidence_import(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case = create_case(root / "case", "测试案件")
            self.assertEqual(case["name"], "测试案件")
            sample = root / "memory.raw"
            sample.write_bytes(b"memory")
            evidence = import_evidence(str(root / "case"), str(sample), "样本内存")
            self.assertEqual(evidence["evidence_type"], "memory_image")
            self.assertEqual(len(evidence["sha256"]), 64)
            verification = verify_evidence(str(root / "case"), evidence["id"])
            self.assertTrue(verification["matches"])
            sample.write_bytes(b"changed")
            verification = verify_evidence(str(root / "case"), evidence["id"])
            self.assertFalse(verification["matches"])

    def test_stale_background_job_reconciled(self):
        with tempfile.TemporaryDirectory() as tmp:
            case_path = Path(tmp) / "case"
            create_case(case_path, "后台恢复测试")
            conn = connect(case_path)
            case_id = get_case_id(conn)
            job_id = create_job(conn, case_id, "background:test.stale", None)
            update_job(conn, job_id, status="running", progress=5, message="running", result={"pid": 99999999})
            jobs = list_jobs(str(case_path))
            stale = next(row for row in jobs if row["id"] == job_id)
            self.assertEqual(stale["status"], "failed")
            self.assertIn("后台进程", stale["error"])


    def test_evidence_soft_remove_and_reset_analysis(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case_path = root / "case"
            create_case(case_path, "重置测试")
            source = root / "note.txt"
            source.write_text("flag{reset-test}", encoding="utf-8")
            evidence = import_evidence(case_path, str(source), "note")
            extract_iocs(str(case_path), evidence["id"])
            removed = remove_evidence(str(case_path), evidence["id"])
            self.assertTrue(removed["removed"])
            self.assertEqual(list_evidence(str(case_path)), [])
            self.assertEqual(len(list_evidence(str(case_path), include_removed=True)), 1)
            reset = reset_analysis(str(case_path))
            self.assertGreaterEqual(reset["artifacts"], 1)
            conn = connect(case_path)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0], 1)


    def test_job_detail_and_audit_rpc_methods(self):
        with tempfile.TemporaryDirectory() as tmp:
            case_path = Path(tmp) / "case"
            create_case(case_path, "审计测试")
            conn = connect(case_path)
            case_id = get_case_id(conn)
            job_id = create_job(conn, case_id, "test:job", None)
            update_job(conn, job_id, status="completed", progress=100, message="done", result={"rows": 3})
            detail = handle({"method": "jobs.detail", "params": {"case_path": str(case_path), "job_id": job_id}})["result"]
            self.assertEqual(detail["result"]["rows"], 3)
            audit_rows = handle({"method": "audit.list", "params": {"case_path": str(case_path), "limit": 10}})["result"]
            self.assertTrue(any(row["action"] == "case.create" for row in audit_rows))


    def test_ios_backup_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            backup = Path(tmp) / "backup"
            backup.mkdir()
            (backup / "Manifest.db").write_bytes(b"sqlite")
            evidence_type, metadata = detect_evidence_type(backup)
            self.assertEqual(evidence_type, "ios_backup")
            self.assertEqual(metadata["layout"], "itunes_backup")
            android_backup = Path(tmp) / "backup.ab"
            android_backup.write_bytes(b"ANDROID BACKUP\n")
            self.assertEqual(detect_evidence_type(android_backup)[0], "android_backup")
            androidqf = Path(tmp) / "androidqf"
            androidqf.mkdir()
            (androidqf / "acquisition.json").write_text("{}", encoding="utf-8")
            self.assertEqual(detect_evidence_type(androidqf)[0], "androidqf_acquisition")

    def test_network_capture_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            capture = Path(tmp) / "capture.pcap"
            capture.write_bytes(b"pcap")
            evidence_type, metadata = detect_evidence_type(capture)
            self.assertEqual(evidence_type, "network_capture")
            self.assertEqual(metadata["extension"], ".pcap")

    def test_ics_protocol_metadata_extraction(self):
        network_python = Path.home() / ".macdfir/toolchain/venvs/network-tools/bin/python"
        if not network_python.exists():
            self.skipTest("network-tools 未安装")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            capture = root / "ics.pcap"
            generator = r'''
import sys
from scapy.all import IP, TCP, UDP, Raw, wrpcap
out=sys.argv[1]
topic=b"iot/valve"
payload=b"OPEN"
body=len(topic).to_bytes(2,"big")+topic+payload
mqtt=bytes([0x30,len(body)])+body
modbus=(1).to_bytes(2,"big")+b"\x00\x00"+(6).to_bytes(2,"big")+b"\x01\x05\x00\x02\xff\x00"
opc=b"HELF"+(8+24).to_bytes(4,"little")+b"opc.tcp://plc.local:4840\x00"
s7_header=b"\x32\x01\x00\x00\x00\x01\x00\x08\x00\x00"
s7_data=b"\x03\x00"+(4+3+len(s7_header)).to_bytes(2,"big")+b"\x02\xf0\x80"+s7_header
mms_payload=b"\xa1\x0a\x80\x08IED_H10LD0"
mms_data=b"\x03\x00"+(4+3+len(mms_payload)).to_bytes(2,"big")+b"\x02\xf0\x80"+mms_payload
s7=b"\x03\x00\x00\x16\x11\xe0\x00\x00\x00\x01\x00\xc1\x02\x01\x00\xc2\x02\x01\x02\xc0\x01\x0a"+s7_data+mms_data
dnp=b"\x05\x64\x08\xc4\x04\x00\x02\x00\x00\x00\xe1\x01"
packets=[
 IP(src="10.0.0.2",dst="10.0.0.10")/TCP(sport=40000,dport=1883,seq=1)/Raw(mqtt),
 IP(src="10.0.0.2",dst="10.0.0.11")/TCP(sport=40001,dport=502,seq=1)/Raw(modbus),
 IP(src="10.0.0.2",dst="10.0.0.12")/TCP(sport=40002,dport=4840,seq=1)/Raw(opc),
 IP(src="10.0.0.2",dst="10.0.0.13")/TCP(sport=40003,dport=102,seq=1)/Raw(s7),
 IP(src="10.0.0.2",dst="10.0.0.14")/UDP(sport=40004,dport=10201)/Raw(dnp),
]
wrpcap(out,packets)
'''
            subprocess.run([str(network_python), "-c", generator, str(capture)], check=True)
            case_path = root / "ics-case"
            create_case(str(case_path), "ics")
            evidence = import_evidence(str(case_path), str(capture), "ics pcap")
            result = run_network_analysis(str(case_path), evidence["id"])
            self.assertEqual(result["summary"]["ics_protocol_events"], 6)
            artifact_id = next(item["artifact_id"] for item in result["artifacts"] if item["name"] == "network_ics_protocols")
            rows = artifact_rows(str(case_path), artifact_id=artifact_id, limit=20)
            protocols = {row["protocol"] for row in rows}
            self.assertEqual(protocols, {"mqtt", "modbus_tcp", "opcua", "s7comm", "iec61850_mms", "dnp3"})
            mqtt_row = next(row for row in rows if row["protocol"] == "mqtt")
            self.assertEqual(mqtt_row["topic"], "iot/valve")
            modbus_row = next(row for row in rows if row["protocol"] == "modbus_tcp")
            self.assertEqual(modbus_row["function"], "write_single_coil")
            mms_row = next(row for row in rows if row["protocol"] == "iec61850_mms")
            self.assertIn("IED_H10LD0", mms_row.get("strings", []))

    def test_usb_hid_keyboard_recovery(self):
        network_python = Path.home() / ".macdfir/toolchain/venvs/network-tools/bin/python"
        if not network_python.exists():
            self.skipTest("network-tools 未安装")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            capture = root / "usb.pcap"
            generator = r'''
import sys
from scapy.all import Raw, PcapWriter
out=sys.argv[1]
def report(key):
    payload=bytes([0,0,key,0,0,0,0,0]) if key else bytes(8)
    header=(27).to_bytes(2,"little")+bytes(8)+bytes(4)+b"\x09\x00"+b"\x01"+(1).to_bytes(2,"little")+(5).to_bytes(2,"little")+bytes([0x81,1])+len(payload).to_bytes(4,"little")
    return Raw(header+payload)
frames=[]
for key in [4,0,5,0,6,0]:
    frames.append(report(key))
with PcapWriter(out,linktype=249) as writer:
    for frame in frames:
        writer.write(frame)
'''
            subprocess.run([str(network_python), "-c", generator, str(capture)], check=True)
            case_path = root / "usb-case"
            create_case(str(case_path), "usb")
            evidence = import_evidence(str(case_path), str(capture), "usb pcap")
            result = run_network_analysis(str(case_path), evidence["id"])
            self.assertEqual(result["summary"]["usb_hid_keyboard_streams"], 1)
            artifact_id = next(item["artifact_id"] for item in result["artifacts"] if item["name"] == "network_usb_hid")
            rows = artifact_rows(str(case_path), artifact_id=artifact_id, limit=10)
            self.assertEqual(rows[0]["typed_text"], "abc")
            self.assertEqual(rows[0]["key_presses"], 3)

    def test_fiveview_modbus_covert_channel_recovery(self):
        network_python = Path.home() / ".macdfir/toolchain/venvs/network-tools/bin/python"
        if not network_python.exists():
            self.skipTest("network-tools 未安装")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            capture = root / "modbus.5vw"
            generator = r'''
import sys,struct
from scapy.layers.l2 import Ether
from scapy.all import IP,TCP,Raw
out=sys.argv[1]
encoded=b"MZWGCZ33NVXWIYTVON6Q===="
data=bytearray(b"\xaa\xaa\xaa\xaa"+bytes(50))
payload=bytearray()
for index in range(0,len(encoded),2):
    value=int.from_bytes(encoded[index:index+2],"big")
    pdu=b"\x03"+(0).to_bytes(2,"big")+value.to_bytes(2,"big")
    payload.extend((index//2).to_bytes(2,"big")+b"\x00\x00"+(len(pdu)+1).to_bytes(2,"big")+b"\x01"+pdu)
frame=bytes(Ether()/IP(src="10.0.0.2",dst="10.0.0.10")/TCP(sport=4000,dport=502,seq=1)/Raw(bytes(payload)))
header=struct.pack("<IHHIIIIIII",0x3333EEEE,36,0x4000,0x80000000,0,len(frame),1,1700000000,0,0)
data.extend(header+frame)
open(out,"wb").write(data)
'''
            subprocess.run([str(network_python), "-c", generator, str(capture)], check=True)
            case_path = root / "fiveview-case"
            create_case(str(case_path), "fiveview")
            evidence = import_evidence(str(case_path), str(capture), "5view capture")
            result = run_network_analysis(str(case_path), evidence["id"])
            self.assertEqual(result["summary"]["capture_format"], "5view-converted")
            self.assertGreaterEqual(result["summary"]["ics_covert_channels"], 1)
            artifact_id = next(item["artifact_id"] for item in result["artifacts"] if item["name"] == "network_ics_covert")
            rows = artifact_rows(str(case_path), artifact_id=artifact_id, limit=10)
            self.assertEqual(rows[0]["decoded_text"], "flag{modbus}")

    def test_disk_and_encrypted_container_magic_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mbr = root / "usb-image.bin"
            data = bytearray(512)
            data[446 + 4] = 0x83
            data[510:512] = b"\x55\xaa"
            mbr.write_bytes(bytes(data))
            self.assertEqual(detect_evidence_type(mbr)[0], "disk_image")
            ext = root / "filesystem.bin"
            data = bytearray(4096)
            data[1080:1082] = b"\x53\xef"
            ext.write_bytes(bytes(data))
            self.assertEqual(detect_evidence_type(ext)[0], "disk_image")
            luks = root / "luks.bin"
            luks.write_bytes(b"LUKS\xba\xbe" + b"\x00" * 128)
            self.assertEqual(detect_evidence_type(luks)[0], "encrypted_container")
            veracrypt_candidate = root / "dir_volume"
            veracrypt_candidate.write_bytes(os.urandom(292 * 1024))
            detected, metadata = detect_evidence_type(veracrypt_candidate)
            self.assertEqual(detected, "encrypted_container")
            self.assertEqual(metadata["detection"], "high-entropy-heuristic")
            first = root / "SCHARDT.001"
            first.write_bytes(b"part-one-")
            (root / "SCHARDT.002").write_bytes(b"part-two")
            self.assertEqual(detect_evidence_type(first)[0], "disk_image")
            case_path = root / "multipart-case"
            create_case(str(case_path), "multipart")
            evidence = import_evidence(str(case_path), str(first), "multipart raw")
            converted, conversion = analysis_image_path(str(case_path), first, evidence["id"])
            self.assertTrue(conversion["multipart_raw"])
            self.assertEqual(converted.read_bytes(), b"part-one-part-two")

    def test_sqlite_magic_detection_and_table_extraction(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            database = root / "renamed.bin"
            source = sqlite3.connect(database)
            source.execute("CREATE TABLE messages(sender TEXT,body TEXT,created INTEGER)")
            source.execute("INSERT INTO messages VALUES('tester','sqlite flag{db-test}',1700000000)")
            source.commit()
            source.close()
            evidence_type, metadata = detect_evidence_type(database)
            self.assertEqual(evidence_type, "sqlite_database")
            logarchive = root / "system.logarchive"
            logarchive.mkdir()
            self.assertEqual(detect_evidence_type(logarchive)[0], "macos_logarchive")
            self.assertEqual(metadata["detection"], "magic")
            evtx = root / "Security.evtx"
            evtx.write_bytes(b"ElfFile\x00" + b"\x00" * 32)
            self.assertEqual(detect_evidence_type(evtx)[0], "windows_event_log")
            hive = root / "NTUSER.DAT"
            hive.write_bytes(b"regf" + b"\x00" * 32)
            self.assertEqual(detect_evidence_type(hive)[0], "windows_registry_hive")
            browser_db = root / "History"
            browser_conn = sqlite3.connect(browser_db)
            browser_conn.execute("CREATE TABLE urls(id INTEGER PRIMARY KEY,url TEXT)")
            browser_conn.commit()
            browser_conn.close()
            self.assertEqual(detect_evidence_type(browser_db)[0], "browser_history")
            case_path = root / "case"
            create_case(case_path, "sqlite测试")
            evidence = import_evidence(case_path, str(database), "数据库")
            result = extract_sqlite_database(str(case_path), evidence["id"])
            self.assertEqual(result["status"], "completed")
            self.assertEqual(result["table_count"], 1)
            rows = artifact_rows(str(case_path), artifact_id=result["artifacts"][0]["artifact_id"])
            self.assertEqual(rows[0]["body"], "sqlite flag{db-test}")
            preview = triage_evidence(str(case_path), evidence["id"])
            self.assertEqual(preview["category"], "database")

    def test_email_eml_and_timeline_parsing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            eml = root / "sample.eml"
            eml.write_bytes(
                b"From: Alice <alice@example.com>\r\nTo: bob@example.com\r\nSubject: Secret transfer\r\nDate: Tue, 21 Jun 2016 13:22:17 -0400\r\nMessage-ID: <m1@example.com>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nflag{email-test} meet at 10\r\n"
            )
            self.assertEqual(detect_evidence_type(eml)[0], "email_evidence")
            case_path = root / "email-case"
            create_case(str(case_path), "email")
            evidence = import_evidence(str(case_path), str(eml), "eml")
            result = run_email_forensics(str(case_path), evidence["id"])
            self.assertEqual(result["summary"]["messages"], 1)
            artifact_id = next(item["artifact_id"] for item in result["artifacts"] if item["name"] == "Email Messages")
            rows = artifact_rows(str(case_path), artifact_id=artifact_id, limit=5)
            self.assertEqual(rows[0]["subject"], "Secret transfer")
            self.assertEqual(rows[0]["from_address"], "alice@example.com")
            self.assertIn("flag{email-test}", rows[0]["body_preview"])
            timeline = build_timeline(str(case_path))
            self.assertEqual(timeline["row_count"], 1)
            self.assertEqual(parse_timestamp(rows[0]["date"]), "2016-06-21T17:22:17+00:00")

    def test_toolchain_manifests_load(self):
        tools = list_tools()
        ids = {tool["id"] for tool in tools}
        self.assertIn("volatility3", ids)
        self.assertIn("memprocfs", ids)
        self.assertIn("volatility3-linux-symbols", ids)
        self.assertIn("volatility3-mac-symbols", ids)
        self.assertIn("memnixfs", ids)
        self.assertIn("windows-artifacts", ids)

    def test_rpc_health(self):
        response = handle({"id": 1, "method": "health", "params": {}})
        self.assertTrue(response["ok"])
        self.assertEqual(response["result"]["service"], "macdfir-sidecar")

    def test_ioc_extraction(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case_path = root / "case"
            create_case(case_path, "IOC测试")
            sample = root / "sample.bin"
            sample.write_bytes(b"contact admin@example.com or visit https://evil.example.com flag{test}")
            evidence = import_evidence(str(case_path), str(sample), "样本")
            structured = root / "structured.jsonl"
            structured.write_text('{"message":"decoded flag{only-in-artifact}","phone":"13800138000"}\n', encoding="utf-8")
            conn = connect(case_path)
            conn.execute(
                "INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (1, evidence["id"], None, "test", "test", "structured", 1, str(structured), utc_now(), "{}"),
            )
            conn.commit()
            result = extract_iocs(str(case_path), evidence["id"])
            self.assertEqual(result["status"], "completed")
            rows = artifact_rows(str(case_path), evidence["id"])
            first_row = artifact_rows(str(case_path), artifact_id=result["artifact_id"], limit=1)
            second_row = artifact_rows(str(case_path), artifact_id=result["artifact_id"], limit=1, offset=1)
            self.assertNotEqual(first_row, second_row)
            values = {(row["type"], row["value"]) for row in rows if "type" in row and "value" in row}
            self.assertIn(("email", "admin@example.com"), values)
            self.assertIn(("flag", "flag{test}"), values)
            self.assertIn(("flag", "flag{only-in-artifact}"), values)
            self.assertIn(("phone_cn", "13800138000"), values)
            repeat = extract_iocs(str(case_path), evidence["id"])
            self.assertEqual(repeat["scanned_artifacts"], 0)
            repeat_rows = artifact_rows(str(case_path), artifact_id=repeat["artifact_id"])
            repeat_values = {(row["type"], row["value"]) for row in repeat_rows if "type" in row and "value" in row}
            self.assertIn(("flag", "flag{only-in-artifact}"), repeat_values)
            correlations = entity_correlations(str(case_path))
            phone = next(item for item in correlations["entities"] if item["type"] == "phone_cn")
            self.assertEqual(phone["value"], "13800138000")
            self.assertEqual(phone["sources"][0]["artifact"], "structured")
            highlights = competition_highlights(str(case_path))
            self.assertGreaterEqual(highlights["flag_count"], 1)
            self.assertEqual(highlights["items"][0]["type"], "flag")

    def test_event_prefix_flag_detection(self):
        found = scan_bytes(b"RAM{m3t4d4t4_n0t_c13an3d} hello{notflag}")
        self.assertIn(("flag", "RAM{m3t4d4t4_n0t_c13an3d}"), found)
        self.assertNotIn(("flag", "hello{notflag}"), found)
        lowercase_event = scan_bytes(b"%rstcon{least_significant_secret_bits}$")
        self.assertIn(("flag", "rstcon{least_significant_secret_bits}"), lowercase_event)

    def test_ioc_checksum_validation_reduces_false_positives(self):
        self.assertTrue(valid_btc_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"))
        self.assertTrue(valid_btc_address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"))
        self.assertFalse(valid_btc_address("1tvX1tvT1tvP1tvL1tvH1tvD1tv"))
        self.assertTrue(valid_cn_id_card("11010519491231002X"))
        self.assertFalse(valid_cn_id_card("110105194912310021"))
        found = scan_bytes(b"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa 1tvX1tvT1tvP1tvL1tvH1tvD1tv")
        self.assertIn(("btc_address", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"), found)
        self.assertNotIn(("btc_address", "1tvX1tvT1tvP1tvL1tvH1tvD1tv"), found)

    def test_sleuthkit_output_parsers(self):
        partitions = parse_partitions("""DOS Partition Table
Offset Sector: 0
     Slot      Start        End          Length       Description
000:  00:00     0000002048   0000049151   0000047104   Linux (0x83)
""")
        self.assertEqual(partitions[0]["offset_sectors"], 2048)
        gpt = parse_partitions("""GUID Partition Table (EFI)
     Slot      Start        End          Length       Description
000:  Meta      0000000000   0000000000   0000000001   Safety Table
001:  -------   0000000000   0000002047   0000002048   Unallocated
004:  000       0000002048   0000194559   0000192512   disk image
""")
        self.assertEqual(len(gpt), 1)
        self.assertEqual(gpt[0]["offset_sectors"], 2048)

        ads_rows = parse_fls("d/d 169-128-4: Documents/Photos:flag1.jpg\n", 0, 10)
        self.assertEqual(ads_rows[0]["entry_type"], "file")
        self.assertEqual(ads_rows[0]["inode_detail"], "169-128-4")
        rows = parse_fls("""d/d 11:	lost+found
r/r * 13-128-2:	docs/deleted.txt
r/r 14:	readme.txt
""", 2048, 10)
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[1]["path"], "/docs/deleted.txt")
        self.assertTrue(rows[1]["deleted"])
        self.assertEqual(rows[2]["inode"], "14")


    def test_windows_behavior_summary_and_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case_path = root / "case"
            create_case(case_path, "行为摘要测试")
            evtx_path = root / "evtx.jsonl"
            evtx_path.write_text(
                json.dumps({"timestamp":"2024-01-02T03:04:05+00:00","event_id":4625,"computer":"host","data_TargetUserName":"admin","data_IpAddress":"1.2.3.4","source_file":"Security.evtx"}) + "\n"
                + json.dumps({"timestamp":"2024-01-02T03:04:06+00:00","event_id":1,"data_Image":"C:/evil.exe","data_CommandLine":"evil.exe -enc x","source_file":"Sysmon.evtx"}) + "\n",
                encoding="utf-8",
            )
            registry_path = root / "registry.jsonl"
            registry_path.write_text(json.dumps({"timestamp":"2024-01-02T03:04:07+00:00","key_path":"\\Software\\Microsoft\\Windows\\CurrentVersion\\Run","values":[{"name":"bad","value":"C:/bad.exe"}],"source_file":"NTUSER.DAT"}) + "\n", encoding="utf-8")
            browser_path = root / "browser.jsonl"
            browser_path.write_text(json.dumps({"timestamp":"2024-01-02T03:04:08+00:00","url":"https://evil.example/payload.exe","browser":"chromium","target_path":"C:/Users/x/Downloads/payload.exe","source_file":"History"}) + "\n", encoding="utf-8")
            conn = connect(case_path)
            case_id = get_case_id(conn)
            for artifact_type, name, path in [("windows_evtx","Windows EVTX Events",evtx_path),("windows_registry","Windows Registry Keys",registry_path),("browser_history","Browser Downloads",browser_path)]:
                conn.execute(
                    "INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (case_id,None,None,artifact_type,"test",name,1,str(path),utc_now(),"{}"),
                )
            conn.commit()
            result = build_windows_behavior(str(case_path))
            self.assertEqual(result["row_count"], 4)
            rows = [json.loads(line) for line in Path(result["storage_path"] if "storage_path" in result else root / "case" / "artifacts" / f"job_{result['job_id']}" / "rows.jsonl").read_text(encoding="utf-8").splitlines()]
            self.assertEqual({row["category"] for row in rows}, {"authentication", "process", "persistence", "download"})
            self.assertTrue(any(row["action"] == "登录失败" for row in rows))
            self.assertTrue(any(row["action"] == "Sysmon 进程创建" for row in rows))
            self.assertTrue(any(row["action"] == "注册表启动项" for row in rows))
            report = generate_report(str(case_path), "行为报告")
            markdown = Path(report["markdown_path"]).read_text(encoding="utf-8")
            self.assertIn("Windows 行为摘要", markdown)
            self.assertIn("登录失败", markdown)


    def test_windows_browser_history_scan(self):
        python = tool_python("windows-artifacts")
        if not python:
            self.skipTest("windows-artifacts 工具链未安装")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile = root / "Chrome" / "User Data" / "Default"
            profile.mkdir(parents=True)
            history_path = profile / "History"
            conn = sqlite3.connect(history_path)
            conn.execute("CREATE TABLE urls(id INTEGER PRIMARY KEY,url TEXT,title TEXT,visit_count INTEGER,typed_count INTEGER,last_visit_time INTEGER,hidden INTEGER)")
            conn.execute("CREATE TABLE visits(id INTEGER PRIMARY KEY,url INTEGER,visit_time INTEGER,from_visit INTEGER,transition INTEGER,segment_id INTEGER,visit_duration INTEGER)")
            webkit_time = (1704164645 + 11644473600) * 1000000
            conn.execute("INSERT INTO urls VALUES(1,?,?,?,?,?,0)", ("https://evil.example.com/flag{browser-test}", "malicious", 2, 0, webkit_time))
            conn.execute("INSERT INTO visits VALUES(1,1,?,0,0,0,10)", (webkit_time,))
            conn.execute("CREATE TABLE downloads(id INTEGER PRIMARY KEY,target_path TEXT,tab_url TEXT,start_time INTEGER,end_time INTEGER,received_bytes INTEGER,total_bytes INTEGER,state INTEGER)")
            conn.execute("INSERT INTO downloads VALUES(1,?,?,?,?,10,10,1)", ("C:/Users/test/Downloads/payload.exe", "https://evil.example.com/payload.exe", webkit_time, webkit_time))
            conn.commit()
            conn.close()
            case_path = root / "case"
            create_case(case_path, "Windows浏览器测试")
            evidence = import_evidence(str(case_path), str(root / "Chrome"), "浏览器目录")
            result = run_windows_artifact_scan(str(case_path), evidence["id"])
            self.assertEqual(result["status"], "completed")
            rows = artifact_rows(str(case_path), artifact_id=next(item["artifact_id"] for item in result["artifacts"] if item["name"] == "Browser History"), limit=10)
            self.assertEqual(rows[0]["url"], "https://evil.example.com/flag{browser-test}")
            self.assertTrue(rows[0]["timestamp"].startswith("2024-01-02T03:04:05"))
            detections = scan_detections(str(case_path))
            detection_rows = artifact_rows(str(case_path), artifact_id=detections["artifact_id"], limit=20)
            self.assertIn("WIN-BROWSER-EXEC-DOWNLOAD", {row["rule_id"] for row in detection_rows})

    def test_linux_artifact_scan_systemd_auth_nginx_and_fstab(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            linux_root = root / "linux-root"
            (linux_root / "etc/systemd/system").mkdir(parents=True)
            (linux_root / "var/log").mkdir(parents=True)
            (linux_root / "etc/nginx/sites-enabled").mkdir(parents=True)
            (linux_root / "etc/systemd/system/system-update.service").write_text(
                "[Unit]\nDescription=system update\nAfter=docker.container network-online.target\n[Service]\nExecStart=/opt/.hidden/poweroff.sh\n[Install]\nWantedBy=multi-user.target\n",
                encoding="utf-8",
            )
            (linux_root / "etc/fstab").write_text("UUID=abcd-1234 /opt/vsynth ext4 defaults 0 2\n", encoding="utf-8")
            (linux_root / "etc/passwd").write_text("root:x:0:0:root:/root:/bin/bash\n", encoding="utf-8")
            (linux_root / "etc/nginx/sites-enabled/default").write_text("server {\n listen 8080;\n server_name videos.local;\n root /opt/www;\n}\n", encoding="utf-8")
            (linux_root / "var/log/auth.log").write_text(
                "Nov 14 10:00:01 srv sshd[11]: Accepted password for admin from 172.23.1.9 port 5000 ssh2\n"
                "Nov 14 10:01:01 srv sshd[11]: Failed password for root from 172.23.1.9 port 5001 ssh2\n",
                encoding="utf-8",
            )
            docker_dir = linux_root / "var/lib/docker/containers/abcd1234"
            docker_dir.mkdir(parents=True)
            (docker_dir / "config.v2.json").write_text(json.dumps({
                "Name": "/web",
                "Created": "2024-01-02T03:04:05Z",
                "Config": {"Image": "nginx:latest", "Cmd": ["nginx"], "Env": ["DB_PASSWORD=secret"], "WorkingDir": "/app"},
                "State": {"Running": True, "StartedAt": "2024-01-02T03:05:05Z"},
                "Mounts": [{"Source": "/srv/www", "Destination": "/usr/share/nginx/html"}],
            }), encoding="utf-8")
            app_dir = linux_root / "srv/app"
            app_dir.mkdir(parents=True)
            (app_dir / ".env").write_text("DB_HOST=mysql.internal\nDB_PASSWORD=secret\nREDIS_HOST=redis.internal\n", encoding="utf-8")
            (app_dir / "docker-compose.yml").write_text("services:\n  web:\n    image: shop:latest\n    command: python app.py\n", encoding="utf-8")
            case_path = root / "case"
            create_case(case_path, "Linux artifact测试")
            evidence = import_evidence(str(case_path), str(linux_root), "Linux根目录")
            result = run_linux_artifact_scan(str(case_path), evidence["id"])
            self.assertEqual(result["status"], "completed")
            artifact_ids = {item["name"]: item["artifact_id"] for item in result["artifacts"]}
            systemd_rows = artifact_rows(str(case_path), artifact_id=artifact_ids["Linux systemd Units"], limit=10)
            self.assertEqual(systemd_rows[0]["exec_start"], "/opt/.hidden/poweroff.sh")
            self.assertTrue(systemd_rows[0]["shutdown_related"])
            auth_rows = artifact_rows(str(case_path), artifact_id=artifact_ids["Linux Authentication Events"], limit=10)
            self.assertEqual(auth_rows[0]["event_type"], "login_success")
            self.assertEqual(auth_rows[0]["auth_method"], "password")
            config_rows = artifact_rows(str(case_path), artifact_id=artifact_ids["Linux Configuration Rows"], limit=20)
            self.assertTrue(any(row.get("mount_point") == "/opt/vsynth" for row in config_rows))
            self.assertTrue(any("videos.local" in str(row.get("value", "")) for row in config_rows))
            self.assertTrue(any("DB_PASSWORD=<redacted" in str(row.get("raw", "")) for row in config_rows))
            self.assertFalse(any("DB_PASSWORD=secret" in str(row.get("raw", "")) for row in config_rows))
            containers = artifact_rows(str(case_path), artifact_id=artifact_ids["Linux Containers"], limit=20)
            self.assertTrue(any(row.get("image") == "nginx:latest" for row in containers))
            self.assertTrue(any(row.get("service") == "web" for row in containers))

    def test_android_backup_extract_and_wal_deflate_carving(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            live_db = root / "live.db"
            conn = sqlite3.connect(live_db)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA wal_autocheckpoint=0")
            conn.execute("CREATE TABLE messages(id INTEGER PRIMARY KEY, sender TEXT, body BLOB)")
            compressor = zlib.compressobj(level=6, wbits=-15)
            compressed = compressor.compress(b"Assignment follows: flag{android-wal-recovery} destroy after receipt") + compressor.flush()
            conn.execute("INSERT INTO messages VALUES(1,?,?)", ("signals", compressed))
            conn.commit()
            db_copy = root / "messages.db"
            wal_copy = root / "messages.db-wal"
            db_copy.write_bytes(live_db.read_bytes())
            wal_copy.write_bytes(Path(str(live_db) + "-wal").read_bytes())
            conn.close()
            payload = io.BytesIO()
            with tarfile.open(fileobj=payload, mode="w") as archive:
                archive.add(db_copy, arcname="apps/org.example.courier/db/messages.db")
                archive.add(wal_copy, arcname="apps/org.example.courier/db/messages.db-wal")
            backup = root / "test.ab"
            backup.write_bytes(b"ANDROID BACKUP\n5\n1\nnone\n" + zlib.compress(payload.getvalue()))
            case_path = root / "case"
            create_case(case_path, "Android backup测试")
            evidence = import_evidence(str(case_path), str(backup), "Android backup")
            extracted = extract_android_backup(str(case_path), evidence["id"])
            self.assertEqual(extracted["status"], "completed")
            self.assertEqual(extracted["summary"]["extracted_files"], 2)
            scanned = run_mobile_app_scan(str(case_path), extracted["child_evidence_id"])
            self.assertEqual(scanned["status"], "completed")
            carved = (Path(scanned["output_dir"]) / "mobile_carved_text.jsonl").read_text(encoding="utf-8")
            self.assertIn("flag{android-wal-recovery}", carved)

    def test_plist_scan_feature_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plist_root = root / "plists"
            plist_root.mkdir()
            data = {
                "FeatureFlags": {
                    "enableNewChat": True,
                    "enableLegacyMode": False,
                    "retryCount": 7,
                    "apiBase": "https://api.example.com/flag{plist-test}",
                },
                "nested": [{"enabled": True}, {"enabled": False}],
            }
            with (plist_root / "FeatureFlags.plist").open("wb") as handle:
                plistlib.dump(data, handle)
            case_path = root / "case"
            create_case(case_path, "plist测试")
            evidence = import_evidence(str(case_path), str(plist_root), "plist目录")
            result = run_plist_scan(str(case_path), evidence["id"])
            self.assertEqual(result["status"], "completed")
            self.assertEqual(result["summary"]["plist_files"], 1)
            artifact_ids = {item["name"]: item["artifact_id"] for item in result["artifacts"]}
            entries = artifact_rows(str(case_path), artifact_id=artifact_ids["Plist Entries"], limit=100)
            self.assertTrue(any(row["key_path"] == "FeatureFlags.enableNewChat" and row["bool_value"] is True for row in entries))
            self.assertTrue(any("flag{plist-test}" in row.get("value", "") for row in entries))
            summaries = artifact_rows(str(case_path), artifact_id=artifact_ids["Plist File Summaries"], limit=10)
            self.assertEqual(summaries[0]["bool_true_count"], 2)
            self.assertEqual(summaries[0]["bool_false_count"], 2)

    def test_git_forensics_recovers_unreachable_blob(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            env = {**os.environ, "GIT_AUTHOR_NAME": "test", "GIT_AUTHOR_EMAIL": "test@example.com", "GIT_COMMITTER_NAME": "test", "GIT_COMMITTER_EMAIL": "test@example.com"}
            subprocess.run(["git", "init"], cwd=repo, env=env, check=True, capture_output=True)
            (repo / "ticket.txt").write_text("工单号 T-12345 flag{git-recovery}", encoding="utf-8")
            subprocess.run(["git", "add", "ticket.txt"], cwd=repo, env=env, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "add ticket"], cwd=repo, env=env, check=True, capture_output=True)
            (repo / "ticket.txt").unlink()
            subprocess.run(["git", "add", "-A"], cwd=repo, env=env, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "delete ticket"], cwd=repo, env=env, check=True, capture_output=True)
            subprocess.run(["git", "reset", "--hard", "HEAD"], cwd=repo, env=env, check=True, capture_output=True)
            subprocess.run(["git", "reflog", "expire", "--expire=now", "--all"], cwd=repo, env=env, check=True, capture_output=True)
            subprocess.run(["git", "gc", "--prune=now"], cwd=repo, env=env, check=False, capture_output=True)
            case_path = root / "case"
            create_case(case_path, "git测试")
            evidence = import_evidence(str(case_path), str(repo), "git目录")
            result = run_git_forensics(str(case_path), evidence["id"])
            self.assertEqual(result["status"], "completed")
            self.assertGreaterEqual(result["summary"]["git_commits"], 2)
            artifact_ids = {item["name"]: item["artifact_id"] for item in result["artifacts"]}
            commits = artifact_rows(str(case_path), artifact_id=artifact_ids["Git Commits"], limit=10)
            self.assertTrue(any(row["subject"] == "delete ticket" for row in commits))
            patches = artifact_rows(str(case_path), artifact_id=artifact_ids["Git Patches"], limit=20)
            self.assertTrue(any("flag{git-recovery}" in row.get("patch_preview", "") for row in patches))
            self.assertTrue((Path(result["output_dir"]) / "git_objects.jsonl").exists())

    def test_reverse_static_xor_and_docx_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plain = b"http://evil.example.com/login password=admin flag{xor-test} " + b"A" * 200
            encoded = bytes(byte ^ 0x42 for byte in plain)
            payload = root / "payload.bin"
            payload.write_bytes(encoded)
            case_path = root / "case"
            create_case(case_path, "reverse测试")
            evidence = import_evidence(str(case_path), str(payload), "payload")
            result = run_reverse_analysis(str(case_path), evidence["id"])
            self.assertEqual(result["status"], "completed")
            artifact_ids = {item["name"]: item["artifact_id"] for item in result["artifacts"]}
            xor_rows = artifact_rows(str(case_path), artifact_id=artifact_ids["XOR Decode Candidates"], limit=10)
            self.assertTrue(any(row["xor_key"] == 0x42 and "flag{xor-test}" in row.get("decoded_preview", "") for row in xor_rows))

    def test_security_detection_rules_and_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case_path = root / "case"
            create_case(case_path, "检测规则测试")
            sample = root / "sample.bin"
            sample.write_bytes(b"test")
            evidence = import_evidence(str(case_path), str(sample), "样本")
            evtx_rows = [
                {"timestamp": "2024-01-02T03:04:05+00:00", "event_id": 1102, "data_TargetUserName": "admin"},
                {"timestamp": "2024-01-02T03:05:05+00:00", "event_id": 7045, "data_ServiceName": "badsvc", "data_ImagePath": "C:\\Users\\Public\\bad.exe"},
                {"timestamp": "2024-01-02T03:06:05+00:00", "event_id": 4688, "data_Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "data_CommandLine": "powershell.exe -enc AAAA"},
            ]
            for index in range(6):
                evtx_rows.append({"timestamp": f"2024-01-02T03:07:{index:02d}+00:00", "event_id": 4625, "data_TargetUserName": "Administrator", "data_IpAddress": "10.0.0.8"})
            evtx_path = root / "evtx.jsonl"
            evtx_path.write_text("\n".join(json.dumps(row) for row in evtx_rows) + "\n", encoding="utf-8")
            registry_rows = [
                {"timestamp": "2024-01-02T03:08:05+00:00", "key_path": "\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "key_name": "Run", "values": [{"name": "bad", "value": "C:\\Users\\Public\\bad.exe", "value_type": "REG_SZ"}]},
                {"timestamp": "2024-01-02T03:09:05+00:00", "key_path": "\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\notepad.exe", "key_name": "notepad.exe", "values": [{"name": "Debugger", "value": "C:\\bad.exe", "value_type": "REG_SZ"}]},
                {"timestamp": "2024-01-02T03:10:05+00:00", "key_path": "\\ControlSet001\\Services\\badsvc", "key_name": "badsvc", "values": [{"name": "ImagePath", "value": "C:\\Users\\Public\\bad.exe", "value_type": "REG_EXPAND_SZ"}]},
            ]
            registry_path = root / "registry.jsonl"
            registry_path.write_text("\n".join(json.dumps(row) for row in registry_rows) + "\n", encoding="utf-8")
            conn = connect(case_path)
            for artifact_type, name, path in [("windows_evtx", "EVTX", evtx_path), ("windows_registry", "Registry", registry_path)]:
                conn.execute(
                    "INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (1, evidence["id"], None, artifact_type, "test", name, 1, str(path), utc_now(), "{}"),
                )
            conn.commit()
            result = scan_detections(str(case_path))
            self.assertEqual(result["status"], "completed")
            rows = artifact_rows(str(case_path), artifact_id=result["artifact_id"], limit=100)
            rule_ids = {row["rule_id"] for row in rows}
            self.assertIn("WIN-EVTX-1102", rule_ids)
            self.assertIn("WIN-SERVICE-INSTALL", rule_ids)
            self.assertIn("WIN-POWERSHELL-001", rule_ids)
            self.assertIn("WIN-LOGON-BRUTEFORCE", rule_ids)
            self.assertIn("WIN-REG-RUNKEY", rule_ids)
            self.assertIn("WIN-REG-IFEO-DEBUGGER", rule_ids)
            self.assertIn("WIN-REG-SUSPICIOUS-SERVICE", rule_ids)
            report = generate_report(str(case_path))
            self.assertIn("安全检测结果", Path(report["markdown_path"]).read_text(encoding="utf-8"))

    def test_archive_extraction_is_safe_and_registers_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case_path = root / "archive-case"
            create_case(str(case_path), "archive")
            archive_path = root / "payload.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("outer/notice.txt", "hello flag{archive-test}")
                archive.writestr("../evil.txt", "bad")
            evidence = import_evidence(str(case_path), str(archive_path), "zip evidence")
            result = extract_archive(str(case_path), evidence["id"])
            self.assertEqual(result["extracted_files"], 1)
            self.assertEqual(result["skipped_entries"], 1)
            self.assertEqual(result["child_evidence_type"], "directory")
            evil_files = list(case_path.glob("artifacts/**/evil.txt"))
            self.assertEqual(evil_files, [])
            limited = extract_archive(str(case_path), evidence["id"], max_bytes=10)
            self.assertEqual(limited["extracted_files"], 0)
            self.assertTrue(limited["limits_reached"])
            xz_path = root / "capture.pcap.xz"
            xz_path.write_bytes(lzma.compress(b"pcap-data"))
            xz_evidence = import_evidence(str(case_path), str(xz_path), "xz evidence")
            xz_result = extract_archive(str(case_path), xz_evidence["id"])
            self.assertEqual(xz_result["extracted_files"], 1)
            self.assertEqual(xz_result["child_evidence_type"], "network_capture")
            bz2_path = root / "memory.raw.bz2"
            bz2_path.write_bytes(bz2.compress(b"memory-data"))
            bz2_evidence = import_evidence(str(case_path), str(bz2_path), "bz2 evidence")
            self.assertEqual(bz2_evidence["evidence_type"], "archive")
            bz2_result = extract_archive(str(case_path), bz2_evidence["id"])
            self.assertEqual(bz2_result["extracted_files"], 1)
            self.assertEqual(bz2_result["child_evidence_type"], "memory_image")
            if subprocess.run(["sh", "-c", "command -v zip"], capture_output=True).returncode == 0:
                secret_file = root / "secret.txt"
                secret_file.write_text("flag{encrypted-archive}", encoding="utf-8")
                (root / "README.md").write_text("password: archive-secret", encoding="utf-8")
                protected_zip = root / "protected.zip"
                subprocess.run(["zip", "-q", "-j", "-P", "archive-secret", str(protected_zip), str(secret_file)], check=True)
                protected_evidence = import_evidence(str(case_path), str(protected_zip), "encrypted zip")
                protected_result = extract_archive(str(case_path), protected_evidence["id"])
                self.assertEqual(protected_result["extracted_files"], 1)
                self.assertTrue(protected_result["password_used"])
                split_source = root / "split-source.bin"
                split_source.write_bytes(os.urandom(2 * 1024 * 1024 + 100))
                subprocess.run(["zip", "-q", "-s", "1m", "split.zip", "split-source.bin"], cwd=root, check=True)
                split_source.unlink()
                split_evidence = import_evidence(str(case_path), str(root / "split.zip"), "split zip")
                split_result = extract_archive(str(case_path), split_evidence["id"])
                self.assertEqual(split_result["extracted_files"], 1)
                z01_evidence = import_evidence(str(case_path), str(root / "split.z01"), "split z01")
                self.assertEqual(z01_evidence["evidence_type"], "archive")
                z01_result = extract_archive(str(case_path), z01_evidence["id"])
                self.assertEqual(z01_result["extracted_files"], 1)
                aff_path = root / "sample.aff"
                aff_path.write_bytes(b"not really aff")
                self.assertEqual(detect_evidence_type(aff_path)[0], "disk_image")
                e01 = root / "segmented.E01"
                e01.write_bytes(b"first")
                (root / "segmented.E02").write_bytes(b"second")
                e01_type, e01_metadata = detect_evidence_type(e01)
                self.assertEqual(e01_type, "disk_image")
                self.assertEqual(e01_metadata["ewf_segment_count"], 2)
                self.assertEqual(e01_metadata["ewf_total_segment_bytes"], 11)
                john_check = subprocess.run(["docker", "image", "inspect", "macdfir/john:jumbo"], capture_output=True)
                if john_check.returncode == 0:
                    john_zip = root / "john-protected.zip"
                    subprocess.run(["zip", "-q", "-j", "-P", "michelle", str(john_zip), str(secret_file)], check=True)
                    john_evidence = import_evidence(str(case_path), str(john_zip), "john encrypted zip")
                    john_result = extract_archive(str(case_path), john_evidence["id"])
                    self.assertEqual(john_result["extracted_files"], 1)
                    self.assertTrue(john_result["password_used"])
            sevenzz = Path.home() / ".macdfir/toolchain/binaries/sevenzip/7zz"
            if sevenzz.exists():
                secret7z = root / "secret7z.txt"
                secret7z.write_text("flag{encrypted-7z-test}", encoding="utf-8")
                archive7z = root / "protected.7z"
                subprocess.run([str(sevenzz), "a", "-pflag", "-mhe=on", "protected.7z", "secret7z.txt"], cwd=root, check=True, capture_output=True)
                evidence7z = import_evidence(str(case_path), str(archive7z), "encrypted 7z")
                result7z = extract_archive(str(case_path), evidence7z["id"])
                self.assertEqual(result7z["extracted_files"], 1)
                self.assertTrue(result7z["password_used"])


    def test_media_audio_video_spectrogram_and_video_features(self):
        media_python = Path.home() / ".macdfir/toolchain/venvs/media-tools/bin/python"
        ffmpeg = subprocess.run(["sh", "-c", "command -v ffmpeg"], capture_output=True)
        if not media_python.exists() or ffmpeg.returncode != 0:
            self.skipTest("media-tools 或 ffmpeg 未安装")
        try:
            import numpy  # noqa: F401
        except ImportError:
            pass
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence_dir = root / "media"
            evidence_dir.mkdir()
            subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i", "sine=frequency=1000:duration=1", str(evidence_dir / "tone.wav")], check=True)
            subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i", "testsrc=duration=1:size=128x96:rate=8", "-f", "lavfi", "-i", "sine=frequency=800:duration=1", "-shortest", str(evidence_dir / "clip.mp4")], check=True)
            case_path = root / "media-case"
            create_case(str(case_path), "media")
            evidence = import_evidence(str(case_path), str(evidence_dir), "media evidence")
            result = run_media_analysis(str(case_path), evidence["id"], mode="steg")
            self.assertEqual(result["status"], "completed")
            rows_path = case_path / "artifacts" / f"job_{result['job_id']}" / "rows.jsonl"
            rows = [json.loads(line) for line in rows_path.read_text(encoding="utf-8").splitlines()]
            self.assertTrue(any(row.get("media_kind") == "audio" and row.get("spectrogram_path") for row in rows))
            self.assertTrue(any(row.get("media_kind") == "video" and row.get("audio_band_hash") for row in rows))


    def test_mysql_binlog_and_zeek_jsonlines_parsing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def event(event_type, payload, timestamp=1700000000):
                size = 19 + len(payload)
                return struct.pack("<IBIIIH", timestamp, event_type, 7, size, 0, 0) + payload

            schema = b"shop"
            query = b"UPDATE orders SET amount=950 WHERE id=2"
            payload = struct.pack("<IIBHH", 42, 0, len(schema), 0, 0) + schema + b"\x00" + query + b"\x00\x00\x00\x00"
            binlog = root / "binlog.000001"
            binlog.write_bytes(b"\xfebin" + event(2, payload))
            rows, metadata = parse_binlog(binlog)
            self.assertEqual(metadata["events"], 1)
            self.assertEqual(rows[0]["query"], "UPDATE orders SET amount=950 WHERE id=2")
            case_path = root / "mysql-case"
            create_case(str(case_path), "mysql")
            evidence = import_evidence(str(case_path), str(binlog), "binlog")
            scan = run_mysql_forensics(str(case_path), evidence["id"])
            self.assertEqual(scan["query_count"], 1)

            zeek_log = root / "combined_zeek.log"
            zeek_log.write_text('{"@stream":"conn","ts":1700000000.1,"id_orig_h":"10.0.0.1","id_resp_h":"10.0.0.2","service":"dns"}\n', encoding="utf-8")
            zeek_rows, zeek_meta = parse_zeek_log(zeek_log)
            self.assertEqual(zeek_rows[0]["_zeek_stream"], "conn")
            self.assertEqual(zeek_meta["stream_counts"]["conn"], 1)
            zeek_case = root / "zeek-case"
            create_case(str(zeek_case), "zeek")
            zeek_evidence = import_evidence(str(zeek_case), str(zeek_log), "zeek")
            zeek_scan = run_zeek_scan(str(zeek_case), zeek_evidence["id"])
            self.assertEqual(zeek_scan["row_count"], 1)

    def test_leapp_input_type_mapping(self):
        self.assertEqual(input_type_for_evidence({"path": "/tmp/x.zip", "evidence_type": "archive"}, "ileapp"), "zip")
        self.assertEqual(input_type_for_evidence({"path": "/tmp/x.img", "evidence_type": "disk_image"}, "aleapp"), "raw")
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(input_type_for_evidence({"path": tmp, "evidence_type": "ios_backup"}, "ileapp"), "itunes")

    def test_memnixfs_export_file_parsers(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            csv_path = root / "timeline.csv"
            csv_path.write_text("time,event\n2026-01-01,boot\n", encoding="utf-8")
            rows = rows_from_export_file(csv_path, 10)
            self.assertEqual(rows[0]["event"], "boot")
            text_path = root / "findevil.txt"
            text_path.write_text("suspicious process\n", encoding="utf-8")
            rows = rows_from_export_file(text_path, 10)
            self.assertEqual(rows[0]["line"], "suspicious process")
            json_path = root / "snapshot.json"
            json_path.write_text('{"results":[{"name":"test"}]}', encoding="utf-8")
            rows = rows_from_export_file(json_path, 10)
            self.assertEqual(rows[0]["name"], "test")
            binary_csv = root / "kernel.csv"
            binary_csv.write_bytes(b"name,note\nswapper,contains\x00nul\n")
            rows = rows_from_export_file(binary_csv, 10)
            self.assertEqual(rows[0]["name"], "swapper")

    def test_mvt_json_normalization(self):
        rows = rows_from_json({"results": [{"path": "/a"}, "value"]})
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["path"], "/a")
        self.assertEqual(rows[1]["value"], "value")

    def test_file_carving(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case_path = root / "case"
            create_case(case_path, "雕刻测试")
            blob = root / "blob.bin"
            blob.write_bytes(b"xx" + b"%PDF-1.4\nabc%%EOF\n" + b"yy" + b"\xff\xd8\xffdata\xff\xd9")
            evidence = import_evidence(str(case_path), str(blob), "混合文件")
            result = carve_evidence(str(case_path), evidence["id"])
            self.assertEqual(result["status"], "completed")
            self.assertEqual(result["row_count"], 2)

    def test_timestamp_epoch_formats(self):
        self.assertTrue(parse_timestamp(1642302211489633000).startswith("2022-01-16T03:03:31"))
        self.assertTrue(parse_timestamp(1642302211489000).startswith("2022-01-16T03:03:31"))
        self.assertTrue(parse_timestamp(1642302211).startswith("2022-01-16T03:03:31"))

    def test_timeline_orders_numeric_epochs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case_path = root / "case"
            create_case(case_path, "时间线测试")
            rows_path = root / "rows.jsonl"
            rows_path.write_text(
                json.dumps({"time": 1642302211489633000, "message": "newer"}) + "\n"
                + json.dumps({"time": 1642302210, "message": "older"}) + "\n",
                encoding="utf-8",
            )
            conn = connect(case_path)
            case_id = get_case_id(conn)
            conn.execute(
                "INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (case_id, None, None, "test", "test", "rows", 2, str(rows_path), utc_now(), "{}"),
            )
            conn.commit()
            result = build_timeline(str(case_path))
            lines = Path(result["storage_path"]).read_text(encoding="utf-8").splitlines()
            self.assertEqual(result["row_count"], 2)
            self.assertIn("older", lines[0])
            self.assertIn("newer", lines[1])
            summary = timeline_summary(str(case_path))
            self.assertEqual(summary["count"], 2)
            self.assertEqual(summary["top_artifacts"][0]["name"], "rows")
            self.assertEqual(len(summary["buckets"]), 1)

    def test_artifact_csv_export_and_report_citation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case_path = root / "case"
            create_case(case_path, "导出测试")
            rows_path = root / "rows.jsonl"
            rows_path.write_text(
                json.dumps({"pid": 4, "name": "System", "meta": {"x": 1}}) + "\n"
                + json.dumps({"pid": 100, "name": "evil.exe", "path": "C:/evil.exe"}) + "\n",
                encoding="utf-8",
            )
            conn = connect(case_path)
            case_id = get_case_id(conn)
            cur = conn.execute(
                "INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (case_id, None, None, "memory", "test", "pslist", 2, str(rows_path), utc_now(), "{}"),
            )
            conn.commit()
            artifact_id = int(cur.lastrowid)
            exported = export_artifact(str(case_path), artifact_id, "csv")
            output = Path(exported["output_path"])
            self.assertTrue(output.exists())
            self.assertIn("pid,name,meta,path", output.read_text(encoding="utf-8").splitlines()[0])
            self.assertIn('{""x"": 1}', output.read_text(encoding="utf-8"))
            self.assertIn(f"[A{artifact_id}]", exported["citation"])
            report = generate_report(str(case_path), "引用测试")
            markdown = Path(report["markdown_path"]).read_text(encoding="utf-8")
            self.assertIn(f"[A{artifact_id}]", markdown)


    def test_case_export_import_package(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case_path = root / "case"
            create_case(case_path, "导出测试")
            add_finding(str(case_path), "导出发现", "package")
            exported = export_case(str(case_path), str(root / "case.dfircase"))
            self.assertTrue(Path(exported["package_path"]).exists())
            imported = import_case(exported["package_path"], str(root / "imported"))
            self.assertEqual(imported["artifact_count"], 0)
            self.assertTrue((root / "imported" / "macdfir.sqlite").exists())

    def test_finding_in_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case_path = root / "case"
            source = root / "note.txt"
            source.write_text("mail report-user@example.com report-user@example.com", encoding="utf-8")
            create_case(case_path, "报告测试")
            evidence = import_evidence(case_path, str(source), "note")
            extract_iocs(str(case_path), evidence["id"])
            add_finding(str(case_path), "测试发现", "flag{report-test}", severity="high", tags="测试")
            result = generate_report(str(case_path), "报告测试")
            markdown = Path(result["markdown_path"]).read_text(encoding="utf-8")
            self.assertIn("测试发现", markdown)
            self.assertIn("flag{report-test}", markdown)
            self.assertIn("IOC 实体摘要", markdown)
            self.assertIn("report-user@example.com", markdown)

    def test_auto_triage_generic_file_extracts_iocs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case_path = root / "case"
            source = root / "note.txt"
            source.write_text("contact test@example.com or visit https://example.invalid flag{triage}", encoding="utf-8")
            create_case(case_path, "triage测试")
            evidence = import_evidence(case_path, str(source), "note")
            preview = triage_evidence(str(case_path), evidence["id"])
            self.assertEqual(preview["category"], "generic")
            result = triage_evidence(str(case_path), evidence["id"], execute=True)
            actions = [item["action"] for item in result["results"]]
            self.assertIn("ioc", actions)
            self.assertTrue(any(item["action"] == "ioc" and item["ok"] for item in result["results"]))
            self.assertIn("timeline", actions)
            self.assertGreaterEqual(result["artifact_count"], 2)

    def test_fts_search_indexes_and_finds_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case_path = root / "case"
            source = root / "note.txt"
            source.write_text("mail fts-user@example.com and token flag{fts-search}", encoding="utf-8")
            create_case(case_path, "fts测试")
            evidence = import_evidence(case_path, str(source), "note")
            extract_iocs(str(case_path), evidence["id"])
            stats = build_search_index(str(case_path))
            self.assertGreater(stats["indexed_rows"], 0)
            result = search_case(str(case_path), "fts-user@example.com")
            self.assertEqual(result["engine"], "sqlite-fts5-trigram")
            self.assertEqual(result["count"], 1)
            self.assertIn("fts-user@example.com", json.dumps(result["matches"][0]["row"], ensure_ascii=False))
            chinese = search_case(str(case_path), "测试")
            self.assertEqual(chinese["engine"], "substring-scan")

    def test_background_task_updates_parent_job(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case_path = root / "case"
            source = root / "note.txt"
            source.write_text("mail background@example.com", encoding="utf-8")
            create_case(case_path, "后台测试")
            evidence = import_evidence(case_path, str(source), "note")
            started = start_background_task(str(case_path), "ioc.extract", {"evidence_id": evidence["id"]})
            status = ""
            for _ in range(100):
                job = next(item for item in list_jobs(str(case_path)) if item["id"] == started["job_id"])
                status = job["status"]
                if status in {"completed", "failed"}:
                    break
                time.sleep(0.05)
            self.assertEqual(status, "completed")
            self.assertTrue(Path(started["stdout_path"]).exists())

    def test_artifact_rows_can_load_single_artifact_without_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case_path = root / "case"
            create_case(case_path, "artifact测试")
            rows_path = root / "rows.jsonl"
            rows_path.write_text('{"name":"test"}\n', encoding="utf-8")
            conn = connect(case_path)
            cur = conn.execute(
                "INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (1, None, None, "test", "test", "single", 1, str(rows_path), utc_now(), "{}"),
            )
            conn.commit()
            rows = artifact_rows(str(case_path), artifact_id=int(cur.lastrowid))
            self.assertEqual(rows[0]["name"], "test")
            self.assertEqual(rows[0]["_artifact"], "single")

    def test_process_tree_builds_parent_child_structure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case_path = root / "case"
            create_case(case_path, "进程树测试")
            rows_path = root / "processes.jsonl"
            rows_path.write_text(
                json.dumps({"PID": 4, "PPID": 0, "ImageFileName": "System"}) + "\n"
                + json.dumps({"PID": 264, "PPID": 4, "ImageFileName": "smss.exe", "CommandLine": "smss.exe"}) + "\n"
                + json.dumps({"PID": 384, "PPID": 264, "ImageFileName": "wininit.exe", "User": "SYSTEM"}) + "\n",
                encoding="utf-8",
            )
            conn = connect(case_path)
            conn.execute(
                "INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (1, None, None, "memory_analysis", "test", "windows.pslist.PsList", 3, str(rows_path), utc_now(), "{}"),
            )
            conn.commit()
            result = process_tree(str(case_path))
            self.assertEqual(result["process_count"], 3)
            self.assertEqual(result["root_count"], 1)
            self.assertEqual(result["tree"][0]["children"][0]["name"], "smss.exe")
            self.assertIn("└─ smss.exe", result["text"])
            self.assertIn("wininit.exe (PID 384)", result["text"])

    def test_offline_toolchain_pack_repairs_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            export_root = root / "export-toolchain"
            import_root = root / "import-toolchain"
            manifests = root / "manifests"
            manifests.mkdir()
            (manifests / "mini.json").write_text(json.dumps({
                "id": "mini",
                "name": "Mini",
                "install": {"type": "python-venv", "packages": []},
            }), encoding="utf-8")
            venv_bin = export_root / "venvs" / "mini" / "bin"
            runtime_bin = export_root / "python" / "runtime" / "bin"
            venv_bin.mkdir(parents=True)
            runtime_bin.mkdir(parents=True)
            runtime_python = runtime_bin / "python"
            runtime_python.write_text("#!/bin/sh\n", encoding="utf-8")
            os.symlink(str(runtime_python), venv_bin / "python")
            script = venv_bin / "mini"
            script.write_text(f"#!{venv_bin}/python\nprint('ok')\n", encoding="utf-8")
            (export_root / "venvs" / "mini" / "pyvenv.cfg").write_text(f"home = {runtime_bin}\n", encoding="utf-8")
            state_dir = export_root / "state"
            state_dir.mkdir()
            (state_dir / "mini.json").write_text(json.dumps({"tool_id": "mini", "python": str(venv_bin / "python")}), encoding="utf-8")
            package = root / "mini.dfirpack"
            env = {
                "MACDFIR_TOOLCHAIN_ROOT": str(export_root),
                "MACDFIR_MANIFEST_DIR": str(manifests),
            }
            with patch.dict(os.environ, env):
                exported = export_toolchain_package(str(package), ["mini"], include_docker=False)
            self.assertTrue(package.exists())
            self.assertEqual(exported["tool_count"], 1)
            with patch.dict(os.environ, {"MACDFIR_TOOLCHAIN_ROOT": str(import_root), "MACDFIR_MANIFEST_DIR": str(manifests)}):
                imported = import_toolchain_package(str(package), force=True, load_docker=False)
            self.assertEqual(imported["tool_count"], 1)
            self.assertGreater(imported["repaired_files"], 0)
            self.assertEqual(os.readlink(import_root / "venvs" / "mini" / "bin" / "python"), str(import_root / "python" / "runtime" / "bin" / "python"))
            self.assertIn(str(import_root), (import_root / "venvs" / "mini" / "bin" / "mini").read_text(encoding="utf-8"))
            self.assertIn(str(import_root), (import_root / "state" / "mini.json").read_text(encoding="utf-8"))

    def test_offline_ai_answer_and_failed_openai_job(self):
        with tempfile.TemporaryDirectory() as tmp:
            case_path = Path(tmp) / "case"
            create_case(case_path, "AI测试")
            offline = ask_ai(str(case_path), "下一步怎么分析？")
            self.assertEqual(offline["status"], "completed")
            self.assertIn("规则引擎", offline["answer"])
            with self.assertRaises(ValueError):
                ask_ai(str(case_path), "测试失败", provider="openai")
            rows = connect(case_path).execute("SELECT status FROM jobs ORDER BY id").fetchall()
            self.assertEqual([row[0] for row in rows], ["completed", "failed"])

    def test_vol3_discovery_and_run_with_fake_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake = root / "vol"
            fake.write_text(
                "#!/usr/bin/env python3\n"
                "import sys\n"
                "if '--help' in sys.argv:\n"
                f"    print({HELP_OUTPUT!r})\n"
                "else:\n"
                "    print('{\"PID\": 4, \"ImageFileName\": \"System\"}')\n",
                encoding="utf-8",
            )
            fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
            with patch.dict(os.environ, {"PATH": f"{root}:{os.environ.get('PATH', '')}"}), patch("macdfir_sidecar.volatility.tool_python", return_value=None):
                discovered = discover_plugins()
                names = {item["name"] for item in discovered["plugins"]}
                self.assertIn("windows.pslist.PsList", names)
                self.assertIn("mac.pslist.PsList", names)

                case_path = root / "case"
                create_case(case_path, "测试案件")
                memory = root / "memory.raw"
                memory.write_bytes(b"memory")
                evidence = import_evidence(str(case_path), str(memory), "内存")
                result = run_plugin(str(case_path), evidence["id"], "windows.pslist.PsList")
                self.assertEqual(result["status"], "completed")
                self.assertEqual(result["row_count"], 1)
                rows = artifact_rows(str(case_path), evidence["id"])
                self.assertEqual(rows[0]["PID"], 4)


    def test_truncated_tar_gz_is_partially_recovered(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            full = root / "full.tar.gz"
            with tarfile.open(full, "w") as archive:
                first = root / "first.txt"
                first.write_text("first-recovered", encoding="utf-8")
                second = root / "second.txt"
                second.write_text("x" * 20000, encoding="utf-8")
                archive.add(first, arcname="first.txt")
                archive.add(second, arcname="second.txt")
            damaged = root / "damaged.tar"
            damaged.write_bytes(full.read_bytes()[:-128])
            case_path = root / "case"
            create_case(case_path, "损坏压缩包")
            evidence = import_evidence(str(case_path), str(damaged), "damaged")
            self.assertEqual(evidence["evidence_type"], "archive")
            result = extract_archive(str(case_path), evidence["id"])
            self.assertEqual(result["status"], "completed")
            self.assertGreaterEqual(result["extracted_files"], 1)
            self.assertTrue((Path(result["content_root"]) / "first.txt").exists())




    def test_ad1_logical_image_extraction(self):
        def build_ad1(root: Path, split: int | None = None):
            name = b"hello.txt"
            content = b"flag{ad1-logical-image}" + b"x" * 100
            compressed = zlib.compress(content)
            child_rel = 0x100
            name_end = child_rel + 0x30 + len(name)
            desc_rel = (name_end + 7) // 8 * 8
            chunk_rel = desc_rel + 16
            body = bytearray(chunk_rel + len(compressed))
            body[0x0E:0x0E] = b""
            # Logical-image header lives at the start of the post-0x200 body.
            body[0:14] = b"ADLOGICALIMAGE"
            struct.pack_into("<I", body, 0x18, 0x10000)
            struct.pack_into("<I", body, 0x24, child_rel)
            struct.pack_into("<I", body, 0x2C, 4)
            body[0x5C:0x60] = b"root"
            struct.pack_into("<5Q", body, child_rel, 0, 0, 0, desc_rel, len(content))
            struct.pack_into("<I", body, child_rel + 0x2C, len(name))
            body[child_rel + 0x30:child_rel + 0x30 + len(name)] = name
            struct.pack_into("<Q", body, desc_rel, 1)
            struct.pack_into("<Q", body, desc_rel + 8, chunk_rel)
            body[chunk_rel:chunk_rel + len(compressed)] = compressed
            parts = [bytes(body)] if not split else [bytes(body[:split]), bytes(body[split:])]
            for index, part in enumerate(parts, 1):
                header = bytearray(0x200)
                header[:15] = b"ADSEGMENTEDFILE"
                struct.pack_into("<Q", header, 0x28, 0x200)
                (root / f"sample.ad{index}").write_bytes(bytes(header) + part)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build_ad1(root, split=180)
            case_path = root / "case"
            create_case(case_path, "ad1")
            evidence = import_evidence(str(case_path), str(root / "sample.ad1"), "ad1")
            self.assertEqual(evidence["evidence_type"], "archive")
            result = extract_archive(str(case_path), evidence["id"])
            self.assertEqual(result["status"], "completed")
            self.assertEqual(result["extracted_files"], 1)
            content_root = Path(result["content_root"])
            extracted = [content_root] if content_root.is_file() else list(content_root.rglob("hello.txt"))
            self.assertEqual(len(extracted), 1)
            self.assertEqual(extracted[0].name, "hello.txt")
            self.assertTrue(extracted[0].read_bytes().startswith(b"flag{ad1-logical-image}"))
            catalog = Path(case_path) / "artifacts" / "job_1" / "ad1_files.jsonl"
            self.assertTrue(catalog.exists())

    def test_linux_kubernetes_manifests_extract_nested_resources(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "rootfs"
            output = Path(tmp) / "out"
            root.mkdir()
            (root / "mysql-80-pvc.yaml").write_text(
                """apiVersion: v1
kind: Secret
metadata:
  name: db-secret
  namespace: default
data:
  password: c2VjcmV0
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: dujiaoka
spec:
  template:
    spec:
      containers:
      - name: web
        image: webdevops/php-nginx:7.4
        env:
        - name: DB_HOST
          value: mysql
      volumes:
      - name: data
        nfs:
          server: 192.168.50.83
          path: /data/k8s_data/default/dujiaoka
""",
                encoding="utf-8",
            )
            summary = scan_linux_root(root, output)
            self.assertEqual(summary["linux_kubernetes"], 2)
            rows = [json.loads(line) for line in (output / "linux_kubernetes.jsonl").read_text().splitlines()]
            deployment = next(row for row in rows if row["kind"] == "Deployment")
            secret = next(row for row in rows if row["kind"] == "Secret")
            self.assertEqual(deployment["images"], ["webdevops/php-nginx:7.4"])
            self.assertEqual(deployment["nfs_sources"][0]["path"], "/data/k8s_data/default/dujiaoka")
            self.assertEqual(secret["secret_values"][0]["value"], "")
            self.assertEqual(secret["secret_values"][0]["secret_length"], 6)
            self.assertEqual(secret["secret_values"][0]["secret_sha256"], "2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b")

    def test_oversized_7z_stream_carving_recovers_embedded_file(self):
        sevenzip = Path.home() / ".macdfir" / "toolchain" / "binaries" / "sevenzip" / "7zz"
        if not sevenzip.exists():
            self.skipTest("sevenzip toolchain unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            payload = root / "payload.bin"
            payload.write_bytes(b"\xff\xd8\xff\xe0jpegdata" + b"0" * 200 + b"\xff\xd9" + b"z" * 4096)
            archive = root / "oversized.7z"
            subprocess.run([str(sevenzip), "a", str(archive), str(payload), "-y"], check=True, capture_output=True)
            case_path = root / "case"
            create_case(case_path, "stream carve")
            evidence = import_evidence(str(case_path), str(archive), "oversized")
            result = extract_archive(str(case_path), evidence["id"], max_files=10, max_bytes=32, timeout=60)
            self.assertEqual(result["status"], "completed")
            self.assertEqual(result["extracted_files"], 1)
            carved = list(Path(result["content_root"]).glob("*.jpg"))
            self.assertEqual(len(carved), 1)
            self.assertTrue(carved[0].read_bytes().startswith(b"\xff\xd8\xff\xe0"))

    def test_ios_filesystem_zip_detection_and_surface_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db_path = root / "sms.db"
            conn = sqlite3.connect(db_path)
            conn.execute("CREATE TABLE message(message_id INTEGER, text TEXT)")
            conn.execute("INSERT INTO message VALUES(1, 'flag{ioszip-surface}')")
            conn.commit()
            conn.close()
            archive_path = root / "ios-full.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.write(db_path, "private/var/mobile/Library/SMS/sms.db")
                archive.writestr("System/Library/CoreServices/SystemVersion.plist", plistlib.dumps({"ProductVersion": "18.0"}))
            evidence_type, metadata = detect_evidence_type(archive_path)
            self.assertEqual(evidence_type, "ios_filesystem_archive")
            mac_archive = root / "mac-full.zip"
            with zipfile.ZipFile(mac_archive, "w") as archive:
                archive.writestr("Users/test/Library/Preferences/test.plist", b"x")
                archive.writestr("private/var/db/dslocal/nodes/Default/users/test.plist", b"x")
                archive.writestr("System/Library/CoreServices/Finder.app/Contents/Info.plist", b"x")
            self.assertEqual(detect_evidence_type(mac_archive)[0], "macos_filesystem_archive")
            case_path = root / "case"
            create_case(case_path, "ios zip")
            evidence = import_evidence(str(case_path), str(archive_path), "ios zip")
            result = run_mobile_zip_scan(str(case_path), evidence["id"], timeout=120)
            self.assertEqual(result["status"], "completed")
            self.assertEqual(result["summary"]["staged_databases"], 1)
            self.assertGreaterEqual(result["summary"]["staged_plists"], 1)
            conn = connect(case_path)
            rows = conn.execute("SELECT storage_path FROM artifacts WHERE artifact_type='mobile_app_records'").fetchall()
            text = "".join(Path(row[0]).read_text(encoding="utf-8") for row in rows)
            self.assertIn("flag{ioszip-surface}", text)

    def test_cellebrite_ufd_metadata_detection_and_parse(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ufd = root / "device.ufd"
            ufd.write_text("[DeviceInfo]\nModel=iPhone14,5\nIMEI=123456789012345\n[Dumps]\nFileDump=device.zip\n", encoding="utf-8")
            self.assertEqual(detect_evidence_type(ufd)[0], "cellebrite_ufd_metadata")
            case_path = root / "case"
            create_case(case_path, "ufd")
            evidence = import_evidence(str(case_path), str(ufd), "ufd")
            result = run_mobile_acquisition_metadata(str(case_path), evidence["id"], timeout=60)
            self.assertEqual(result["status"], "completed")
            self.assertEqual(result["row_count"], 3)

    def test_android_live_data_scan_extracts_properties_and_events(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            live = root / "Live Data"
            live.mkdir()
            (live / "device_properties.txt").write_text("[ro.product.model]: [TestPhone]\n", encoding="utf-8")
            (live / "usage_stats.txt").write_text('time="2022-06-18 16:42:31" type=STANDBY_BUCKET_CHANGED package=com.example.app standbyBucket=5\n', encoding="utf-8")
            case_path = root / "case"
            create_case(case_path, "android live")
            evidence = import_evidence(str(case_path), str(root), "android")
            result = run_android_live_scan(str(case_path), evidence["id"])
            self.assertEqual(result["summary"]["properties"], 1)
            self.assertEqual(result["summary"]["events"], 1)



if __name__ == "__main__":
    unittest.main()


def test_py7zr_secure_password_extraction(tmp_path=None):
    import pytest
    pytest.importorskip("py7zr")
    import py7zr
    import tempfile
    from pathlib import Path
    from macdfir_sidecar.archive_extract import safe_extract_py7zr
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        archive = root / "encrypted.7z"
        with py7zr.SevenZipFile(archive, "w", password="secret") as zf:
            zf.writestr(b"secure-body", "safe.txt")
        out = root / "out"
        out.mkdir()
        result = safe_extract_py7zr(archive, out, 10, 1000, "wrong\nsecret")
        assert result == (1, 0, 11, True)
        assert (out / "safe.txt").read_bytes() == b"secure-body"


def test_tar_zst_stream_extraction(tmp_path=None):
    import shutil,subprocess,tarfile,tempfile
    from pathlib import Path
    from macdfir_sidecar.archive_extract import extract_tar_zst
    if not shutil.which('zstd'):
        import pytest;pytest.skip('zstd unavailable')
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp);src=root/'src';src.mkdir();(src/'flag.txt').write_text('zstflag')
        tar=root/'test.tar';zst=root/'test.tar.zst';out=root/'out';out.mkdir()
        with tarfile.open(tar,'w') as tf:tf.add(src/'flag.txt',arcname='flag.txt')
        subprocess.run(['zstd','-q','-f',str(tar),'-o',str(zst)],check=True)
        result=extract_tar_zst(zst,out,10,10000,10)
        assert result[:3]==(1,0,7)
        assert (out/'flag.txt').read_text()=='zstflag'

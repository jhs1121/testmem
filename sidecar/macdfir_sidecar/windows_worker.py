from __future__ import annotations

import base64
import codecs
from collections import defaultdict
import hashlib
import io
import binascii
import json
import logging
import re
import sqlite3
import struct
import shutil
import uuid
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import quote, urlparse

try:
    from .mft_slack_forensics import parse_mft_slack_file, write_mft_slack_handoff
except ImportError:
    from mft_slack_forensics import parse_mft_slack_file, write_mft_slack_handoff

ARRDIPI_VENDOR = Path(__file__).resolve().parents[1] / "vendor" / "arrdipi_codec"
if ARRDIPI_VENDOR.exists() and str(ARRDIPI_VENDOR) not in sys.path:
    sys.path.insert(0, str(ARRDIPI_VENDOR))
try:
    from arrdipi.codec.rle import RleCodec  # type: ignore
    from arrdipi.codec.rdp6_bitmap import Rdp6BitmapCodec  # type: ignore
except Exception:
    RleCodec = None
    Rdp6BitmapCodec = None

try:
    from evtx import PyEvtxParser
except ImportError:
    PyEvtxParser = None
try:
    from regipy.registry import RegistryHive
except ImportError:
    RegistryHive = None

try:
    import olefile
except ImportError:
    olefile = None

logging.getLogger("regipy.utils").setLevel(logging.CRITICAL)

try:
    from .browser_behavior import analyze_browser_behavior, analyze_browser_behavior_files
except ImportError:
    from browser_behavior import analyze_browser_behavior, analyze_browser_behavior_files

try:
    from .shellitems import join_path as join_shell_path, parse_item as parse_shell_item, iso_local as shell_iso_local, KNOWN_FOLDERS as SHELL_KNOWN_FOLDERS
except ImportError:
    from shellitems import join_path as join_shell_path, parse_item as parse_shell_item, iso_local as shell_iso_local, KNOWN_FOLDERS as SHELL_KNOWN_FOLDERS
try:
    from .ese_reader import EseDatabase, EseError, text_of
except ImportError:
    try:
        from ese_reader import EseDatabase, EseError, text_of
    except ImportError:
        EseDatabase = None
        EseError = Exception
        def text_of(value):
            return value

try:
    from .firefox_nss import decrypt_profile as decrypt_firefox_profile
except ImportError:
    try:
        from firefox_nss import decrypt_profile as decrypt_firefox_profile
    except ImportError:
        decrypt_firefox_profile = None

try:
    from .leveldb_forensics import iter_leveldb_directories, parse_leveldb_directory
except ImportError:
    try:
        from leveldb_forensics import iter_leveldb_directories, parse_leveldb_directory
    except ImportError:
        iter_leveldb_directories = None
        parse_leveldb_directory = None

try:
    from .wechat_dat import decrypt_wechat_dat
except ImportError:
    from wechat_dat import decrypt_wechat_dat

try:
    from .dedup_forensics import scan_dedup_chunkstore
except ImportError:
    try:
        from dedup_forensics import scan_dedup_chunkstore
    except ImportError:
        scan_dedup_chunkstore = None

try:
    from .supplychain_forensics import scan_npm_supply_chain
except ImportError:
    try:
        from supplychain_forensics import scan_npm_supply_chain
    except ImportError:
        scan_npm_supply_chain = None

try:
    from .onedrive_forensics import scan_onedrive
except ImportError:
    try:
        from onedrive_forensics import scan_onedrive
    except ImportError:
        scan_onedrive = None

try:
    from .recall_forensics import scan_recall
except ImportError:
    try:
        from recall_forensics import scan_recall
    except ImportError:
        scan_recall = None

try:
    from .teams_forensics import analyze_teams_records
except ImportError:
    try:
        from teams_forensics import analyze_teams_records
    except ImportError:
        analyze_teams_records = None

try:
    from .winhello_forensics import scan_winhello
except ImportError:
    try:
        from winhello_forensics import scan_winhello
    except ImportError:
        scan_winhello = None

try:
    from .browser_cache import scan_browser_caches
except ImportError:
    try:
        from browser_cache import scan_browser_caches
    except ImportError:
        scan_browser_caches = None

try:
    from .browser_extensions import scan_browser_extensions
except ImportError:
    try:
        from browser_extensions import scan_browser_extensions
    except ImportError:
        scan_browser_extensions = None

try:
    from ccl_chromium_reader.storage_formats import ccl_leveldb
    from ccl_chromium_reader.ccl_chromium_localstorage import LocalStoreDb
    from ccl_chromium_reader.ccl_chromium_sessionstorage import SessionStoreDb
    from ccl_chromium_reader.ccl_chromium_indexeddb import IndexedDb
except ImportError:
    ccl_leveldb = None
    LocalStoreDb = None
    SessionStoreDb = None
    IndexedDb = None

try:
    from mft import PyMftParser
except ImportError:
    PyMftParser = None

REGISTRY_NAMES = {"SAM", "SYSTEM", "SECURITY", "SOFTWARE", "NTUSER.DAT", "USRCLASS.DAT", "DEFAULT"}
MAX_SCAN_FILES = 5000
MAX_ROWS_PER_SOURCE = 100000


def append_jsonl(path: Path, rows: Iterator[dict[str, Any]]) -> int:
    count = 0
    with path.open("a", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
            count += 1
    return count


def file_header(path: Path, length: int = 16) -> bytes:
    try:
        with path.open("rb") as handle:
            return handle.read(length)
    except OSError:
        return b""


def candidate_kind(path: Path) -> str:
    if not path.is_file():
        return ""
    header = file_header(path)
    name = path.name.lower()
    if header.startswith(b"ElfFile\x00") or path.suffix.lower() == ".evtx":
        return "evtx"
    if name == "sam" and header.startswith(b"regf") and any((path.parent / candidate).is_file() for candidate in ("system", "SYSTEM")):
        return "sam_hive"
    if name == "security" and header.startswith(b"regf") and any((path.parent / candidate).is_file() for candidate in ("system", "SYSTEM")):
        return "security_hive"
    if header.startswith(b"regf") or path.name.upper() in REGISTRY_NAMES:
        return "registry"
    if header.startswith(b"SQLite format 3\x00") and name == "wpndatabase.db":
        return "windows_notifications"
    lowered_path = str(path).replace("\\", "/").lower()
    if name.endswith(".xml") and "/wlansvc/profiles/" in lowered_path:
        return "wifi_profile"
    if name == "everything.ini" or (name.endswith(".ini") and "/everything" in lowered_path):
        return "everything_config"
    if name.startswith("thumbcache_") and name.endswith(".db") and header.startswith(b"CMMM"):
        return "thumbcache"
    if name in {"thumbs.db", "ehthumbs.db", "ehthumbs_vista.db"} and header.startswith(bytes.fromhex("d0cf11e0a1b11ae1")):
        return "thumbs_db"
    if "/spool/printers/" in lowered_path and name.endswith((".shd", ".spl")):
        return "print_spool"
    if name.endswith(".rdp"):
        return "rdp_config"
    if header.startswith(RDP_CACHE_MAGIC) or (name.startswith("bcache") and name.endswith(".bmc")):
        return "rdp_bitmap_cache"
    if header.startswith(b"SQLite format 3\x00") and name in {"history", "places.sqlite", "cookies", "cookies.sqlite", "login data", "web data", "formhistory.sqlite"}:
        return "browser"
    if header.startswith(b"SQLite format 3\x00") and name == "activitiescache.db":
        return "windows_timeline"
    if header.startswith(b"SQLite format 3\x00") and name.endswith((".db", ".sqlite", ".sqlite3", ".db3")):
        return "generic_sqlite"
    if name in {"bookmarks", "logins.json", "local state"}:
        return "browser"
    if name.startswith(("session_", "tabs_", "sessionstore")):
        return "browser_session"
    if "/protect/" in lowered_path and re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", name):
        return "dpapi_masterkey"
    lowered_path = str(path).replace("\\", "/").lower()
    if any(token in lowered_path for token in ("sunlogin", "todesk", "anydesk", "rustdesk", "teamviewer")) and (name.endswith((".log", ".txt", ".1", ".2", ".3", ".4", ".5", ".6", ".7", ".8", ".9")) or ".log" in name):
        return "remote_access_log"
    if name.endswith(".lnk") or (len(header) >= 4 and header[:4] == b"L\x00\x00\x00"):
        return "lnk"
    if name.endswith(".automaticdestinations-ms") or name.endswith(".customdestinations-ms"):
        return "jumplist"
    if name in {"ntds.dit", "ntds"} and len(header) >= 8 and header[4:8] == b"\xef\xcd\xab\x89":
        return "ntds_dit"
    if len(header) >= 8 and header[4:8] == b"\xef\xcd\xab\x89":
        return "ese_database"
    if name.startswith("$i") and path.stat().st_size >= 24:
        return "recycle_bin"
    if name.endswith(".pf") or header.startswith(b"MAM\x04") or (len(header) >= 8 and header[4:8] == b"SCCA"):
        return "prefetch"
    if name.startswith("$mft") or (header.startswith(b"FILE") and path.stat().st_size >= 1024):
        return "mft"
    if name == "$j" or "usnjrnl" in name:
        return "usn"
    return ""


def parse_print_spool_file(path: Path, output_dir: Path, max_export_bytes: int = 100 * 1024 * 1024) -> tuple[list[dict[str, Any]], str]:
    try:
        data = path.read_bytes()
    except OSError as exc:
        return [], str(exc)
    lowered = path.name.lower()
    is_shd = lowered.endswith(".shd")
    is_spl = lowered.endswith(".spl")
    if not (is_shd or is_spl):
        return [], "not a print spool shadow/data file"
    strings = []
    for text in printable_utf16_strings(data, 3)[:100]:
        if text not in strings and len(text.strip()) >= 2:
            strings.append(text.strip())
    ascii_strings = [match.group(0).decode("ascii", "replace") for match in re.finditer(rb"[ -~]{4,200}", data[:1024 * 1024])]
    job_match = re.search(r"(\d{1,6})", path.stem)
    row: dict[str, Any] = {
        "record_type": "windows_print_spool_shadow" if is_shd else "windows_print_spool_data",
        "source_file": str(path),
        "file_name": path.name,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "job_id_filename_hint": int(job_match.group(1)) if job_match else "",
        "utf16_string_candidates": strings[:100],
        "ascii_string_candidates": ascii_strings[:100],
        "manual_next_step": "Windows print spool artifact preserved. SHD layouts vary by Windows version, so strings are labeled candidates rather than definitive owner/document/printer fields; pair SHD/SPL filenames and PrintService/PrintOperational events before attribution.",
    }
    rows = [row]
    if is_spl:
        export_dir = output_dir / "print_spool_exports"
        export_dir.mkdir(parents=True, exist_ok=True)
        format_hint = "unknown-raw"
        extension = ".bin"
        if data.startswith(b"%PDF-"):
            format_hint, extension = "pdf", ".pdf"
        elif data.startswith(b"%!PS"):
            format_hint, extension = "postscript", ".ps"
        elif len(data) > 44 and data[40:44] == b" EMF":
            format_hint, extension = "emf-spool", ".emf"
        elif data.startswith(b"\x1b"):
            format_hint, extension = "pcl-or-esc", ".pcl"
        export_path = ""
        if len(data) <= max_export_bytes:
            export_path = str(export_dir / f"{path.stem}-{hashlib.sha256(data).hexdigest()[:12]}{extension}")
            if not Path(export_path).exists():
                Path(export_path).write_bytes(data)
        row.update({"spool_format_hint": format_hint, "exported_file": export_path, "manual_next_step": "SPL print payload exported byte-exactly when size permits. Format detection is heuristic; render/parse the exported EMF/PDF/PostScript/PCL externally and pair with the same-numbered SHD plus PrintService events. SPL bytes can contain the full printed document."})
    return rows, ""


def iter_candidates(input_path: Path) -> Iterator[Path]:
    if input_path.is_file():
        yield input_path
        return
    scanned = 0
    for child in sorted(input_path.rglob("*")):
        if scanned >= MAX_SCAN_FILES:
            break
        if not child.is_file():
            continue
        scanned += 1
        yield child


def compact_value(value: Any, depth: int = 0) -> Any:
    if depth >= 4:
        return str(value)[:2048]
    if isinstance(value, str):
        return value if len(value) <= 4096 else value[:4096] + "…[truncated]"
    if isinstance(value, bytes):
        text = repr(value)
        return text if len(text) <= 4096 else text[:4096] + "…[truncated]"
    if isinstance(value, list):
        return [compact_value(item, depth + 1) for item in value[:50]]
    if isinstance(value, tuple):
        return [compact_value(item, depth + 1) for item in list(value)[:50]]
    if isinstance(value, dict):
        return {str(key)[:120]: compact_value(item, depth + 1) for key, item in list(value.items())[:80]}
    return value


def parse_json_data(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            value = json.loads(raw)
            return value if isinstance(value, dict) else {}
        except json.JSONDecodeError:
            return {}
    return {}


def flatten_event(event: dict[str, Any], source: Path) -> dict[str, Any]:
    data = parse_json_data(event.get("data"))
    event_data = data.get("Event") or {}
    system = event_data.get("System") or {}
    provider = system.get("Provider") or {}
    provider_attributes = provider.get("#attributes") or {}
    execution = system.get("Execution") or {}
    execution_attributes = execution.get("#attributes") or {}
    time_created = system.get("TimeCreated") or {}
    time_attributes = time_created.get("#attributes") or {}
    event_data_values = event_data.get("EventData") or event_data.get("UserData") or {}
    row = {
        "timestamp": event.get("timestamp") or time_attributes.get("SystemTime"),
        "event_record_id": event.get("event_record_id") or system.get("EventRecordID"),
        "event_id": system.get("EventID"),
        "channel": system.get("Channel"),
        "computer": system.get("Computer"),
        "provider": provider_attributes.get("Name"),
        "provider_guid": provider_attributes.get("Guid"),
        "level": system.get("Level"),
        "task": system.get("Task"),
        "opcode": system.get("Opcode"),
        "keywords": system.get("Keywords"),
        "process_id": execution_attributes.get("ProcessID"),
        "thread_id": execution_attributes.get("ThreadID"),
        "recovered": event.get("recovered"),
        "source_file": str(source),
    }
    if isinstance(event_data_values, dict):
        for key, value in event_data_values.items():
            clean_key = str(key).replace("#", "").replace("@", "")[:80]
            if clean_key and clean_key not in row:
                row[f"data_{clean_key}"] = compact_value(value)
    return row


def parse_evtx_file(path: Path, max_rows: int) -> tuple[list[dict[str, Any]], str]:
    rows: list[dict[str, Any]] = []
    error = ""
    try:
        if PyEvtxParser is None:
            return [], "python-evtx is unavailable in this runtime"
        parser = PyEvtxParser(str(path), skip_errors=True)
        for record in parser.records_json():
            rows.append(flatten_event(record, path))
            if len(rows) >= max_rows:
                break
    except Exception as exc:
        error = str(exc)[-1000:]
    return rows, error





def parse_recycle_bin_info_file(path: Path) -> dict[str, Any] | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if len(data) < 24 or not path.name.upper().startswith("$I"):
        return None
    version = int.from_bytes(data[0:8], "little")
    file_size = int.from_bytes(data[8:16], "little")
    deletion_filetime = int.from_bytes(data[16:24], "little")
    original_path = ""
    if version == 2 and len(data) >= 28:
        chars = int.from_bytes(data[24:28], "little")
        raw = data[28:28 + chars * 2]
        original_path = raw.decode("utf-16le", "replace").rstrip("\x00")
    elif version == 1:
        original_path = data[24:544].decode("utf-16le", "replace").split("\x00", 1)[0]
    if not original_path:
        return None
    paired_name = "$R" + path.name[2:] if path.name.startswith("$I") else "$R" + path.name[2:].lower()
    paired = path.with_name(paired_name)
    paired_exists = paired.is_file()
    paired_sha256 = ""
    paired_size = 0
    if paired_exists:
        try:
            paired_size = paired.stat().st_size
            if paired_size <= 50 * 1024 * 1024:
                paired_sha256 = hashlib.sha256(paired.read_bytes()).hexdigest()
        except OSError:
            pass
    return {
        "recycle_file": path.name,
        "paired_data_file": paired_name,
        "paired_data_exists": paired_exists,
        "paired_data_size": paired_size,
        "paired_data_sha256": paired_sha256,
        "format_version": version,
        "original_path": original_path,
        "original_name": original_path.rsplit("\\", 1)[-1],
        "file_size": file_size,
        "deletion_time": windows_filetime(deletion_filetime),
        "source_file": str(path),
        "manual_next_step": "Pair this metadata with the corresponding $R file to recover content; hashes and carved type can be compared with the original path/name.",
    }



def xpress_huffman_decompress(data: bytes, out_size: int) -> bytes:
    """Decompress one LZXPRESS Huffman block.

    Implements the Microsoft [MS-XCA] canonical Huffman format; adapted from
    the Apache-2.0 qnxprobe implementation found in the public crush-forensics
    project and used here for Windows MAM prefetch containers.
    """
    if len(data) < 256:
        raise ValueError("compressed block shorter than Huffman table")
    by_length = [[] for _ in range(16)]
    for index in range(256):
        byte = data[index]
        by_length[byte & 15].append(2 * index)
        by_length[byte >> 4].append(2 * index + 1)
    table = [0] * 32768
    filled = 0
    for length in range(1, 16):
        span = 1 << (15 - length)
        for symbol in sorted(by_length[length]):
            if filled + span > 32768:
                raise ValueError("invalid Huffman code lengths")
            table[filled:filled + span] = [symbol * 16 + length] * span
            filled += span
    end = len(data)
    pos = 256

    def word() -> int:
        nonlocal pos
        got = data[pos] | (data[pos + 1] << 8) if pos + 2 <= end else 0
        pos += 2
        return got

    bits = (word() << 16) | word()
    count = 32
    out = bytearray()
    while len(out) < out_size:
        entry = table[(bits >> (count - 15)) & 0x7FFF]
        if not entry:
            raise ValueError("invalid Huffman bitstream")
        count -= entry & 15
        bits &= (1 << count) - 1
        if count < 16:
            bits = (bits << 16) | word()
            count += 16
        symbol = entry >> 4
        if symbol < 256:
            out.append(symbol)
            continue
        symbol -= 256
        length = symbol & 15
        distance_bits = symbol >> 4
        if length == 15:
            if pos >= end:
                raise ValueError("match length outside compressed block")
            length = data[pos]
            pos += 1
            if length == 255:
                if pos + 2 > end:
                    raise ValueError("match length outside compressed block")
                length = data[pos] | (data[pos + 1] << 8)
                pos += 2
                if length < 15:
                    raise ValueError("invalid long match length")
                length -= 15
            length += 15
        length += 3
        distance = (bits >> (count - distance_bits)) & ((1 << distance_bits) - 1)
        count -= distance_bits
        bits &= (1 << count) - 1
        if count < 16:
            bits = (bits << 16) | word()
            count += 16
        distance += 1 << distance_bits
        if distance > len(out):
            raise ValueError("match distance before output start")
        begin = len(out) - distance
        if distance >= length:
            out += out[begin:begin + length]
        else:
            piece = bytes(out[begin:])
            out += (piece * (-(-length // distance)))[:length]
    return bytes(out[:out_size])


def decompress_mam_prefetch(data: bytes) -> tuple[bytes, str]:
    if not data.startswith(b"MAM\x04") or len(data) < 12:
        return data, ""
    uncompressed_size = int.from_bytes(data[4:8], "little")
    if uncompressed_size <= 0 or uncompressed_size > 16 * 1024 * 1024:
        raise ValueError("implausible MAM uncompressed size")
    try:
        decompressed = xpress_huffman_decompress(data[8:], uncompressed_size)
    except Exception as exc:
        raise ValueError(f"MAM LZXPRESS decompression failed: {exc}") from exc
    return decompressed, "lzxpress-huffman"


def prefetch_filetime_candidates(data: bytes) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for offset in range(0x54, min(len(data) - 8, 0x140), 4):
        value = int.from_bytes(data[offset:offset + 8], "little")
        stamp = windows_filetime(value)
        if stamp and stamp[:4].isdigit() and 1995 <= int(stamp[:4]) <= 2038:
            rows.append({"offset": hex(offset), "filetime": value, "timestamp": stamp})
    return rows


def parse_prefetch_file(path: Path) -> dict[str, Any] | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    compressed_mam = data.startswith(b"MAM\x04")
    decompression = ""
    decompression_error = ""
    if compressed_mam:
        try:
            data, decompression = decompress_mam_prefetch(data)
        except ValueError as exc:
            decompression_error = str(exc)
    if len(data) < 0x54 or data[4:8] != b"SCCA":
        if compressed_mam:
            return {
                "file_name": path.name,
                "compressed_mam": True,
                "decompression": decompression,
                "decompression_error": decompression_error,
                "parse_confidence": "compressed MAM prefetch preserved but decompression/header validation failed",
                "source_file": str(path),
            }
        return None
    version = int.from_bytes(data[0:4], "little")
    raw_name = data[16:76]
    executable_name = raw_name.decode("utf-16le", "ignore").split("\x00", 1)[0].strip("\x00")
    prefetch_hash = hex(int.from_bytes(data[76:80], "little")) if len(data) >= 80 else ""
    run_candidates: dict[str, int] = {}
    for offset in (0x90, 0xD0):
        if len(data) >= offset + 4:
            value = int.from_bytes(data[offset:offset + 4], "little")
            if 0 < value < 100000:
                run_candidates[hex(offset)] = value
    if version in {17, 23}:
        primary_count = run_candidates.get("0x90", 0)
    elif version >= 26:
        primary_count = run_candidates.get("0xd0", 0)
    else:
        primary_count = run_candidates.get("0x90") or run_candidates.get("0xd0", 0)
    times = prefetch_filetime_candidates(data)
    # Version 17/23 store one FILETIME at absolute 0x78; version 26+ stores
    # up to eight FILETIME values beginning at absolute 0x80.
    primary_time = ""
    exact_times: list[str] = []
    if version in {17, 23} and len(data) >= 0x80:
        primary_time = windows_filetime(int.from_bytes(data[0x78:0x80], "little"))
        exact_times = [primary_time] if primary_time else []
    elif version >= 26 and len(data) >= 0xC0:
        exact_times = [stamp for stamp in (windows_filetime(int.from_bytes(data[offset:offset + 8], "little")) for offset in range(0x80, 0xC0, 8)) if stamp]
        primary_time = exact_times[0] if exact_times else ""
    if not primary_time and times:
        primary_time = str(times[-1].get("timestamp") or "")
    return {
        "file_name": path.name,
        "executable_name": executable_name,
        "format_version": version,
        "compressed_mam": compressed_mam,
        "decompression": decompression,
        "decompression_error": decompression_error,
        "prefetch_hash": prefetch_hash,
        "run_count": primary_count,
        "run_count_candidates": run_candidates,
        "filetime_candidates": times,
        "last_execution_times": exact_times,
        "primary_last_execution": primary_time,
        "parse_confidence": "version-aware SCCA parse" + (" after MAM LZXPRESS decompression" if compressed_mam and decompression else ""),
        "source_file": str(path),
    }


def parse_appcompatcache_entries(data: bytes) -> list[dict[str, Any]]:
    """Parse ShimCache/AppCompatCache binary data for common Windows formats.

    Adapted from the MIT-licensed TRACE Forensic Toolkit parser; position 0 is
    the most recent entry. Modified time is file modification metadata, not
    execution time.
    """
    if len(data) < 8:
        return []
    signature = struct.unpack_from("<I", data, 0)[0]
    rows: list[dict[str, Any]] = []

    def add(path: str, modified_raw: int, executed: Any = None, layout: str = "") -> None:
        rows.append({
            "path": path.rstrip("\x00"),
            "file_name": path.rstrip("\x00").rsplit("\\", 1)[-1],
            "modified_time": windows_filetime(modified_raw),
            "position": len(rows),
            "executed": executed,
            "layout": layout,
            "interpretation": "ShimCache modified_time is file modification metadata, not execution time; position order is recency.",
        })

    if signature in (0x30, 0x34) and data[signature:signature + 4] == b"10ts":
        at = signature
        while at + 12 <= len(data) and data[at:at + 4] == b"10ts" and len(rows) < 4096:
            entry_size = struct.unpack_from("<I", data, at + 8)[0]
            body = data[at + 12:at + 12 + entry_size]
            if len(body) < 2:
                break
            path_size = struct.unpack_from("<H", body, 0)[0]
            path_end = 2 + path_size
            if path_end + 8 > len(body):
                break
            path = body[2:path_end].decode("utf-16le", "replace")
            modified = struct.unpack_from("<Q", body, path_end)[0]
            add(path, modified, None, "windows10-10ts")
            at += 12 + entry_size
        return rows
    if len(data) > 0x84 and data[0x80:0x84] in (b"00ts", b"10ts"):
        at = 0x80
        while at + 12 <= len(data) and data[at:at + 4] in (b"00ts", b"10ts") and len(rows) < 4096:
            win81 = data[at:at + 4] == b"10ts"
            entry_size = struct.unpack_from("<I", data, at + 8)[0]
            body = data[at + 12:at + 12 + entry_size]
            if len(body) < 2:
                break
            path_size = struct.unpack_from("<H", body, 0)[0]
            cursor = 2 + path_size
            if cursor + 12 > len(body):
                break
            path = body[2:cursor].decode("utf-16le", "replace")
            if win81:
                if cursor + 2 > len(body):
                    break
                package_size = struct.unpack_from("<H", body, cursor)[0]
                cursor += 2 + package_size
            if cursor + 12 > len(body):
                break
            insert_flags = struct.unpack_from("<I", body, cursor)[0]
            modified = struct.unpack_from("<Q", body, cursor + 8)[0]
            add(path, modified, bool(insert_flags & 2), "windows8-" + ("10ts" if win81 else "00ts"))
            at += 12 + entry_size
        return rows
    if signature in (0xBADC0FEE, 0xBADC0FFE):
        vista = signature == 0xBADC0FFE
        count = struct.unpack_from("<I", data, 4)[0]
        header = 8 if vista else 128
        layouts = [(24, "vista32"), (32, "vista64")] if vista else [(48, "win7-64"), (32, "win7-32")]
        for size, layout in layouts:
            if count > 4096 or header + size * count > len(data):
                continue
            temp: list[dict[str, Any]] = []
            valid = True
            for index in range(count):
                at = header + index * size
                length = struct.unpack_from("<H", data, at)[0]
                try:
                    if size == 48:
                        offset, modified, insert_flags = struct.unpack_from("<QQI", data, at + 8)
                    elif vista:
                        offset, modified, insert_flags = struct.unpack_from("<QQI", data, at + 8)
                    else:
                        offset, modified, insert_flags = struct.unpack_from("<IQI", data, at + 4)
                except struct.error:
                    valid = False
                    break
                if offset + length > len(data) or length % 2 or length > 4096:
                    valid = False
                    break
                path = data[offset:offset + length].decode("utf-16le", "replace")
                rows_before = len(rows)
                add(path, modified, bool(insert_flags & 2), layout)
                temp.append(rows.pop(rows_before))
            if valid and temp:
                rows.extend(temp)
                return rows
            rows = []
    return rows




def parse_shellbags_hive(path: Path, max_entries: int = 5000) -> list[dict[str, Any]]:
    """Parse ShellBag folder-viewing artifacts directly from NTUSER/UsrClass hives."""
    try:
        if RegistryHive is None:
            return [], "regipy is unavailable in this runtime"
        hive = RegistryHive(str(path))
    except Exception:
        return []
    roots = [
        r"\Local Settings\Software\Microsoft\Windows\Shell\BagMRU",
        r"\Software\Microsoft\Windows\Shell\BagMRU",
        r"\Software\Microsoft\Windows\ShellNoRoam\BagMRU",
    ]
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()

    def walk(key: Any, parents: list[dict[str, Any]], root_path: str, depth: int) -> None:
        if depth > 40 or len(rows) >= max_entries:
            return
        subkeys: dict[str, Any] = {}
        try:
            for subkey in key.iter_subkeys() or []:
                subkeys[str(subkey.name)] = subkey
        except Exception:
            subkeys = {}
        try:
            values = list(key.iter_values(as_json=False, trim_values=False) or [])
        except Exception:
            values = []
        for value in values:
            name = str(getattr(value, "name", ""))
            raw = getattr(value, "value", b"")
            if not name.isdigit() or not isinstance(raw, (bytes, bytearray)) or len(raw) < 3:
                continue
            data = bytes(raw)
            size = struct.unpack_from("<H", data, 0)[0]
            item = parse_shell_item(data[2:size] if 2 < size <= len(data) else data[2:])
            chain = parents + [item]
            folder_path = join_shell_path(chain)
            child = subkeys.get(name)
            updated = ""
            if child is not None:
                updated = windows_filetime(int(getattr(child.header, "last_modified", 0) or 0))
            if folder_path and folder_path not in seen:
                seen.add(folder_path)
                rows.append({
                    "path": folder_path,
                    "folder_name": folder_path.rsplit("\\", 1)[-1],
                    "registry_path": root_path + "\\" + "\\".join(str(part.get("name") or "?") for part in chain if part.get("kind") != "root")[:500],
                    "bag_value": name,
                    "depth": depth,
                    "updated": updated,
                    "created": shell_iso_local(item.get("created")) or "",
                    "modified": shell_iso_local(item.get("modified")) or "",
                    "accessed": shell_iso_local(item.get("accessed")) or "",
                    "mft_entry": item.get("mft_entry") or "",
                    "mft_sequence": item.get("mft_sequence") or "",
                    "kind": item.get("kind", ""),
                    "source_file": str(path),
                    "interpretation": "ShellBag updated time approximates last Explorer interaction/view update; item created/modified/accessed values are local DOS times without timezone.",
                })
            if child is not None:
                walk(child, chain, root_path, depth + 1)

    for root_path in roots:
        try:
            root = hive.get_key(root_path)
        except Exception:
            continue
        walk(root, [], root_path, 0)
    return rows


def extract_shimcache_direct(path: Path, max_entries: int = 4096) -> list[dict[str, Any]]:
    """Extract full ShimCache values directly from a SYSTEM hive.

    regipy's JSON recursion intentionally truncates large REG_BINARY values, so
    the high-value AppCompatCache value must be read without trimming. This is
    also much faster than walking every key in a large SYSTEM hive.
    """
    rows: list[dict[str, Any]] = []
    try:
        if RegistryHive is None:
            return [], "regipy is unavailable in this runtime"
        hive = RegistryHive(str(path))
    except Exception:
        return rows
    seen: set[tuple[str, str, int]] = set()
    for control_set in ["ControlSet001", "ControlSet002", "CurrentControlSet"]:
        try:
            key = hive.get_key(rf"\{control_set}\Control\Session Manager\AppCompatCache")
        except Exception:
            continue
        try:
            values = list(key.iter_values(as_json=True, trim_values=False))
        except Exception:
            continue
        for value in values:
            if str(getattr(value, "name", "")).lower() != "appcompatcache":
                continue
            raw_value = getattr(value, "value", b"")
            try:
                cache_data = bytes.fromhex(raw_value) if isinstance(raw_value, str) and re.fullmatch(r"[0-9A-Fa-f]+", raw_value) else bytes(raw_value)
            except (TypeError, ValueError):
                continue
            for entry in parse_appcompatcache_entries(cache_data):
                if len(rows) >= max_entries:
                    return rows
                key_tuple = (control_set, str(entry.get("path") or ""), int(entry.get("position") or 0))
                if key_tuple in seen:
                    continue
                seen.add(key_tuple)
                entry["control_set"] = control_set
                entry["registry_value"] = "AppCompatCache"
                entry["source_file"] = str(path)
                entry["direct_registry_parse"] = True
                rows.append(entry)
    return rows



def registry_binary_candidates(value: Any) -> bytes:
    raw = value.get("value") if isinstance(value, dict) else value
    if isinstance(raw, (bytes, bytearray)):
        return bytes(raw)
    if isinstance(raw, str) and re.fullmatch(r"[0-9A-Fa-f]{8,}", raw or ""):
        try:
            return bytes.fromhex(raw)
        except ValueError:
            return b""
    return b""


def meaningful_registry_text(text: str) -> bool:
    value = (text or "").strip()
    return len(value) >= 4 and any(ch.isalpha() for ch in value) and not re.fullmatch(r"[0-9A-Fa-f-]{8,}", value)


def printable_utf16_strings(data: bytes, min_chars: int = 3) -> list[str]:
    results: list[str] = []
    for match in re.finditer(rb"(?:[ -~]\x00){%d,400}" % min_chars, data):
        text = match.group(0).decode("utf-16le", "replace").strip("\x00")
        if text and text not in results:
            results.append(text)
    return results[:30]


def decode_registry_behavior_rows(registry_rows: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Decode high-value registry value encodings that flat key dumps cannot explain."""
    userassist: list[dict[str, Any]] = []
    typed_urls: list[dict[str, Any]] = []
    amcache: list[dict[str, Any]] = []
    shimcache: list[dict[str, Any]] = []
    registry_activity: list[dict[str, Any]] = []
    for row in registry_rows:
        key_path = str(row.get("key_path") or "")
        source = str(row.get("source_file") or "")
        values = row.get("values") or []
        if "\\UserAssist\\" in key_path and key_path.lower().endswith("\\count"):
            guid = key_path.split("\\UserAssist\\", 1)[-1].split("\\", 1)[0]
            for value in values:
                if not isinstance(value, dict) or not value.get("name") or str(value.get("name")) == "Version":
                    continue
                encoded_name = str(value.get("name") or "")
                decoded_name = codecs.decode(encoded_name, "rot13")
                raw_hex = str(value.get("value") or "")
                raw = b""
                if re.fullmatch(r"[0-9A-Fa-f]+", raw_hex) and len(raw_hex) % 2 == 0:
                    try:
                        raw = bytes.fromhex(raw_hex)
                    except ValueError:
                        raw = b""
                run4 = int.from_bytes(raw[4:8], "little") if len(raw) >= 8 else 0
                run8 = int.from_bytes(raw[8:12], "little") if len(raw) >= 12 else 0
                focus12 = int.from_bytes(raw[12:16], "little") if len(raw) >= 16 else 0
                focus_time16 = int.from_bytes(raw[16:20], "little") if len(raw) >= 20 else 0
                last_filetime = int.from_bytes(raw[60:68], "little") if len(raw) >= 68 else 0
                userassist.append({
                    "program_or_path": decoded_name,
                    "rot13_name": encoded_name,
                    "guid": guid,
                    "run_count": run4 or run8,
                    "run_count_offset4": run4,
                    "run_count_offset8": run8,
                    "focus_count": focus12,
                    "focus_time_ms": focus_time16,
                    "last_execution": windows_filetime(last_filetime),
                    "raw_bytes": len(raw),
                    "key_timestamp": row.get("timestamp", ""),
                    "source_file": source,
                    "decode_confidence": "rot13-name; count offsets are heuristic because UserAssist binary format varies by Windows version",
                })
        if key_path.lower().endswith("\\internet explorer\\typedurls"):
            for value in values:
                if isinstance(value, dict) and str(value.get("name") or "").lower().startswith("url"):
                    typed_urls.append({"name": value.get("name"), "url": value.get("value"), "key_timestamp": row.get("timestamp", ""), "source_file": source})
        lower_key = key_path.lower()
        key_timestamp = str(row.get("timestamp") or "")
        if lower_key.endswith("runmru"):
            order = ""
            for value in values:
                if str(value.get("name") or "").upper() == "MRUList":
                    order = str(value.get("value") or "")
            for value in values:
                name = str(value.get("name") or "")
                if len(name) == 1 and value.get("value"):
                    registry_activity.append({"activity_type": "run_mru_command", "command": str(value.get("value")), "mru_letter": name, "mru_order": order, "position": order.find(name) if order else "", "registry_key": key_path, "key_timestamp": key_timestamp, "source_file": source})
        if lower_key.endswith("typedpaths"):
            for value in values:
                if str(value.get("name") or "").lower().startswith("url") and value.get("value"):
                    registry_activity.append({"activity_type": "explorer_typed_path", "path_or_url": str(value.get("value")), "value_name": value.get("name"), "registry_key": key_path, "key_timestamp": key_timestamp, "source_file": source})
        if "recentdocs" in lower_key or "opensavepidlmru" in lower_key or "opensavemru" in lower_key or "lastvisitedpidlmru" in lower_key:
            artifact_type = "recentdocs_entry" if "recentdocs" in lower_key else "shell_dialog_mru_entry"
            for value in values:
                name = str(value.get("name") or "")
                if name.upper() in {"MRUListEx", "MRUList"}:
                    continue
                texts = [text for text in printable_utf16_strings(registry_binary_candidates(value)) if meaningful_registry_text(text)]
                if not texts and isinstance(value.get("value"), str) and not re.fullmatch(r"[0-9A-Fa-f]{20,}", str(value.get("value"))):
                    texts = [str(value.get("value"))]
                for text in texts[:5]:
                    registry_activity.append({"activity_type": artifact_type, "item_name": text, "value_name": name, "registry_key": key_path, "key_timestamp": key_timestamp, "source_file": source, "manual_next_step": "MRU binary order and shell item metadata are preserved in registry rows; correlate item_name with LNK, JumpLists, ShellBags and MFT."})
        if "tcpip\\parameters\\interfaces" in lower_key or "tcpip/parameters/interfaces" in lower_key:
            value_map = {str(value.get("name") or "").lower(): value.get("value") for value in values if isinstance(value, dict)}
            interface_guid = re.split(r"[\\/]", key_path)[-1]
            ip_values = value_map.get("ipaddress", value_map.get("dhcpipaddress", ""))
            if isinstance(ip_values, (list, tuple)):
                ip_addresses = [str(item) for item in ip_values if str(item) not in {"", "0.0.0.0"}]
            else:
                ip_addresses = [item for item in re.split(r"[,; ]+", str(ip_values or "")) if item and item != "0.0.0.0"]
            if ip_addresses or value_map.get("dhcpserver"):
                registry_activity.append({
                    "activity_type": "network_interface_ip_config",
                    "interface_guid": interface_guid,
                    "ip_addresses": ip_addresses,
                    "ip_address": ip_addresses[0] if ip_addresses else "",
                    "dhcp_enabled": value_map.get("enabledhcp", ""),
                    "dhcp_server": value_map.get("dhcpserver", ""),
                    "default_gateway": value_map.get("defaultgateway", value_map.get("dhcpdefaultgateway", "")),
                    "subnet_mask": value_map.get("subnetmask", value_map.get("dhcpsubnetmask", "")),
                    "registry_key": key_path,
                    "key_timestamp": key_timestamp,
                    "source_file": source,
                    "manual_next_step": "Tcpip interface GUID/IP configuration is extracted; correlate the interface GUID with NetworkCards/NetCfg registry keys and event logs to bind MAC address, adapter name and lease time.",
                })
        if "terminal server client\\servers" in lower_key or "terminal server client/servers" in lower_key:
            value_map = {str(value.get("name") or "").lower(): value.get("value") for value in values if isinstance(value, dict)}
            host = re.split(r"[\\/]", key_path)[-1]
            registry_activity.append({
                "activity_type": "rdp_server_connection",
                "host": host,
                "username_hint": value_map.get("usernamehint", value_map.get("username", "")),
                "cert_hash": value_map.get("certhash", ""),
                "registry_key": key_path,
                "key_timestamp": key_timestamp,
                "source_file": source,
                "manual_next_step": "Terminal Server Client Servers keys preserve hosts connected through mstsc/RDP plus username hints. Correlate with .rdp files, TerminalServices event logs and network flows.",
            })
        if "usbstor" in lower_key:
            value_map = {str(value.get("name") or "").lower(): value.get("value") for value in values if isinstance(value, dict)}
            enum_match = re.search(r"enum[\\/]usbstor[\\/](.+)$", key_path, re.I)
            if enum_match:
                segments = [segment for segment in re.split(r"[\\/]", enum_match.group(1)) if segment]
                class_key = segments[0] if segments else ""
                serial_number = segments[1] if len(segments) > 1 else ""
                vendor = product = revision = ""
                vendor_match = re.search(r"ven_([^&]+)", class_key, re.I)
                product_match = re.search(r"prod_([^&]+)", class_key, re.I)
                revision_match = re.search(r"rev_([^&]+)", class_key, re.I)
                if vendor_match:
                    vendor = vendor_match.group(1).replace("_", " ").strip()
                if product_match:
                    product = product_match.group(1).replace("_", " ").strip()
                if revision_match:
                    revision = revision_match.group(1).replace("_", " ").strip()
                registry_activity.append({
                    "activity_type": "usb_device_registry",
                    "device_key": class_key,
                    "serial_number": serial_number,
                    "vendor": vendor,
                    "product": product,
                    "revision": revision,
                    "friendly_name": value_map.get("friendlyname", ""),
                    "device_description": value_map.get("devicedesc", value_map.get("device desc", "")),
                    "service": value_map.get("service", ""),
                    "registry_key": key_path,
                    "key_timestamp": key_timestamp,
                    "source_file": source,
                    "manual_next_step": "USBSTOR class key, serial number and key timestamps are extracted; correlate with MountedDevices volume GUID/signature and ShellBags/MFT for exact drive letter and file access.",
                })
        if lower_key.endswith("mounteddevices"):
            for value in values:
                name = str(value.get("name") or "")
                if not name.startswith("\\??\\Volume") and not name.lower().endswith("devices\\c:") and name != "C:":
                    continue
                raw = registry_binary_candidates(value)
                texts = printable_utf16_strings(raw, 4)
                registry_activity.append({"activity_type": "mounted_device", "device_name": name, "volume_signature_hex": raw[:16].hex(), "decoded_device_path": texts[0] if texts else "", "registry_key": key_path, "key_timestamp": key_timestamp, "source_file": source})
        if "appcompatcache" in key_path.lower():
            for value in values:
                if not isinstance(value, dict) or str(value.get("name") or "").lower() not in {"appcompatcache", "cachemainsdb"}:
                    continue
                raw_hex = str(value.get("value") or "")
                if not re.fullmatch(r"[0-9A-Fa-f]+", raw_hex) or len(raw_hex) % 2:
                    continue
                try:
                    cache_data = bytes.fromhex(raw_hex)
                except ValueError:
                    continue
                for entry in parse_appcompatcache_entries(cache_data):
                    entry["registry_value"] = value.get("name")
                    entry["key_timestamp"] = row.get("timestamp", "")
                    entry["source_file"] = source
                    shimcache.append(entry)
        if "\\inventoryapplicationfile\\" in key_path.lower() and values:
            value_map = {str(value.get("name") or "").lower(): value.get("value") for value in values if isinstance(value, dict)}
            amcache.append({
                "program_key": key_path.rsplit("\\", 1)[-1],
                "path": value_map.get("lowercaselongpath", ""),
                "name": value_map.get("name", ""),
                "original_file_name": value_map.get("originalfilename", ""),
                "publisher": value_map.get("publisher", ""),
                "version": value_map.get("version", ""),
                "binary_type": value_map.get("binarytype", ""),
                "product_name": value_map.get("productname", ""),
                "product_version": value_map.get("productversion", ""),
                "file_id": value_map.get("fileid", ""),
                "program_id": value_map.get("programid", ""),
                "size": value_map.get("size", ""),
                "link_date": value_map.get("linkdate", ""),
                "usn": value_map.get("usn", ""),
                "key_timestamp": row.get("timestamp", ""),
                "source_file": source,
                "manual_next_step": "FileId/ProgramId are opaque identifiers rather than universally guaranteed SHA1 values across Windows builds; correlate path/name/size/USN with MFT and Prefetch before treating them as hashes.",
            })
    return {"userassist": userassist, "typed_urls": typed_urls, "amcache": amcache, "shimcache": shimcache, "registry_activity": registry_activity}


def decrypt_vnc_password_blob(data: bytes) -> bytes:
    try:
        from Crypto.Cipher import DES  # type: ignore
    except ImportError:
        return b""
    if len(data) < 8:
        return b""
    key = bytes.fromhex("e84ad660c4721ae0")
    cipher = DES.new(key, DES.MODE_ECB)
    plaintext = b"".join(cipher.decrypt(data[index:index + 8]) for index in range(0, len(data) - 7, 8))
    return plaintext.rstrip(b"\x00")


def extract_remote_access_registry_rows(registry_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    vnc_key_names = {"password": "primary", "passwordviewonly": "view_only", "passwordviewonlyreadonly": "view_only"}
    for registry_row in registry_rows:
        key_path = str(registry_row.get("key_path") or "")
        lowered_key = key_path.lower()
        is_vnc_server = (
            lowered_key.endswith("\\software\\tightvnc\\server")
            or "\\software\\ultravnc" in lowered_key
            or "\\software\\realvnc" in lowered_key
            or "\\software\\tightvnc\\server" in lowered_key
        )
        if not is_vnc_server:
            continue
        product = "TightVNC" if "tightvnc" in lowered_key else ("UltraVNC" if "ultravnc" in lowered_key else "RealVNC")
        for value in registry_row.get("values") or []:
            if not isinstance(value, dict):
                continue
            value_name = str(value.get("name") or "")
            if value_name.lower() not in vnc_key_names:
                continue
            raw_value = value.get("value")
            if isinstance(raw_value, str):
                try:
                    encrypted = bytes.fromhex(raw_value)
                except ValueError:
                    continue
            elif isinstance(raw_value, (bytes, bytearray)):
                encrypted = bytes(raw_value)
            else:
                continue
            plaintext = decrypt_vnc_password_blob(encrypted)
            printable = bool(plaintext) and sum(32 <= byte < 127 for byte in plaintext) / len(plaintext) > 0.85
            rows.append({
                "record_type": "remote_access_encrypted_password",
                "software": product,
                "credential_role": vnc_key_names.get(value_name.lower(), value_name.lower()),
                "registry_key": key_path,
                "registry_value": value_name,
                "key_timestamp": registry_row.get("timestamp", ""),
                "encrypted_hex": encrypted.hex(),
                "encrypted_sha256": hashlib.sha256(encrypted).hexdigest(),
                "algorithm": "VNC legacy DES-ECB fixed key e84ad660c4721ae0",
                "decryption_verified": printable,
                "plaintext_sha256": hashlib.sha256(plaintext).hexdigest() if plaintext else "",
                "plaintext_length": len(plaintext) if plaintext else 0,
                "plaintext_redacted": True,
                "source_file": registry_row.get("source_file", ""),
                "manual_next_step": "The decrypted VNC password is verified but redacted from case JSONL. To reveal it manually in a controlled workspace, run: printf '" + encrypted.hex() + "' | xxd -r -p | openssl enc -des-ecb -d -nopad -K e84ad660c4721ae0 -provider legacy -provider default",
            })
    return rows


def parse_registry_file(path: Path, max_rows: int) -> tuple[list[dict[str, Any]], str]:
    rows: list[dict[str, Any]] = []
    error = ""
    try:
        if RegistryHive is None:
            return [], "regipy is unavailable in this runtime"
        hive = RegistryHive(str(path))
        hive_type = getattr(hive, "hive_type", "")
        for subkey in hive.recurse_subkeys(as_json=True):
            item = subkey.to_dict() if hasattr(subkey, "to_dict") else dict(subkey)
            values = []
            for value in item.get("values") or []:
                if isinstance(value, dict):
                    values.append(value)
                else:
                    values.append({"name": getattr(value, "name", ""), "value": compact_value(getattr(value, "value", "")), "value_type": getattr(value, "value_type", "")})
            row = {
                "timestamp": item.get("timestamp"),
                "key_path": item.get("path"),
                "key_name": item.get("subkey_name"),
                "values_count": item.get("values_count"),
                "values": [(value if "appcompatcache" in str(item.get("path") or "").lower() else compact_value(value)) for value in values[:100]],
                "hive_type": hive_type,
                "source_file": str(path),
            }
            rows.append(row)
            if len(rows) >= max_rows:
                break
    except Exception as exc:
        error = str(exc)[-1000:]
    return rows, error


ASCII_STRING_RE = re.compile(rb"[ -~]{8,400}")
UTF16LE_STRING_RE = re.compile(rb"(?:[ -~]\x00){8,400}")
FLAG_RE = re.compile(r"(?i)(?:flagy|flag|ctf|dasctf|nssctf|cyberpeace)\{[^\r\n\t\x00{}]{4,180}\}")


def xor_encoded_text(text: str, key_bytes: bytes) -> str:
    raw = text.encode("latin1", "ignore")
    if not key_bytes:
        return ""
    return bytes(value ^ key_bytes[index % len(key_bytes)] for index, value in enumerate(raw)).decode("latin1", "ignore")


def decode_archive_confession(encoded_name: str) -> dict[str, Any]:
    """Decode archive filenames used as self-describing covert notes.

    Public triage images have used base64-encoded archive names containing a
    plaintext confession such as ``Encoding: XOR with 01`` and an encoded flag.
    Keep the raw and intermediate values so an analyst can reproduce each step.
    """
    row: dict[str, Any] = {"base64_filename": encoded_name}
    padded = encoded_name + "=" * ((4 - len(encoded_name) % 4) % 4)
    try:
        decoded = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        row["status"] = "not-valid-base64"
        return row
    row["decoded_bytes_hex"] = decoded[:256].hex()
    text = decoded.decode("utf-8", "replace")
    row["decoded_text"] = text
    encoding = re.search(r"(?im)^\s*Encoding\s*:\s*XOR\s+with\s+([0-9A-Fa-fxX]+)\s*$", text)
    encoded_flag = re.search(r"(?im)^\s*Encoded\s+Flag\s*:\s*([^\r\n]+)\s*$", text)
    if encoded_flag:
        row["encoded_flag"] = encoded_flag.group(1).strip()
    if encoding and encoded_flag:
        key_text = encoding.group(1).strip()
        try:
            key_bytes = bytes.fromhex(key_text[2:] if key_text.lower().startswith("0x") else key_text)
        except ValueError:
            key_bytes = key_text.encode("latin1", "ignore")
        plaintext = xor_encoded_text(row["encoded_flag"], key_bytes)
        row["xor_key_hex"] = key_bytes.hex()
        row["xor_plaintext"] = plaintext
        match = FLAG_RE.search(plaintext)
        if match:
            row["flag_candidate"] = match.group(0)
            row["status"] = "flag-decoded"
        else:
            row["status"] = "xor-decoded"
    else:
        match = FLAG_RE.search(text)
        if match:
            row["flag_candidate"] = match.group(0)
            row["status"] = "flag-in-decoded-name"
        else:
            row["status"] = "decoded"
    return row


def scan_registry_transaction_log(path: Path, max_strings: int = 20000) -> tuple[list[dict[str, Any]], str]:
    rows: list[dict[str, Any]] = []
    error = ""
    try:
        data = path.read_bytes()
    except OSError as exc:
        return rows, str(exc)
    seen: set[str] = set()
    try:
        string_matches = [(match.start(), match.group().decode("latin1", "ignore"), "ascii") for match in ASCII_STRING_RE.finditer(data)]
        string_matches.extend((match.start(), match.group().decode("utf-16le", "ignore"), "utf16le") for match in UTF16LE_STRING_RE.finditer(data))
        for offset, text, string_encoding in sorted(string_matches):
            if len(rows) >= max_strings:
                break
            if not re.search(r"(?i)\.(zip|rar|7z)\b", text):
                continue
            archive_paths = re.findall(r"(?i)(?:[A-Za-z]:\\|\\\\)?[^\s\"'<>|]{8,260}?\.(?:zip|rar|7z)", text)
            for archive_path in archive_paths:
                if archive_path in seen:
                    continue
                seen.add(archive_path)
                basename = archive_path.replace("/", "\\").rsplit("\\", 1)[-1]
                stem = basename.rsplit(".", 1)[0]
                row = {
                    "kind": "registry_transaction_archive_name",
                    "source_file": str(path),
                    "offset": offset,
                    "string_encoding": string_encoding,
                    "raw_string": text[:1000],
                    "archive_path": archive_path,
                    "archive_name": basename,
                    "archive_name_sha256": __import__("hashlib").sha256(basename.encode("utf-8", "ignore")).hexdigest(),
                }
                if re.fullmatch(r"[A-Za-z0-9+/]{20,240}={0,2}", stem):
                    row.update(decode_archive_confession(stem))
                direct_flag = FLAG_RE.search(text)
                if direct_flag and not row.get("flag_candidate"):
                    row["flag_candidate"] = direct_flag.group(0)
                rows.append(row)
    except Exception as exc:
        error = str(exc)[-1000:]
    return rows, error


def iter_registry_transaction_logs(input_path: Path) -> Iterator[Path]:
    candidates: list[Path] = []
    if input_path.is_file():
        name = input_path.name.lower()
        if name.endswith((".log1", ".log2")):
            candidates.append(input_path)
        else:
            for suffix in (".LOG1", ".LOG2", ".log1", ".log2"):
                sibling = input_path.with_name(input_path.name + suffix)
                if sibling.is_file():
                    candidates.append(sibling)
    elif input_path.is_dir():
        scanned = 0
        for child in sorted(input_path.rglob("*")):
            if scanned >= MAX_SCAN_FILES:
                break
            if child.is_file():
                scanned += 1
                if child.name.lower().endswith((".log1", ".log2")) and child.stat().st_size <= 512 * 1024 * 1024:
                    candidates.append(child)
    seen: set[Path] = set()
    for path in candidates:
        try:
            resolved = path.resolve()
        except OSError:
            resolved = path
        if resolved not in seen:
            seen.add(resolved)
            yield path


def write_registry_log_handoff(output_dir: Path, rows: list[dict[str, Any]]) -> str:
    if not rows:
        return ""
    path = output_dir / "registry_transaction_log_handoff.md"
    lines = [
        "# Registry transaction-log analyst handoff",
        "",
        "These strings came from dirty/uncommitted `.LOG1`/`.LOG2` registry transaction data, not necessarily the committed hive keys.",
        "",
    ]
    for row in rows[:100]:
        lines.append(f"## `{row.get('archive_path')}`")
        lines.append(f"- source `{row.get('source_file')}` offset `{row.get('offset')}`")
        lines.append(f"- archive name SHA256 `{row.get('archive_name_sha256')}`")
        if row.get("decoded_text"):
            lines.append("- base64-decoded filename text:")
            lines.append("```text")
            lines.append(str(row.get("decoded_text"))[:1200])
            lines.append("```")
        if row.get("xor_plaintext"):
            lines.append(f"- XOR key hex `{row.get('xor_key_hex')}` plaintext `{row.get('xor_plaintext')}`")
        if row.get("flag_candidate"):
            lines.append(f"- flag candidate `{row.get('flag_candidate')}`")
        lines.append("")
    lines.append("Manual next step: replay the base64 and XOR transforms exactly as recorded, then inspect the recovered archive filename/path in the original filesystem or triage collection.")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(path)

def chrome_time(value: Any) -> Any:
    if not isinstance(value, (int, float)) or value <= 0:
        return value
    try:
        return (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=value)).isoformat()
    except (OverflowError, ValueError):
        return value


def unix_time(value: Any) -> Any:
    if not isinstance(value, (int, float)) or value <= 0:
        return value
    try:
        return datetime.fromtimestamp(value, tz=timezone.utc).isoformat()
    except (OverflowError, ValueError):
        return value


def unix_micro_time(value: Any) -> Any:
    if not isinstance(value, (int, float)) or value <= 0:
        return value
    try:
        return datetime.fromtimestamp(value / 1_000_000, tz=timezone.utc).isoformat()
    except (OverflowError, ValueError):
        return value


def connect_sqlite_readonly(path: Path) -> sqlite3.Connection:
    quoted = quote(str(path.resolve()), safe="/")
    conn = sqlite3.connect(f"file:{quoted}?mode=ro&immutable=1", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def table_exists(conn: sqlite3.Connection, name: str) -> bool:
    return bool(conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone())


def table_columns(conn: sqlite3.Connection, name: str) -> set[str]:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({name})").fetchall()}


def parse_chrome_history(conn: sqlite3.Connection, source: Path, max_rows: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    history: list[dict[str, Any]] = []
    downloads: list[dict[str, Any]] = []
    if table_exists(conn, "visits") and table_exists(conn, "urls"):
        query = """
        SELECT visits.id AS visit_id, visits.visit_time, visits.transition, visits.visit_duration,
               urls.url, urls.title, urls.visit_count, urls.typed_count
        FROM visits JOIN urls ON urls.id=visits.url
        ORDER BY visits.visit_time DESC LIMIT ?
        """
        for row in conn.execute(query, (max_rows,)).fetchall():
            history.append({
                "browser": "chromium",
                "timestamp": chrome_time(row["visit_time"]),
                "url": row["url"],
                "title": row["title"],
                "visit_count": row["visit_count"],
                "typed_count": row["typed_count"],
                "transition": row["transition"],
                "visit_duration_us": row["visit_duration"],
                "source_file": str(source),
            })
    elif table_exists(conn, "urls"):
        for row in conn.execute("SELECT * FROM urls ORDER BY last_visit_time DESC LIMIT ?", (max_rows,)).fetchall():
            history.append({
                "browser": "chromium",
                "timestamp": chrome_time(row["last_visit_time"]),
                "url": row["url"],
                "title": row["title"],
                "visit_count": row["visit_count"],
                "typed_count": row["typed_count"],
                "source_file": str(source),
            })
    if table_exists(conn, "downloads"):
        columns = table_columns(conn, "downloads")
        for row in conn.execute("SELECT * FROM downloads LIMIT ?", (max_rows,)).fetchall():
            item = {key: compact_value(row[key]) for key in row.keys()}
            for key in list(item):
                if key.endswith("_time"):
                    item[key] = chrome_time(item[key])
            item["browser"] = "chromium"
            item["source_file"] = str(source)
            item["columns"] = sorted(columns)
            downloads.append(item)
    return history, downloads


def parse_firefox_history(conn: sqlite3.Connection, source: Path, max_rows: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    history: list[dict[str, Any]] = []
    if table_exists(conn, "moz_historyvisits") and table_exists(conn, "moz_places"):
        query = """
        SELECT h.id AS visit_id, h.visit_date, h.visit_type,
               p.url, p.title, p.visit_count, p.last_visit_date
        FROM moz_historyvisits h JOIN moz_places p ON p.id=h.place_id
        ORDER BY h.visit_date DESC LIMIT ?
        """
        for row in conn.execute(query, (max_rows,)).fetchall():
            history.append({
                "browser": "firefox",
                "timestamp": unix_micro_time(row["visit_date"]),
                "url": row["url"],
                "title": row["title"],
                "visit_count": row["visit_count"],
                "visit_type": row["visit_type"],
                "last_visit_time": unix_micro_time(row["last_visit_date"]),
                "source_file": str(source),
            })
    elif table_exists(conn, "moz_places"):
        for row in conn.execute("SELECT * FROM moz_places ORDER BY last_visit_date DESC LIMIT ?", (max_rows,)).fetchall():
            history.append({
                "browser": "firefox",
                "timestamp": unix_micro_time(row["last_visit_date"]),
                "url": row["url"],
                "title": row["title"],
                "visit_count": row["visit_count"],
                "source_file": str(source),
            })
    return history, []



def blob_evidence(value: Any) -> dict[str, Any]:
    if not isinstance(value, (bytes, bytearray)) or not value:
        return {}
    data = bytes(value)
    result: dict[str, Any] = {"encrypted_sha256": hashlib.sha256(data).hexdigest(), "encrypted_base64": base64.b64encode(data[:8192]).decode(), "encrypted_bytes": len(data)}
    if data.startswith((b"v10", b"v11", b"v20")) and len(data) >= 16:
        try:
            from Crypto.Cipher import AES  # type: ignore
            key = hashlib.pbkdf2_hmac("sha1", b"peanuts", b"saltysalt", 1, 16)
            cipher = AES.new(key, AES.MODE_CBC, b" " * 16)
            padded = cipher.decrypt(data[3:])
            pad = padded[-1]
            plaintext = padded[:-pad] if 0 < pad <= 16 and padded.endswith(bytes([pad]) * pad) else b""
            printable = sum(32 <= byte < 127 or byte in (9, 10, 13) for byte in plaintext)
            if plaintext and printable / len(plaintext) > 0.9:
                result.update({
                    "linux_chromium_legacy_decryptable": True,
                    "plaintext_sha256": hashlib.sha256(plaintext).hexdigest(),
                    "plaintext_bytes": len(plaintext),
                    "plaintext_note": "Legacy Linux/Chrome AES-CBC decryption succeeded; plaintext withheld from JSONL because it may be a session token or password.",
                })
        except Exception:
            pass
    if data.startswith((b"v10", b"v11", b"v20")) and len(data) >= 31:
        version = data[:3].decode("ascii", "replace")
        nonce = data[3:15]
        ciphertext = data[15:-16]
        result.update({
            "encryption_scheme": "chromium_aes_256_gcm",
            "chromium_blob_version": version,
            "aes_gcm_nonce_hex": nonce.hex(),
            "aes_gcm_ciphertext_bytes": len(ciphertext),
            "aes_gcm_tag_hex": data[-16:].hex(),
            "decryption_handoff": "Decrypt Chromium Local State os_crypt.encrypted_key with DPAPI, then AES-256-GCM decrypt ciphertext bytes with this 12-byte nonce and final 16-byte tag.",
        })
    elif data:
        result.update({"encryption_scheme": "dpapi_or_legacy_chromium", "decryption_handoff": "No v10/v11/v20 prefix; preserve bytes and try Windows DPAPI user masterkey decryption before browser-value parsing."})
    return result


def decode_activity_payload(value: Any) -> dict[str, Any]:
    result: dict[str, Any] = {}
    if value is None:
        return result
    data = value if isinstance(value, (bytes, bytearray)) else str(value).encode("utf-8", "replace")
    data = bytes(data)
    if not data:
        return result
    result.update({"payload_sha256": hashlib.sha256(data).hexdigest(), "payload_bytes": len(data), "payload_base64": base64.b64encode(data[:8192]).decode()})
    text = ""
    try:
        decoded = data.decode("utf-8")
        if decoded.startswith(("{", "[")):
            text = decoded
    except UnicodeDecodeError:
        pass
    if text:
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                for key in ("displayText", "contentUri", "activationUri", "appDisplayName", "description", "type", "backgroundColor"):
                    if parsed.get(key) not in (None, ""):
                        result[f"payload_{key}"] = compact_value(parsed.get(key))
                attribution = parsed.get("attribution")
                if isinstance(attribution, dict):
                    for key in ("appDisplayName", "packageId", "alternateId", "iconUri"):
                        if attribution.get(key):
                            result[f"attribution_{key}"] = compact_value(attribution.get(key))
        except json.JSONDecodeError:
            result["payload_text_preview"] = compact_value(text[:1000])
    return result


def timeline_id_text(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)) and len(value) == 16:
        try:
            return str(uuid.UUID(bytes_le=bytes(value)))
        except Exception:
            return bytes(value).hex()
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    return str(value or "")


def parse_windows_timeline_db(path: Path, max_rows: int) -> tuple[list[dict[str, Any]], str]:
    try:
        conn = connect_sqlite_readonly(path)
    except Exception as exc:
        return [], str(exc)[:300]
    rows: list[dict[str, Any]] = []
    try:
        conn.row_factory = sqlite3.Row
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        package_names: dict[str, str] = {}
        if "Activity_PackageId" in tables:
            for package in conn.execute("SELECT * FROM Activity_PackageId LIMIT 1000"):
                keys = package.keys()
                package_names[timeline_id_text(package["ActivityId"] if "ActivityId" in keys else "")] = str(package["PackageName"] if "PackageName" in keys else "")
        for table, operation in (("Activity", "current"), ("ActivityOperation", "operation_history")):
            if table not in tables:
                continue
            columns = table_columns(conn, table)
            select = ", ".join(f'"{column}"' for column in sorted(columns))
            for row in conn.execute(f"SELECT {select} FROM {table} LIMIT ?", (max_rows,)).fetchall():
                keys = row.keys()
                get = lambda name: row[name] if name in keys else None
                activity_id = timeline_id_text(get("Id"))
                output: dict[str, Any] = {
                    "record_type": "windows_timeline_activity",
                    "table": table,
                    "operation": operation,
                    "activity_id": activity_id,
                    "app_id": compact_value(get("AppId")),
                    "package_name": package_names.get(activity_id, ""),
                    "app_activity_id": compact_value(get("AppActivityId")),
                    "activity_type": get("ActivityType"),
                    "activity_status": get("ActivityStatus"),
                    "last_modified": unix_time(get("LastModifiedTime")),
                    "start_time": unix_time(get("StartTime")),
                    "end_time": unix_time(get("EndTime")),
                    "expiration_time": unix_time(get("ExpirationTime")),
                    "last_modified_on_client_raw": get("LastModifiedOnClient"),
                    "platform_device_id": compact_value(get("PlatformDeviceId")),
                    "clipboard_payload_present": bool(get("ClipboardPayload")),
                    "source_file": str(path),
                    "manual_next_step": "Windows Timeline Activity rows preserve payload hashes/base64 and application/activity identifiers. Correlate StartTime/LastModified with MFT, LNK, JumpLists and browser history; clipboard payloads are preserved as binary metadata rather than decoded plaintext because they may contain credentials.",
                }
                if get("ClipboardPayload"):
                    clip = bytes(get("ClipboardPayload")) if isinstance(get("ClipboardPayload"), (bytes, bytearray)) else str(get("ClipboardPayload")).encode()
                    output.update({"clipboard_payload_sha256": hashlib.sha256(clip).hexdigest(), "clipboard_payload_bytes": len(clip), "clipboard_payload_base64": base64.b64encode(clip[:4096]).decode()})
                output.update(decode_activity_payload(get("Payload")))
                original = decode_activity_payload(get("OriginalPayload"))
                for key, value in original.items():
                    output[f"original_{key}"] = value
                rows.append(output)
                if len(rows) >= max_rows * 2:
                    break
    except Exception as exc:
        try:
            conn.close()
        except Exception:
            pass
        return rows, str(exc)[:300]
    conn.close()
    return rows, ""


def parse_browser_extras(conn: sqlite3.Connection, source: Path, max_rows: int) -> dict[str, list[dict[str, Any]]]:
    extras: dict[str, list[dict[str, Any]]] = {"cookies": [], "credentials": [], "autofill": []}
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    if "cookies" in tables:
        columns = table_columns(conn, "cookies")
        select = ", ".join(f'"{column}"' for column in sorted(columns))
        for row in conn.execute(f"SELECT {select} FROM cookies LIMIT ?", (max_rows,)).fetchall():
            encrypted = row["encrypted_value"] if "encrypted_value" in row.keys() else b""
            extras["cookies"].append({
                "browser": "chromium",
                "host_key": row["host_key"] if "host_key" in row.keys() else "",
                "name": row["name"] if "name" in row.keys() else "",
                "path": row["path"] if "path" in row.keys() else "",
                "value_present": bool(row["value"]) if "value" in row.keys() else False,
                "expires": chrome_time(row["expires_utc"]) if "expires_utc" in row.keys() else "",
                "last_access": chrome_time(row["last_access_utc"]) if "last_access_utc" in row.keys() else "",
                "is_secure": row["is_secure"] if "is_secure" in row.keys() else "",
                "is_httponly": row["is_httponly"] if "is_httponly" in row.keys() else "",
                **blob_evidence(encrypted),
                "source_file": str(source),
            })
    if "moz_cookies" in tables:
        for row in conn.execute("SELECT * FROM moz_cookies LIMIT ?", (max_rows,)).fetchall():
            extras["cookies"].append({
                "browser": "firefox",
                "host_key": row["host"] if "host" in row.keys() else "",
                "name": row["name"] if "name" in row.keys() else "",
                "path": row["path"] if "path" in row.keys() else "",
                "value_preview": compact_value(row["value"]) if "value" in row.keys() else "",
                "expires": unix_time(row["expiry"]) if "expiry" in row.keys() else "",
                "last_access": unix_micro_time(row["lastAccessed"]) if "lastAccessed" in row.keys() else "",
                "is_secure": row["isSecure"] if "isSecure" in row.keys() else "",
                "is_httponly": row["isHttpOnly"] if "isHttpOnly" in row.keys() else "",
                "source_file": str(source),
            })
    if "logins" in tables:
        for row in conn.execute("SELECT * FROM logins LIMIT ?", (max_rows,)).fetchall():
            encrypted = row["password_value"] if "password_value" in row.keys() else b""
            extras["credentials"].append({
                "browser": "chromium",
                "origin_url": row["origin_url"] if "origin_url" in row.keys() else "",
                "action_url": row["action_url"] if "action_url" in row.keys() else "",
                "username": row["username_value"] if "username_value" in row.keys() else "",
                "date_created": chrome_time(row["date_created"]) if "date_created" in row.keys() else "",
                "date_last_used": chrome_time(row["date_last_used"]) if "date_last_used" in row.keys() else "",
                **blob_evidence(encrypted),
                "encrypted_password_note": "DPAPI/AES-GCM encrypted bytes preserved for offline decryption; plaintext is not inferred",
                "source_file": str(source),
            })
    if "autofill" in tables:
        for row in conn.execute("SELECT * FROM autofill LIMIT ?", (max_rows,)).fetchall():
            extras["autofill"].append({
                "browser": "chromium",
                "name": row["name"] if "name" in row.keys() else "",
                "value": compact_value(row["value"]) if "value" in row.keys() else "",
                "count": row["count"] if "count" in row.keys() else "",
                "date_created": chrome_time(row["date_created"]) if "date_created" in row.keys() else "",
                "date_last_used": chrome_time(row["date_last_used"]) if "date_last_used" in row.keys() else "",
                "source_file": str(source),
            })
    if "moz_formhistory" in tables:
        for row in conn.execute("SELECT * FROM moz_formhistory LIMIT ?", (max_rows,)).fetchall():
            extras["autofill"].append({
                "browser": "firefox",
                "name": row["fieldname"] if "fieldname" in row.keys() else "",
                "value": compact_value(row["value"]) if "value" in row.keys() else "",
                "count": row["timesUsed"] if "timesUsed" in row.keys() else "",
                "date_created": unix_micro_time(row["firstUsed"]) if "firstUsed" in row.keys() else "",
                "date_last_used": unix_micro_time(row["lastUsed"]) if "lastUsed" in row.keys() else "",
                "source_file": str(source),
            })
    return extras


def walk_bookmark_nodes(node: Any, folder: str, source: Path, output: list[dict[str, Any]], max_rows: int) -> None:
    if len(output) >= max_rows or not isinstance(node, dict):
        return
    name = str(node.get("name") or "")
    node_type = str(node.get("type") or "")
    next_folder = f"{folder}/{name}" if folder and name and node_type == "folder" else (name if node_type == "folder" else folder)
    if node_type == "url":
        output.append({"browser": "chromium", "name": name, "url": node.get("url", ""), "folder": folder, "date_added": chrome_time(node.get("date_added")), "source_file": str(source)})
    for child in node.get("children") or []:
        walk_bookmark_nodes(child, next_folder, source, output, max_rows)


def parse_browser_json_file(path: Path, max_rows: int) -> tuple[dict[str, list[dict[str, Any]]], str]:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception as exc:
        return {"cookies": [], "credentials": [], "autofill": [], "bookmarks": []}, str(exc)[:500]
    output: dict[str, list[dict[str, Any]]] = {"cookies": [], "credentials": [], "autofill": [], "bookmarks": []}
    if path.name.lower() == "bookmarks" and isinstance(data, dict):
        roots = data.get("roots") or {}
        for root_name, root_node in roots.items():
            if isinstance(root_node, dict):
                walk_bookmark_nodes(root_node, str(root_name), path, output["bookmarks"], max_rows)
    if path.name.lower() == "logins.json" and isinstance(data, dict):
        firefox_decryption = None
        firefox_error = ""
        if decrypt_firefox_profile is not None and (path.parent / "key4.db").is_file():
            try:
                firefox_decryption = decrypt_firefox_profile(path.parent, b"")
            except SystemExit as exc:
                firefox_error = str(exc)[:300]
            except Exception as exc:
                firefox_error = str(exc)[:300]
        firefox_by_host = {row.get("hostname", ""): row for row in (firefox_decryption or {}).get("credentials", [])}
        for row in data.get("logins") or []:
            if not isinstance(row, dict):
                continue
            decrypted = firefox_by_host.get(row.get("hostname", ""), {})
            decrypted_password = str(decrypted.get("password") or "")
            decrypted_username = str(decrypted.get("username") or "")
            output["credentials"].append({
                "browser": "firefox",
                "credential_type": "nss_saved_login",
                "origin_url": row.get("hostname", ""),
                "username": "",
                "username_encrypted": row.get("encryptedUsername", ""),
                "encrypted_base64": row.get("encryptedPassword", ""),
                "encrypted_password_note": "NSS encrypted login preserved exactly; plaintext credentials are redacted from automatic artifacts",
                "nss_decryption_attempted": bool(firefox_decryption),
                "nss_decryption_verified": bool(decrypted_password or decrypted_username or decrypted.get("password_sha256")),
                "nss_decryption_error": "" if decrypted else firefox_error,
                "username_sha256": hashlib.sha256(decrypted_username.encode()).hexdigest() if decrypted_username else "",
                "username_length": len(decrypted_username) if decrypted_username else 0,
                "password_sha256": hashlib.sha256(decrypted_password.encode()).hexdigest() if decrypted_password else str(decrypted.get("password_sha256") or ""),
                "password_length": len(decrypted_password) if decrypted_password else int(decrypted.get("password_length") or 0),
                "plaintext_redacted": True,
                "date_created": unix_time((int(row.get("timeCreated") or 0)) / 1000) if row.get("timeCreated") else "",
                "date_last_used": unix_time((int(row.get("timeLastUsed") or 0)) / 1000) if row.get("timeLastUsed") else "",
                "times_used": row.get("timesUsed", ""),
                "source_file": str(path),
                "manual_next_step": "For plaintext credential continuation inside the controlled case workspace, run: printf '%s' '<master-password-or-empty>' | <windows-artifacts-python> scripts/firefox_decrypt.py '<profile-directory>' --output-json firefox-decrypted.json. Empty stdin tries an empty Firefox master password; do not commit the output.",
            })
            if len(output["credentials"]) >= max_rows:
                break
    if path.name.lower() == "local state" and isinstance(data, dict):
        os_crypt = data.get("os_crypt") if isinstance(data.get("os_crypt"), dict) else {}
        encrypted_key = str(os_crypt.get("encrypted_key") or "")
        if encrypted_key:
            try:
                encrypted_raw = base64.b64decode(encrypted_key)
                key_sha = hashlib.sha256(encrypted_raw).hexdigest()
                key_len = len(encrypted_raw)
                dpapi_metadata = parse_dpapi_blob_metadata(encrypted_raw)
            except Exception:
                key_sha = ""
                key_len = 0
            output["credentials"].append({
                "browser": "chromium",
                "credential_type": "os_crypt_encrypted_master_key",
                "origin_url": "",
                "encrypted_base64": encrypted_key,
                "encrypted_sha256": key_sha,
                "encrypted_bytes": key_len,
                **dpapi_metadata,
                "audit_enabled": os_crypt.get("audit_enabled", ""),
                "browser_version": (data.get("browser") or {}).get("last_version", "") if isinstance(data.get("browser"), dict) else "",
                "encrypted_password_note": "Chromium os_crypt master key preserved exactly as base64; decrypt with DPAPI/user master keys before decrypting cookies or login data",
                "source_file": str(path),
            })
    return output, ""


def parse_browser_file(path: Path, max_rows: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, list[dict[str, Any]]], str]:
    if path.name.lower() in {"bookmarks", "logins.json", "local state"}:
        extras, error = parse_browser_json_file(path, max_rows)
        return [], [], extras, error
    try:
        conn = connect_sqlite_readonly(path)
        try:
            tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "moz_places" in tables:
                history, downloads = parse_firefox_history(conn, path, max_rows)
            elif "urls" in tables or "downloads" in tables:
                history, downloads = parse_chrome_history(conn, path, max_rows)
            else:
                history, downloads = [], []
            extras = parse_browser_extras(conn, path, max_rows)
            return history, downloads, extras, ""
        finally:
            conn.close()
    except Exception as exc:
        return [], [], {"cookies": [], "credentials": [], "autofill": [], "bookmarks": []}, str(exc)[-1000:]



def windows_filetime(value: int) -> str:
    if not value:
        return ""
    try:
        return (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=value // 10)).isoformat()
    except (OverflowError, ValueError):
        return ""


def read_c_string(data: bytes, offset: int, unicode_text: bool = False) -> str:
    if offset <= 0 or offset >= len(data):
        return ""
    try:
        if unicode_text:
            end = data.find(b"\x00\x00", offset)
            if end < 0:
                end = len(data)
            return data[offset:end].decode("utf-16le", "replace").rstrip("\x00")
        end = data.find(b"\x00", offset)
        if end < 0:
            end = len(data)
        return data[offset:end].decode("mbcs" if sys.platform == "win32" else "cp1252", "replace").rstrip("\x00")
    except Exception:
        return ""


def read_counted_lnk_string(data: bytes, position: int, unicode_text: bool) -> tuple[str, int]:
    if position + 2 > len(data):
        return "", position
    count = int.from_bytes(data[position:position + 2], "little")
    position += 2
    byte_count = count * (2 if unicode_text else 1)
    raw = data[position:position + byte_count]
    encoding = "utf-16le" if unicode_text else "cp1252"
    return raw.decode(encoding, "replace"), position + byte_count


def parse_link_info(block: bytes) -> dict[str, Any]:
    result: dict[str, Any] = {}
    if len(block) < 0x1C:
        return result
    try:
        size = int.from_bytes(block[0:4], "little")
        header_size = int.from_bytes(block[4:8], "little")
        volume_flags = int.from_bytes(block[8:12], "little")
        volume_id_offset = int.from_bytes(block[12:16], "little")
        local_base_offset = int.from_bytes(block[16:20], "little")
        network_share_offset = int.from_bytes(block[20:24], "little")
        suffix_offset = int.from_bytes(block[24:28], "little") if len(block) >= 28 else 0
        result["volume_flags"] = volume_flags
        result["local_base_path"] = read_c_string(block, local_base_offset)
        result["common_path_suffix"] = read_c_string(block, suffix_offset)
        if header_size >= 0x24 and len(block) >= 0x24:
            local_unicode_offset = int.from_bytes(block[28:32], "little")
            suffix_unicode_offset = int.from_bytes(block[32:36], "little") if len(block) >= 36 else 0
            result["local_base_path_unicode"] = read_c_string(block, local_unicode_offset, True)
            result["common_path_suffix_unicode"] = read_c_string(block, suffix_unicode_offset, True)
        if volume_flags & 1 and volume_id_offset and volume_id_offset + 16 <= len(block):
            volume = block[volume_id_offset:]
            drive_types = {0: "unknown", 1: "no-root", 2: "removable", 3: "fixed", 4: "remote", 5: "cdrom", 6: "ramdisk"}
            result["drive_type"] = drive_types.get(int.from_bytes(volume[4:8], "little"), str(int.from_bytes(volume[4:8], "little")))
            result["drive_serial_number"] = f"{int.from_bytes(volume[8:12], 'little'):08x}"
            label_offset = int.from_bytes(volume[12:16], "little")
            result["volume_label"] = read_c_string(volume, label_offset)
            if label_offset == 0x14 and len(volume) >= 20:
                result["volume_label_unicode"] = read_c_string(volume, int.from_bytes(volume[16:20], "little"), True)
        if volume_flags & 2 and network_share_offset and network_share_offset + 20 <= len(block):
            share = block[network_share_offset:]
            name_offset = int.from_bytes(share[8:12], "little")
            result["network_share_name"] = read_c_string(share, name_offset)
            if name_offset == 0x14 and len(share) >= 24:
                result["network_share_name_unicode"] = read_c_string(share, int.from_bytes(share[16:20], "little"), True)
    except Exception:
        pass
    return result



# Common jump-list AppIDs; unknown IDs remain available for analyst lookup.
JUMPLIST_APP_IDS = {
    "1b4dd67f29cb1962": "Windows Explorer", "f01b4d95cf55d32a": "Windows Explorer (8.1+)",
    "5f7b5f1e01b83767": "Quick Access", "9b9cdc69c1c24e2b": "Notepad (64-bit)",
    "a7bd71699cd38d1c": "Notepad", "12dc1ea8e34b5a6": "Microsoft Paint",
    "7e4dca80246863e3": "Control Panel", "fb3b0dbfee58fac8": "Microsoft Word 365",
    "b8ab77100df80ab2": "Microsoft Excel 365", "cfb56c56fa0f0478": "Microsoft PowerPoint 2016",
    "9d1f905ce5044aee": "Microsoft Edge", "5c450709f7ae4396": "Firefox",
    "6824f4a902c78fbd": "Firefox 64-bit", "a52b0784bd667fc4": "Remote Desktop Connection",
    "9c32e3ab4f0b4c4a": "7-Zip", "290532160612e071": "WinRAR",
    "9fda41b86ddcf1db": "VLC media player", "de48a32edcbe79e4": "Acrobat Reader DC",
}


def jumplist_app_name(file_name: str) -> tuple[str, str]:
    app_id = file_name.split(".", 1)[0].lower()
    return app_id, JUMPLIST_APP_IDS.get(app_id, "")


def parse_jumplist_destlist(data: bytes) -> list[dict[str, Any]]:
    """Parse DestList index entries from automaticDestinations-ms.

    Adapted from the MIT-licensed TRACE Forensic Toolkit jumplist parser.
    """
    if len(data) < 32:
        return []
    version, count = struct.unpack_from("<II", data, 0)
    entries: list[dict[str, Any]] = []
    at = 32
    for _ in range(min(count, 10000)):
        if at + 114 > len(data):
            break
        host = data[at + 72:at + 88].split(b"\x00", 1)[0].decode("ascii", "replace")
        number = struct.unpack_from("<I", data, at + 88)[0]
        accessed = windows_filetime(struct.unpack_from("<Q", data, at + 100)[0])
        pin = struct.unpack_from("<i", data, at + 108)[0]
        if version >= 3:
            access_count = struct.unpack_from("<I", data, at + 116)[0]
            length_at, tail = 128, 4
        else:
            access_count = None
            length_at, tail = 112, 0
        if at + length_at + 2 > len(data):
            break
        length = struct.unpack_from("<H", data, at + length_at)[0]
        path_at = at + length_at + 2
        target_path = data[path_at:path_at + 2 * length].decode("utf-16-le", "replace")
        entries.append({"entry_number": number, "host": host, "path": target_path, "accessed": accessed, "pinned": pin >= 0, "access_count": access_count})
        at = path_at + 2 * length + tail
    return entries


def parse_automatic_jumplist(data: bytes) -> list[dict[str, Any]]:
    if olefile is None:
        raise RuntimeError("olefile unavailable")
    ole = olefile.OleFileIO(io.BytesIO(data))
    try:
        entries = parse_jumplist_destlist(ole.openstream("DestList").read()) if ole.exists("DestList") else []
        streams = {name[0].lower(): name[0] for name in ole.listdir() if len(name) == 1 and name[0] != "DestList"}
        for entry in entries:
            stream = streams.get(f"{entry['entry_number']:x}")
            if stream is not None:
                lnk, error = parse_lnk_data(ole.openstream(stream).read(), f"ole-stream:{stream}")
                entry["lnk"] = lnk
                if error:
                    entry["lnk_parse_error"] = error
                if not entry.get("path"):
                    entry["path"] = lnk.get("local_base_path") or lnk.get("relative_path") or ""
        if not entries:
            for stream in streams.values():
                lnk, error = parse_lnk_data(ole.openstream(stream).read(), f"ole-stream:{stream}")
                if error:
                    continue
                entries.append({"path": lnk.get("local_base_path") or lnk.get("relative_path") or "", "accessed": "", "lnk": lnk})
        return entries
    finally:
        ole.close()


def parse_custom_jumplist(data: bytes) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    header = b"L\x00\x00\x00"
    at = data.find(header)
    while at != -1:
        following = data.find(header, at + 20)
        chunk = data[at:following if following != -1 else len(data)]
        lnk, error = parse_lnk_data(chunk, f"embedded-lnk-offset:{at}")
        if not error:
            entries.append({"path": lnk.get("local_base_path") or lnk.get("relative_path") or "", "accessed": "", "embedded_lnk_offset": at, "lnk": lnk})
        at = following
    return entries


def resolve_knownfolder_path(value: str) -> str:
    match = re.fullmatch(r"knownfolder:\{([0-9A-Fa-f-]+)\}", value or "")
    if not match:
        return value
    return "knownfolder:" + SHELL_KNOWN_FOLDERS.get(match.group(1).upper(), "{" + match.group(1).upper() + "}")


def parse_jumplist_file(path: Path) -> tuple[list[dict[str, Any]], str]:
    try:
        data = path.read_bytes()
        entries = parse_automatic_jumplist(data) if ".automaticdestinations-ms" in path.name.lower() else parse_custom_jumplist(data)
        app_id, app_name = jumplist_app_name(path.name)
        rows = []
        for entry in entries:
            lnk = entry.pop("lnk", {}) if isinstance(entry.get("lnk"), dict) else {}
            rows.append({
                **entry,
                "app_id": app_id,
                "app_name": app_name,
                "target_path": resolve_knownfolder_path(entry.get("path") or lnk.get("local_base_path") or lnk.get("relative_path") or ""),
                "target_path_raw": entry.get("path") or "",
                "lnk_target": lnk.get("local_base_path") or lnk.get("relative_path") or "",
                "lnk_arguments": lnk.get("arguments", ""),
                "lnk_created": lnk.get("created", ""),
                "lnk_modified": lnk.get("modified", ""),
                "lnk_accessed": lnk.get("accessed", ""),
                "source_file": str(path),
                "manual_next_step": "Correlate target_path, access_count, pinned state and DestList access time with LNK timestamps, RecentDocs, ShellBags, Prefetch and MFT parent records.",
            })
        return rows, ""
    except Exception as exc:
        return [], str(exc)[:500]







def sqlite_json_value(value: Any) -> Any:
    if isinstance(value, bytes):
        if len(value) <= 256:
            text = value.decode("utf-8", "ignore")
            if text and sum(ch.isprintable() or ch.isspace() for ch in text) / max(len(text), 1) > 0.85:
                return {"text": text[:500], "hex": value.hex()[:512]}
        return {"hex": value.hex()[:512], "bytes": len(value)}
    return value


def parse_generic_sqlite_file(path: Path, max_rows: int = 3000, max_tables: int = 80, rows_per_table: int = 40) -> tuple[list[dict[str, Any]], str]:
    rows: list[dict[str, Any]] = []
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
    except Exception as exc:
        return rows, str(exc)[:300]
    emitted = 0
    try:
        tables = conn.execute("SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name LIMIT ?", (max_tables,)).fetchall()
        for table_row in tables:
            if emitted >= max_rows:
                break
            table = str(table_row["name"])
            schema = str(table_row["sql"] or "")
            try:
                count = conn.execute(f"SELECT COUNT(*) FROM \"{table.replace(chr(34), chr(34)*2)}\"").fetchone()[0]
            except Exception:
                count = -1
            rows.append({
                "record_type": "windows_sqlite_table",
                "database": str(path),
                "table": table,
                "row_count": count,
                "schema": schema[:2000],
                "manual_next_step": "Generic application SQLite inventory. Open the exact database in DB Browser/SQLite for complete manual analysis; sampled rows follow as windows_sqlite_record rows.",
            })
            emitted += 1
            try:
                cursor = conn.execute(f"SELECT * FROM \"{table.replace(chr(34), chr(34)*2)}\" LIMIT ?", (rows_per_table,))
                column_names = [item[0] for item in cursor.description or []]
                for row_index, record in enumerate(cursor.fetchall()):
                    if emitted >= max_rows:
                        break
                    values = {name: sqlite_json_value(record[name]) for name in column_names}
                    text_parts: list[str] = []
                    for value in values.values():
                        if isinstance(value, str) and len(value) >= 3:
                            text_parts.append(value[:200])
                        elif isinstance(value, dict) and value.get("text"):
                            text_parts.append(str(value["text"])[:200])
                    rows.append({
                        "record_type": "windows_sqlite_record",
                        "database": str(path),
                        "table": table,
                        "row_index": row_index,
                        "values": values,
                        "text_preview": " | ".join(text_parts)[:1000],
                        "manual_next_step": "This is a bounded sample row, not a complete application-specific decode. Use database/table/schema plus text_preview as pivots for manual continuation.",
                    })
                    emitted += 1
            except Exception:
                continue
        return rows, ""
    except Exception as exc:
        return rows, str(exc)[:400]
    finally:
        conn.close()


def decode_wpn_payload(payload: Any) -> tuple[str, list[str], list[str]]:
    if isinstance(payload, bytes):
        raw = payload
    elif isinstance(payload, str):
        raw = payload.encode("utf-8", "replace")
    else:
        return "", [], []
    text = ""
    for encoding in ("utf-8", "utf-16le", "utf-16be"):
        try:
            candidate = raw.decode(encoding, "replace")
        except Exception:
            continue
        if "<toast" in candidate or "<tile" in candidate or "<text" in candidate:
            text = candidate
            break
    if not text:
        text = raw.decode("utf-8", "replace")
    texts = [re.sub(r"\s+", " ", match).strip() for match in re.findall(r"<text[^>]*>(.*?)</text>", text, re.I | re.S)]
    texts = [re.sub(r"<[^>]+>", "", item) for item in texts if item.strip()]
    images = re.findall(r"<image[^>]+src=[\"']([^\"']+)[\"']", text, re.I)
    return text[:4000], texts[:20], images[:10]




def decode_text_file_bytes(data: bytes) -> str:
    for encoding in ("utf-8-sig", "utf-16", "utf-16le", "gb18030"):
        try:
            text = data.decode(encoding)
        except Exception:
            continue
        if "\x00" not in text[:1000]:
            return text
    return data.decode("utf-8", "replace")



def parse_rdp_config_file(path: Path) -> tuple[list[dict[str, Any]], str]:
    try:
        text = decode_text_file_bytes(path.read_bytes())
    except Exception as exc:
        return [], str(exc)[:300]
    values: dict[str, str] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, remainder = line.split(":", 1)
        parts = remainder.split(":", 1)
        if len(parts) == 2:
            values[key.strip().lower()] = parts[1].strip()
    address = values.get("full address", "")
    host, _, port = address.partition(":")
    row = {
        "record_type": "windows_rdp_connection_config",
        "host": host,
        "port": port or "3389",
        "full_address": address,
        "username_hint": values.get("username", ""),
        "domain_hint": values.get("domain", ""),
        "screen_mode": values.get("screen mode id", ""),
        "alternate_shell": values.get("alternate shell", ""),
        "shell_working_directory": values.get("shell working directory", ""),
        "settings": values,
        "source_file": str(path),
        "manual_next_step": "RDP connection files preserve target host, username hints and redirection/display settings. Correlate host with Terminal Server Client registry MRU, Event Viewer TerminalServices and network flow evidence.",
    }
    if not address and not values:
        return [], "not a recognized RDP configuration"
    return [row], ""


def parse_everything_config_file(path: Path, max_rows: int = 2000) -> tuple[list[dict[str, Any]], str]:
    try:
        text = decode_text_file_bytes(path.read_bytes())
    except Exception as exc:
        return [], str(exc)[:300]
    rows: list[dict[str, Any]] = []
    history_keys = ("run_history", "search_history", "open_history", "command_history", "filter_history", "path_history")
    current_section = ""
    for line_number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith((";", "#")):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            current_section = stripped.strip("[]")
            continue
        if "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        key_lower = key.strip().lower()
        interesting = key_lower in history_keys or ("history" in key_lower and ("run" in key_lower or "search" in key_lower or "open" in key_lower or "command" in key_lower))
        if not interesting or not value.strip():
            continue
        entries = [item.strip() for item in re.split(r"[|;\x00]", value) if item.strip()]
        if len(entries) <= 1 and value.strip():
            entries = [value.strip()]
        for index, entry in enumerate(entries[:max_rows]):
            rows.append({
                "record_type": "everything_history_entry",
                "application": "voidtools Everything",
                "section": current_section,
                "key": key.strip(),
                "entry_index": index,
                "entry": entry,
                "filename": entry.rsplit("\\", 1)[-1].rsplit("/", 1)[-1],
                "raw_value": value[:4000],
                "line_number": line_number,
                "source_file": str(path),
                "manual_next_step": "Everything history settings are version-dependent and may be encoded or ordered newest-first. This row preserves raw key/value plus a bounded split interpretation; inspect Everything.ini directly when exact timestamp/order semantics matter.",
            })
    return rows, ""


def parse_wifi_profile_file(path: Path) -> tuple[list[dict[str, Any]], str]:
    try:
        import xml.etree.ElementTree as ET
        root = ET.fromstring(path.read_bytes())
    except Exception as exc:
        return [], str(exc)[:300]
    def text_of_tag(local: str) -> str:
        for element in root.iter():
            if element.tag.rsplit("}", 1)[-1] == local and element.text:
                return element.text.strip()
        return ""
    key_material_present = bool(text_of_tag("keyMaterial"))
    row = {
        "record_type": "windows_wifi_profile",
        "profile_name": text_of_tag("name"),
        "ssid": text_of_tag("SSID") or text_of_tag("name"),
        "authentication": text_of_tag("authentication"),
        "encryption": text_of_tag("encryption"),
        "shared_key_type": text_of_tag("keyType"),
        "key_material_present": key_material_present,
        "key_material_sha256": hashlib.sha256(text_of_tag("keyMaterial").encode()).hexdigest() if key_material_present else "",
        "password_protected": key_material_present,
        "source_file": str(path),
        "manual_next_step": "WLAN profile XML preserves SSID/authentication/encryption and whether keyMaterial exists. Plaintext keys are not copied into artifacts; inspect the referenced source evidence or DPAPI context if password recovery is required.",
    }
    if not row["ssid"]:
        return [], "not a WLAN profile XML"
    return [row], ""


def parse_windows_notifications_db(path: Path, max_rows: int = 5000) -> tuple[list[dict[str, Any]], str]:
    rows: list[dict[str, Any]] = []
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    except Exception as exc:
        return rows, str(exc)[:300]
    try:
        table_names = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"Notification", "NotificationHandler"}.issubset(table_names):
            return rows, "not a recognized Windows notification database"
        query = """
        SELECT Notification.Id, Notification."Order", Notification.HandlerId,
               NotificationHandler.PrimaryId, NotificationHandler.ParentId, NotificationHandler.HandlerType,
               Notification.Type, Notification.Payload, Notification.PayloadType, Notification.Tag, Notification."Group",
               Notification.ArrivalTime, Notification.ExpiryTime, NotificationHandler.CreatedTime, NotificationHandler.ModifiedTime,
               NotificationHandler.WNSId, NotificationHandler.WNFEventName, WNSPushChannel.ChannelId, WNSPushChannel.Uri,
               WNSPushChannel.CreatedTime, WNSPushChannel.ExpiryTime, hex(Notification.ActivityId)
        FROM Notification
        JOIN NotificationHandler ON NotificationHandler.RecordId = Notification.HandlerId
        LEFT JOIN WNSPushChannel ON WNSPushChannel.HandlerId = NotificationHandler.RecordId
        ORDER BY Notification.Id DESC LIMIT ?
        """
        for values in conn.execute(query, (max_rows,)):
            (notification_id, order, handler_id, application, parent, handler_type, notification_type, payload, payload_type,
             tag, group, arrival, expiry, handler_created, handler_modified, wns_id, wnf_event, channel_id, uri,
             channel_created, channel_expiry, activity_id) = values
            payload_text, notification_texts, image_sources = decode_wpn_payload(payload)
            rows.append({
                "record_type": "windows_notification",
                "notification_id": notification_id,
                "order": order,
                "handler_id": handler_id,
                "application": application or "",
                "parent": parent or "",
                "handler_type": handler_type or "",
                "notification_type": notification_type or "",
                "tag": tag or "",
                "group": group or "",
                "arrival_time": windows_filetime(arrival) if isinstance(arrival, int) else "",
                "expiry_time": windows_filetime(expiry) if isinstance(expiry, int) and expiry else ("expired" if expiry == 0 else ""),
                "handler_created": windows_filetime(handler_created) if isinstance(handler_created, int) else "",
                "handler_modified": windows_filetime(handler_modified) if isinstance(handler_modified, int) else "",
                "wns_id": wns_id or "",
                "wnf_event_name": wnf_event or "",
                "channel_id": channel_id or "",
                "uri": uri or "",
                "channel_created": windows_filetime(channel_created) if isinstance(channel_created, int) else "",
                "channel_expiry": windows_filetime(channel_expiry) if isinstance(channel_expiry, int) else "",
                "activity_id": "" if str(activity_id or "").strip("0") == "" else activity_id,
                "notification_texts": notification_texts,
                "title": notification_texts[0] if notification_texts else "",
                "body": " | ".join(notification_texts[1:]) if len(notification_texts) > 1 else "",
                "image_sources": image_sources,
                "payload_type": payload_type or "",
                "payload_text": payload_text,
                "event_time": windows_filetime(arrival) if isinstance(arrival, int) else "",
                "source_file": str(path),
                "manual_next_step": "Windows notification payloads preserve toast XML including app, title/body and sometimes image paths. Wi-Fi, browser, messaging and security alerts can survive even when the originating application data is gone.",
            })
        return rows, ""
    except Exception as exc:
        return rows, str(exc)[:400]
    finally:
        conn.close()


def parse_remote_access_log_file(path: Path, max_rows: int = 20000) -> list[dict[str, Any]]:
    try:
        raw = path.read_bytes()
    except OSError:
        return []
    text = raw.decode("utf-8", "replace") if b"\x00" not in raw[:4096] else raw.decode("utf-16le", "replace")
    lowered_source = str(path).lower()
    software = next((token for token in ("sunlogin", "todesk", "anydesk", "rustdesk", "teamviewer") if token in lowered_source), "remote_access")
    ip_pattern = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")
    filename_pattern = re.compile(r"[\w\u4e00-\u9fff .()（）_-]+\.(?:docx?|xlsx?|pptx?|pdf|txt|zip|rar|7z|jpg|jpeg|png|exe|dll|apk|csv|json|mxt)", re.I)
    ts_pattern = re.compile(r"(20\d{2}[-/]\d{1,2}[-/]\d{1,2}[T ]\d{1,2}:\d{2}:\d{2}(?:\.\d+)?)")
    rows: list[dict[str, Any]] = []
    for line_number, line in enumerate(text.splitlines(), 1):
        if len(rows) >= max_rows:
            break
        stripped = line.strip()
        if not stripped:
            continue
        endpoints = ip_pattern.findall(stripped)
        filenames = [re.sub(r"^(?:\d{1,2}\s+)?(?:(?:recv|send|download|upload|file|transfer)\s+)+", "", item, flags=re.I).strip() for item in filename_pattern.findall(stripped)]
        lowered = stripped.lower()
        if not (endpoints or filenames or any(token in lowered for token in ["connect", "login", "remote", "control", "file", "transfer", "recv", "send", "session"])):
            continue
        timestamp_match = ts_pattern.search(stripped)
        rows.append({
            "record_type": "windows_remote_access_log_event",
            "software": software,
            "timestamp_text": timestamp_match.group(1) if timestamp_match else "",
            "event_type": "file_transfer" if filenames and any(token in lowered for token in ["file", "transfer", "recv", "send", "download", "upload"]) else "remote_control_event",
            "endpoints": endpoints[:12],
            "public_endpoint": endpoints[0] if endpoints else "",
            "filenames": filenames[:12],
            "raw": stripped[:1000],
            "source_file": str(path),
            "line_number": line_number,
            "manual_next_step": "Remote-access logs answer controller endpoint, session time and transferred filenames. Sort by timestamp/source/line number and correlate with network connections, execution artifacts and received-file locations.",
        })
    return rows


def lz4_decompress_until_end(data: bytes, max_output: int = 20 * 1024 * 1024) -> bytes:
    """Best-effort LZ4 block decompressor for forensic containers with unknown output size."""
    output = bytearray()
    pos = 0
    while pos < len(data) and len(output) < max_output:
        token = data[pos]
        pos += 1
        literal_len = token >> 4
        if literal_len == 15:
            while pos < len(data):
                value = data[pos]
                pos += 1
                literal_len += value
                if value != 255:
                    break
        literal_end = min(pos + literal_len, len(data))
        output.extend(data[pos:literal_end])
        pos = literal_end
        if pos + 2 > len(data):
            break
        match_offset = int.from_bytes(data[pos:pos + 2], "little")
        pos += 2
        if match_offset <= 0 or match_offset > len(output):
            break
        match_len = token & 0x0F
        if match_len == 15:
            while pos < len(data):
                value = data[pos]
                pos += 1
                match_len += value
                if value != 255:
                    break
        match_len += 4
        start = len(output) - match_offset
        for index in range(match_len):
            if len(output) >= max_output:
                break
            output.append(output[start + index])
    return bytes(output)


def extract_browser_session_rows(path: Path, max_rows: int = 500) -> tuple[list[dict[str, Any]], str]:
    """Extract URLs/titles from Chromium session files and Firefox sessionstore JSON/jsonlz4."""
    rows: list[dict[str, Any]] = []
    try:
        data = path.read_bytes()
    except OSError as exc:
        return rows, str(exc)[:300]
    lower = path.name.lower()
    text = ""
    container = "binary_session"
    if data.startswith(b"mozLz40\x00"):
        container = "firefox_jsonlz4_session"
        # Firefox mozlz4 stores a little-endian decompressed size immediately
        # after the 8-byte magic, followed by a raw LZ4 block. Older notes and
        # some third-party files omit that size, so try the modern layout first
        # and fall back to the magic-only layout.
        decompressed = b""
        if len(data) >= 12:
            expected_size = int.from_bytes(data[8:12], "little")
            candidate = lz4_decompress_until_end(data[12:], max_output=max(expected_size + 16, 1024 * 1024))
            if len(candidate) >= max(16, min(expected_size, 64)):
                decompressed = candidate
        if not decompressed:
            decompressed = lz4_decompress_until_end(data[8:])
        data = decompressed
    if data[:1] in {b"{", b"["}:
        try:
            text = data.decode("utf-8", "replace")
            container = "json_session" if not lower.endswith(".jsonlz4") else container
        except Exception:
            text = ""
    seen: set[str] = set()
    def add_url(url: str, title: str = "", position: int = 0) -> None:
        url = url.strip().strip('"\'<>()[]{}')
        if not url.startswith(("http://", "https://", "file://")) or url in seen or len(rows) >= max_rows:
            return
        seen.add(url)
        rows.append({
            "record_type": "browser_session_entry",
            "browser_session_container": container,
            "url": url,
            "title": title,
            "position": position,
            "source_file": str(path),
            "manual_next_step": "Browser session entries preserve open/restored tabs but usually lack reliable visit timestamps; correlate URL/title with History, cache and WebCache records.",
        })
    if text:
        try:
            parsed = json.loads(text)
            def walk_json(obj: Any) -> None:
                if isinstance(obj, dict):
                    url = str(obj.get("url") or obj.get("spec") or "")
                    if url:
                        add_url(url, str(obj.get("title") or obj.get("name") or ""))
                    for value in obj.values():
                        if isinstance(value, (dict, list)):
                            walk_json(value)
                elif isinstance(obj, list):
                    for value in obj:
                        walk_json(value)
            walk_json(parsed)
        except Exception:
            pass
    for match in re.finditer(rb"(?:https?|file)://[^\x00\x09\x0a\x0d\x20\"'<>\\]+", data, re.I):
        try:
            url = match.group(0).decode("utf-8", "replace")
        except Exception:
            continue
        add_url(url, position=match.start())
    return rows, "" if rows else "no browser session URLs found"


def ese_value_key(column: Any) -> int:
    return -column.id if getattr(column, "from_template", False) and column.id >= 256 else column.id


def json_safe_ese_value(value: Any) -> Any:
    value = text_of(value)
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, bytes):
        preview: dict[str, Any] = {"bytes": len(value), "hex": value[:96].hex()}
        ascii_strings = [item.decode("cp1252", "replace") for item in re.findall(rb"[ -~]{5,120}", value[:2048])]
        if ascii_strings:
            preview["ascii_strings"] = ascii_strings[:8]
        utf16_strings = printable_utf16_strings(value[:2048], 4)
        if utf16_strings:
            preview["utf16_strings"] = utf16_strings[:8]
        return preview
    if isinstance(value, (list, tuple)):
        return [json_safe_ese_value(item) for item in value[:20]]
    if isinstance(value, dict):
        return {str(k): json_safe_ese_value(v) for k, v in list(value.items())[:30]}
    return str(value)



SRUM_TABLE_NAMES = {
    "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}": "SRUM Application Resource Usage",
    "{973F5D5C-1D90-4944-BE8E-24B94231A174}": "SRUM Network Data Usage",
    "{DD6636C4-8929-4683-974E-22C046A43763}": "SRUM Network Connectivity Usage",
    "{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}": "SRUM Energy Usage",
    "{5C8CF1C7-7257-4F13-B223-970EF5939312}": "SRUM Application Timeline",
    "{DA73FB89-2BEA-4DDC-86B8-6E048C6DA477}": "SRUM Unknown/Extension Usage",
}


def decode_binary_sid(data: bytes) -> str:
    if len(data) < 8:
        return ""
    revision = data[0]
    count = data[1]
    if len(data) < 8 + count * 4:
        return ""
    authority = int.from_bytes(data[2:8], "big")
    subauthorities = [str(int.from_bytes(data[8 + i * 4:12 + i * 4], "little")) for i in range(count)]
    return "S-" + str(revision) + "-" + str(authority) + (("-" + "-".join(subauthorities)) if subauthorities else "")


def decode_srum_id_blob(value: Any, id_type: Any) -> tuple[str, dict[str, Any]]:
    raw = b""
    if isinstance(value, dict) and isinstance(value.get("hex"), str):
        try:
            raw = bytes.fromhex(value["hex"])
        except ValueError:
            raw = b""
    elif isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
    if not raw:
        return "", {}
    if int(id_type or 0) == 3:
        sid = decode_binary_sid(raw)
        return sid, {"sid": sid}
    text = raw.decode("utf-16le", "replace").strip("\x00")
    details: dict[str, Any] = {"srum_text": text}
    if text.startswith("!!"):
        parts = text[2:].split("!")
        if len(parts) >= 4:
            details.update({"exe_info": parts[0], "exe_timestamp": parts[-3], "exe_info_description": parts[-1]})
    return str(details.get("exe_info") or text), details


def parse_ese_database_file(path: Path, max_rows: int = 10000, max_rows_per_table: int = 5000) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str]:
    """Parse ESE/JET Blue databases (SRUDB, Windows.edb, WebCache) with the vendored Apache-2.0 crush reader."""
    if EseDatabase is None:
        return [], [], "ESE reader unavailable"
    record_rows: list[dict[str, Any]] = []
    table_rows: list[dict[str, Any]] = []
    try:
        with path.open("rb") as stream:
            db = EseDatabase(stream, path.stat().st_size)
            for table in db.tables:
                columns = db.table_columns(table)
                table_rows.append({
                    "table": table.name,
                    "table_meaning": SRUM_TABLE_NAMES.get(table.name.upper(), ""),
                    "fdp": table.fdp,
                    "database_state": db.header.state_name,
                    "database_page_size": db.header.page_size,
                    "database_format": db.header.format_text,
                    "columns": [{"name": col.name, "id": col.id, "type": col.type_name, "codepage": col.codepage, "flags": col.flags} for col in columns],
                    "source_file": str(path),
                })
                problems: list[Any] = []
                count = 0
                if table.name in {"MSysObjects", "MSysObjectsShadow", "MSysObjids", "MSysLocales"}:
                    continue
                try:
                    iterator = db.iter_records(table, problems)
                    for record in iterator:
                        if len(record_rows) >= max_rows or count >= max_rows_per_table:
                            break
                        count += 1
                        values: dict[str, Any] = {}
                        for col in columns:
                            value = record.values.get(ese_value_key(col))
                            if value not in (None, "", b""):
                                values[col.name] = json_safe_ese_value(value)
                        event_time = ""
                        for value_name, value in list(values.items()):
                            temporal_name = any(token in value_name.lower() for token in ("time", "date", "modified", "created", "accessed"))
                            if not temporal_name:
                                continue
                            if isinstance(value, dict) and isinstance(value.get("hex"), str) and len(value.get("hex") or "") == 16:
                                try:
                                    raw_time = int.from_bytes(bytes.fromhex(value["hex"]), "little")
                                except ValueError:
                                    raw_time = 0
                                decoded_time = windows_filetime(raw_time) if 116444736000000000 < raw_time < 2650467743999999999 else ""
                                if decoded_time:
                                    values[value_name + "_utc"] = decoded_time
                                    event_time = event_time or decoded_time
                            if isinstance(value, int) and 116444736000000000 < value < 2650467743999999999:
                                decoded_time = windows_filetime(value)
                                if decoded_time:
                                    values[value_name + "_utc"] = decoded_time
                                    event_time = event_time or decoded_time
                            elif isinstance(value, str) and re.match(r"^\d{4}-\d{2}-\d{2}T", value):
                                event_time = event_time or value
                        record_rows.append({
                            "record_type": "ese_record",
                            "table": table.name,
                            "page": record.page,
                            "tag": record.tag,
                            "deleted": bool(record.deleted),
                            "event_time": event_time,
                            "values": values,
                            "source_file": str(path),
                            "manual_next_step": "ESE times are often local/application-specific; inspect table schema and correlate page/tag plus long values before treating rows as user activity.",
                        })
                except Exception as exc:
                    problems.append(str(exc))
                table_rows[-1]["record_rows_output"] = count
                if problems:
                    table_rows[-1]["parse_warnings"] = [str(problem)[:300] for problem in problems[:10]]
        id_map: dict[int, dict[str, Any]] = {}
        for row in record_rows:
            if row.get("table") != "SruDbIdMapTable":
                continue
            values = row.get("values") or {}
            try:
                index = int(values.get("IdIndex") or 0)
            except (TypeError, ValueError):
                continue
            resolved, details = decode_srum_id_blob(values.get("IdBlob"), values.get("IdType"))
            if index and resolved:
                details["resolved"] = resolved
                id_map[index] = details
        for row in record_rows:
            if row.get("table") == "SruDbIdMapTable":
                continue
            values = row.get("values") or {}
            for key, prefix in (("AppId", "resolved_app"), ("UserId", "resolved_user")):
                try:
                    mapped = id_map.get(int(values.get(key) or 0))
                except (TypeError, ValueError):
                    mapped = None
                if mapped:
                    row[prefix] = mapped.get("resolved", "")
                    if mapped.get("sid"):
                        row[prefix + "_sid"] = mapped.get("sid")
                    if mapped.get("srum_text"):
                        row[prefix + "_raw"] = mapped.get("srum_text")
            row["table_meaning"] = SRUM_TABLE_NAMES.get(str(row.get("table") or "").upper(), "")
        search_rows: list[dict[str, Any]] = []
        for row in list(record_rows):
            if row.get("table") != "SystemIndex_PropertyStore":
                continue
            values = row.get("values") or {}
            interesting = {name: value for name, value in values.items() if any(token in name.lower() for token in ("contact", "message", "email", "author", "title", "subject", "document")) and name not in {"System_Document_DateCreated", "System_Document_DateSaved"}}
            md5_value = values.get("0F-InvertedOnlyMD5")
            search_rows.append({
                "record_type": "windows_search_index_item",
                "work_id": values.get("WorkID"),
                "item_path": values.get("4447-System_ItemPathDisplay") or values.get("33-System_ItemUrl") or "",
                "item_name": values.get("4443-System_ItemNameDisplay") or values.get("11-System_FileName") or "",
                "folder": values.get("4440-System_ItemFolderPathDisplay") or "",
                "item_type": values.get("4450-System_ItemType") or values.get("5-System_ItemTypeText") or "",
                "size": values.get("13F-System_Size"),
                "file_attributes": values.get("14F-System_FileAttributes"),
                "created": values.get("16F-System_DateCreated_utc") or "",
                "modified": values.get("15F-System_DateModified_utc") or "",
                "accessed": values.get("17F-System_DateAccessed_utc") or "",
                "gathered": values.get("4631F-System_Search_GatherTime_utc") or "",
                "item_date": values.get("4438-System_ItemDate_utc") or "",
                "is_folder": values.get("4434-System_IsFolder"),
                "is_deleted": values.get("4430-System_IsDeleted"),
                "is_encrypted": values.get("4431-System_IsEncrypted"),
                "md5": (md5_value or {}).get("hex") if isinstance(md5_value, dict) else "",
                "interesting_properties": interesting,
                "event_time": row.get("event_time", ""),
                "source_file": row.get("source_file", ""),
                "manual_next_step": "Windows Search indexes deleted/offline files and documents that may no longer exist. Use path/timestamps/properties as pivots into MFT, USN, ShellBags, browser cache and email artifacts.",
            })
        record_rows.extend(search_rows)
        return record_rows, table_rows, ""
    except Exception as exc:
        return record_rows, table_rows, str(exc)[:500]


def parse_lnk_data(data: bytes, source: str) -> tuple[dict[str, Any], str]:
    try:
        if len(data) < 76 or data[:4] != b"L\x00\x00\x00":
            return {"source_file": source}, "not a Windows shortcut"
        flags = int.from_bytes(data[20:24], "little")
        created = int.from_bytes(data[28:36], "little")
        accessed = int.from_bytes(data[36:44], "little")
        modified = int.from_bytes(data[44:52], "little")
        result: dict[str, Any] = {
            "source_file": source,
            "link_flags_hex": f"{flags:08x}",
            "file_attributes_hex": f"{int.from_bytes(data[24:28], 'little'):08x}",
            "created": windows_filetime(created),
            "accessed": windows_filetime(accessed),
            "modified": windows_filetime(modified),
            "target_file_size": int.from_bytes(data[52:56], "little"),
            "icon_index": int.from_bytes(data[56:60], "little", signed=True),
            "show_command": int.from_bytes(data[60:64], "little"),
        }
        position = 76
        if flags & 0x1:
            if position + 2 > len(data):
                return result, "truncated link target id list"
            id_size = int.from_bytes(data[position:position + 2], "little")
            result["link_target_id_list_bytes"] = id_size
            position += 2 + id_size
        if flags & 0x2:
            if position + 4 <= len(data):
                info_size = int.from_bytes(data[position:position + 4], "little")
                result.update(parse_link_info(data[position:position + info_size]))
                position += info_size
        unicode_text = bool(flags & 0x80)
        string_fields = [(0x4, "description"), (0x8, "relative_path"), (0x10, "working_directory"), (0x20, "arguments"), (0x40, "icon_location")]
        for bit, name in string_fields:
            if flags & bit:
                value, position = read_counted_lnk_string(data, position, unicode_text)
                result[name] = value
        trailing = data[position:position + 4096]
        strings = re.findall(rb"[ -~]{6,}", trailing)
        if strings:
            result["extra_printable_strings"] = [item.decode("cp1252", "replace")[:300] for item in strings[:20]]
        return result, ""
    except Exception as exc:
        return {"source_file": source}, str(exc)[:500]


def parse_lnk_file(path: Path) -> tuple[dict[str, Any], str]:
    try:
        return parse_lnk_data(path.read_bytes(), str(path))
    except Exception as exc:
        return {"source_file": str(path)}, str(exc)[:500]


def flatten_mft_entry(raw: str, source: Path) -> dict[str, Any]:
    try:
        item = json.loads(raw)
    except json.JSONDecodeError:
        return {"source_file": str(source), "parse_error": "invalid MFT JSON entry"}
    header = item.get("header") or {}
    standard: dict[str, Any] = {}
    filename: dict[str, Any] = {}
    data_sizes = []
    attribute_types = []
    for attribute in item.get("attributes") or []:
        attr_header = attribute.get("header") or {}
        attr_data = attribute.get("data") or {}
        attr_type = str(attr_header.get("type_code") or "")
        attribute_types.append(attr_type)
        if attr_type == "StandardInformation" and isinstance(attr_data, dict):
            standard = attr_data
        elif attr_type == "FileName" and isinstance(attr_data, dict):
            filename = attr_data
        elif attr_type.upper() == "DATA":
            residential = attr_header.get("residential_header") or {}
            try:
                data_sizes.append(int(residential.get("file_size") or 0))
            except (TypeError, ValueError):
                pass
    parent = filename.get("parent") or {}
    allocated = "ALLOCATED" in str(header.get("flags") or "")
    return {
        "record_number": header.get("record_number"),
        "sequence": header.get("sequence"),
        "allocated": allocated,
        "deleted": not allocated,
        "flags": header.get("flags"),
        "path": filename.get("name"),
        "name": filename.get("name"),
        "parent_record": parent.get("entry"),
        "logical_size": filename.get("logical_size"),
        "physical_size": filename.get("physical_size"),
        "data_size": max(data_sizes) if data_sizes else filename.get("logical_size"),
        "created": filename.get("created") or standard.get("created"),
        "modified": filename.get("modified") or standard.get("modified"),
        "mft_modified": filename.get("mft_modified") or standard.get("mft_modified"),
        "accessed": filename.get("accessed") or standard.get("accessed"),
        "filename_created": filename.get("created"),
        "filename_modified": filename.get("modified"),
        "filename_mft_modified": filename.get("mft_modified"),
        "filename_accessed": filename.get("accessed"),
        "standard_created": standard.get("created"),
        "standard_modified": standard.get("modified"),
        "standard_mft_modified": standard.get("mft_modified"),
        "standard_accessed": standard.get("accessed"),
        "file_flags": filename.get("flags") or standard.get("file_flags"),
        "attribute_types": attribute_types,
        "valid_fixup": item.get("valid_fixup"),
        "source_file": str(source),
    }


def iso_value(value: Any) -> Any:
    return value.isoformat() if hasattr(value, "isoformat") else value



def parse_mft_file(path: Path, max_rows: int) -> tuple[list[dict[str, Any]], str]:
    if PyMftParser is None:
        return [], "mft python package unavailable"
    rows: list[dict[str, Any]] = []
    error = ""
    try:
        parser = PyMftParser(str(path), skip_errors=True)
        for entry in parser.entries():
            standard = None
            filename = None
            data_sizes = []
            attribute_types = []
            try:
                attributes = entry.attributes()
            except Exception:
                attributes = []
            for attribute in attributes:
                type_name = str(getattr(attribute, "type_name", ""))
                attribute_types.append(type_name)
                content = getattr(attribute, "attribute_content", None)
                if type_name == "StandardInformation":
                    standard = content
                elif type_name == "FileName":
                    filename = content
                elif type_name.upper() == "DATA":
                    try:
                        data_sizes.append(int(getattr(content, "file_size", 0) or 0))
                    except (TypeError, ValueError):
                        pass
            rows.append({
                "record_number": getattr(entry, "entry_id", None),
                "sequence": getattr(entry, "sequence", None),
                "allocated": bool(getattr(entry, "is_allocated", False)),
                "deleted": not bool(getattr(entry, "is_allocated", False)),
                "is_directory": bool(getattr(entry, "is_dir", False)),
                "flags": getattr(entry, "flags", None),
                "path": getattr(entry, "full_path", "") or getattr(filename, "name", ""),
                "name": getattr(filename, "name", "") or str(getattr(entry, "full_path", "")).rsplit("/", 1)[-1],
                "parent_record": getattr(filename, "parent_entry_id", None),
                "parent_sequence": getattr(filename, "parent_entry_sequence", None),
                "logical_size": getattr(filename, "logical_size", None),
                "physical_size": getattr(filename, "physical_size", None),
                "file_size": getattr(entry, "file_size", None),
                "data_size": max(data_sizes) if data_sizes else getattr(filename, "logical_size", None),
                "created": iso_value(getattr(filename, "created", None) or getattr(standard, "created", None)),
                "modified": iso_value(getattr(filename, "modified", None) or getattr(standard, "modified", None)),
                "mft_modified": iso_value(getattr(filename, "mft_modified", None) or getattr(standard, "mft_modified", None)),
                "accessed": iso_value(getattr(filename, "accessed", None) or getattr(standard, "accessed", None)),
                "filename_created": iso_value(getattr(filename, "created", None)),
                "filename_modified": iso_value(getattr(filename, "modified", None)),
                "filename_mft_modified": iso_value(getattr(filename, "mft_modified", None)),
                "filename_accessed": iso_value(getattr(filename, "accessed", None)),
                "standard_created": iso_value(getattr(standard, "created", None)),
                "standard_modified": iso_value(getattr(standard, "modified", None)),
                "standard_mft_modified": iso_value(getattr(standard, "mft_modified", None)),
                "standard_accessed": iso_value(getattr(standard, "accessed", None)),
                "file_flags": getattr(filename, "flags", None) or getattr(standard, "file_flags", None),
                "attribute_types": attribute_types,
                "valid_fixup": getattr(entry, "valid_fixup", None),
                "source_file": str(path),
            })
            if len(rows) >= max_rows:
                break
    except Exception as exc:
        error = str(exc)[-1000:]
    return rows, error


def parse_mft_datetime(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def ctf_display_datetime(value: datetime) -> str:
    return value.strftime("%d/%m/%Y %I:%M:%S %p")


def analyze_mft_timestamp_discrepancies(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for row in rows:
        comparisons = []
        strongest = None
        strongest_delta = 0.0
        for field in ("created", "modified", "mft_modified", "accessed"):
            standard_time = parse_mft_datetime(row.get(f"standard_{field}"))
            filename_time = parse_mft_datetime(row.get(f"filename_{field}"))
            if not standard_time or not filename_time:
                continue
            delta = abs((standard_time - filename_time).total_seconds())
            if delta <= 1:
                continue
            comparison = {
                "field": field,
                "standard_time": standard_time.isoformat(),
                "filename_time": filename_time.isoformat(),
                "delta_seconds": delta,
            }
            comparisons.append(comparison)
            if field == "created" or standard_time.year < 1995 or delta > 365 * 24 * 3600:
                if delta > strongest_delta or strongest is None:
                    strongest = comparison
                    strongest_delta = delta
        if not comparisons:
            continue
        created_comparison = next((item for item in comparisons if item["field"] == "created"), None)
        selected = created_comparison or strongest or max(comparisons, key=lambda item: item["delta_seconds"])
        extreme = parse_mft_datetime(selected.get("standard_time"))
        high_confidence = bool(created_comparison and created_comparison["delta_seconds"] > 30 * 24 * 3600) or bool(extreme and extreme.year < 1995)
        if not created_comparison and not (extreme and extreme.year < 1995):
            continue
        record_number = row.get("record_number")
        record_offset = int(record_number) * 1024 if isinstance(record_number, int) else None
        standard_dt = parse_mft_datetime(selected.get("standard_time"))
        filename_dt = parse_mft_datetime(selected.get("filename_time"))
        finding = {
            "type": "ntfs_timestamp_attribute_discrepancy",
            "kind": "ntfs_timestamp_attribute_discrepancy",
            "severity": "high" if high_confidence else "medium",
            "record_number": record_number,
            "record_offset": record_offset,
            "path": row.get("path"),
            "name": row.get("name"),
            "allocated": row.get("allocated"),
            "deleted": row.get("deleted"),
            "selected_field": selected["field"],
            "standard_time": selected["standard_time"],
            "filename_time": selected["filename_time"],
            "delta_seconds": selected["delta_seconds"],
            "all_differences": comparisons,
            "standard_created": row.get("standard_created"),
            "filename_created": row.get("filename_created"),
            "source_file": row.get("source_file"),
            "manual_next_step": "Both NTFS timestamp attributes are preserved because $STANDARD_INFORMATION and $FILE_NAME can legitimately diverge after normal file operations. Inspect the raw 1024-byte MFT record at record_offset, validate fixup/sequence and USN activity, and treat this as a timestomping lead rather than proof. Created-time divergence, epoch-like years, or large discontinuities are stronger indicators than ordinary modified/accessed drift.",
        }
        if standard_dt and high_confidence:
            finding["answer_candidate"] = ctf_display_datetime(standard_dt)
            finding["answer_candidate_iso"] = standard_dt.isoformat()
        if standard_dt and filename_dt:
            finding["temporal_direction"] = "standard-earlier-than-filename" if standard_dt < filename_dt else "standard-later-than-filename"
        findings.append(finding)
    findings.sort(key=lambda item: (item.get("severity") != "high", -float(item.get("delta_seconds") or 0)))
    return findings


USN_REASONS = [
    (0x00000001, "data_overwrite"),
    (0x00000002, "data_extend"),
    (0x00000004, "data_truncation"),
    (0x00000010, "named_data_overwrite"),
    (0x00000020, "named_data_extend"),
    (0x00000040, "named_data_truncation"),
    (0x00000100, "file_create"),
    (0x00000200, "file_delete"),
    (0x00000400, "ea_change"),
    (0x00000800, "security_change"),
    (0x00001000, "rename_old_name"),
    (0x00002000, "rename_new_name"),
    (0x00004000, "indexable_change"),
    (0x00008000, "basic_info_change"),
    (0x00010000, "hard_link_change"),
    (0x00020000, "compression_change"),
    (0x00040000, "encryption_change"),
    (0x00080000, "object_id_change"),
    (0x00100000, "reparse_point_change"),
    (0x00200000, "stream_change"),
    (0x80000000, "close"),
]


def filetime_iso(value: int) -> str:
    try:
        return (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=value // 10)).isoformat()
    except (OverflowError, ValueError):
        return ""


def parse_usn_journal(path: Path, max_rows: int, max_scan_bytes: int = 512 * 1024 * 1024) -> tuple[list[dict[str, Any]], str]:
    rows: list[dict[str, Any]] = []
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            data = handle.read(min(size, max_scan_bytes))
    except OSError as exc:
        return [], str(exc)[-1000:]
    offset = 0
    while offset + 60 <= len(data) and len(rows) < max_rows:
        record_length, major, minor = struct.unpack_from("<IHH", data, offset)
        valid = major == 2 and 60 <= record_length <= 1024 * 1024 and offset + record_length <= len(data)
        if valid:
            file_reference, parent_reference, usn, timestamp_raw, reason, source_info, security_id, attributes, filename_length, filename_offset = struct.unpack_from("<QQQqIIIIHH", data, offset + 8)
            valid = 0 < filename_length <= 520 and 56 <= filename_offset < record_length and filename_offset + filename_length <= record_length
        if not valid:
            if data[offset:offset + 8] == b"\x00" * 8:
                match = re_search_nonzero(data, offset + 8)
                if match < 0:
                    break
                offset = max(match - (match % 8), offset + 8)
            else:
                offset += 8
            continue
        filename = data[offset + filename_offset:offset + filename_offset + filename_length].decode("utf-16le", errors="replace")
        reason_names = [name for bit, name in USN_REASONS if reason & bit]
        rows.append({
            "timestamp": filetime_iso(timestamp_raw),
            "usn": usn,
            "file_reference": file_reference,
            "file_record_number": file_reference & 0xFFFFFFFFFFFF,
            "file_sequence": file_reference >> 48,
            "parent_reference": parent_reference,
            "parent_record_number": parent_reference & 0xFFFFFFFFFFFF,
            "parent_sequence": parent_reference >> 48,
            "name": filename,
            "reason": reason,
            "reasons": reason_names,
            "source_info": source_info,
            "security_id": security_id,
            "file_attributes": attributes,
            "record_length": record_length,
            "journal_offset": offset,
            "major_version": major,
            "minor_version": minor,
            "source_file": str(path),
        })
        offset += (record_length + 7) & ~7
    return rows, ""


def re_search_nonzero(data: bytes, start: int) -> int:
    chunk_size = 1024 * 1024
    position = start
    zeroes = b"\x00" * 4096
    while position < len(data):
        chunk = data[position:position + chunk_size]
        index = 0
        while index < len(chunk):
            if chunk[index:index + 4096] == zeroes[:len(chunk[index:index + 4096])]:
                index += 4096
                continue
            sub = chunk[index:index + 4096]
            for sub_index, value in enumerate(sub):
                if value:
                    return position + index + sub_index
            index += 4096
        position += len(chunk)
    return -1


def enrich_usn_with_mft(output_paths: dict[str, Path]) -> int:
    mft_path = output_paths.get("mft")
    usn_path = output_paths.get("usn")
    if not mft_path or not usn_path or not mft_path.exists() or not usn_path.exists() or usn_path.stat().st_size == 0:
        return 0
    records: dict[int, dict[str, Any]] = {}
    try:
        with mft_path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                try:
                    row = json.loads(line)
                    record = int(row.get("record_number"))
                except (json.JSONDecodeError, TypeError, ValueError):
                    continue
                records[record] = {
                    "mft_path": row.get("path"),
                    "mft_allocated": row.get("allocated"),
                    "mft_deleted": row.get("deleted"),
                    "mft_is_directory": row.get("is_directory"),
                    "mft_file_size": row.get("file_size") or row.get("data_size"),
                }
    except OSError:
        return 0
    if not records:
        return 0
    enriched = 0
    temp_path = usn_path.with_suffix(".jsonl.tmp")
    try:
        with usn_path.open("r", encoding="utf-8", errors="replace") as source, temp_path.open("w", encoding="utf-8") as target:
            for line in source:
                try:
                    row = json.loads(line)
                    record = int(row.get("file_record_number"))
                except (json.JSONDecodeError, TypeError, ValueError):
                    target.write(line)
                    continue
                match = records.get(record)
                if match:
                    row.update(match)
                    enriched += 1
                try:
                    parent_match = records.get(int(row.get("parent_record_number")))
                except (TypeError, ValueError):
                    parent_match = None
                if parent_match:
                    row["parent_mft_path"] = parent_match.get("mft_path")
                target.write(json.dumps(row, ensure_ascii=False) + "\n")
        temp_path.replace(usn_path)
    except OSError:
        temp_path.unlink(missing_ok=True)
        return 0
    return enriched




def decode_windows_guid(raw: bytes) -> str:
    try:
        return str(uuid.UUID(bytes_le=raw))
    except Exception:
        return raw.hex()


def parse_dpapi_blob_metadata(data: bytes) -> dict[str, Any]:
    blob_data = data[5:] if data.startswith(b"DPAPI") else data
    if len(blob_data) < 20:
        return {}
    try:
        from impacket.dpapi import DPAPI_BLOB  # type: ignore
        blob = DPAPI_BLOB(blob_data)
        return {
            "dpapi_masterkey_guid": decode_windows_guid(blob["GuidMasterKey"]),
            "dpapi_credential_guid": decode_windows_guid(blob["GuidCredential"]),
            "dpapi_flags": hex(int(blob["Flags"])),
            "dpapi_description": blob["Description"].decode("utf-16le", "replace").rstrip("\x00"),
            "dpapi_data_bytes": len(blob["Data"]),
            "dpapi_manual_next_step": "Recover/decrypt the referenced user masterkey GUID, then pass the decrypted 64-byte master key to DPAPI blob decryption. The masterkey GUID exactly selects the file under Protect/<SID>/<GUID>; scripts/dpapi_decrypt.py can perform this manually when the analyst supplies the account password or NT hash through stdin.",
        }
    except Exception as exc:
        return {"dpapi_parse_error": str(exc)[:200]}


def parse_dpapi_masterkey_file(path: Path) -> tuple[list[dict[str, Any]], str]:
    try:
        data = path.read_bytes()
    except OSError as exc:
        return [], str(exc)[:200]
    try:
        from impacket.dpapi import MasterKeyFile  # type: ignore
        mkf = MasterKeyFile(data)
        row = {
            "record_type": "dpapi_masterkey_file",
            "source_file": str(path),
            "file_size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "version": int(mkf["Version"]),
            "masterkey_guid": mkf["Guid"].decode("utf-16le", "replace").rstrip("\x00"),
            "masterkey_len": int(mkf["MasterKeyLen"]),
            "backupkey_len": int(mkf["BackupKeyLen"]),
            "credhist_len": int(mkf["CredHistLen"]),
            "domainkey_len": int(mkf["DomainKeyLen"]),
            "manual_next_step": "This is a DPAPI user masterkey container. To decrypt Chromium/DPAPI blobs, derive the user prekey from the account password or NTLM hash, decrypt the MasterKey segment, then use the resulting 64-byte key against blobs whose dpapi_masterkey_guid matches this file name/GUID. Use scripts/dpapi_decrypt.py with the password supplied through stdin; do not store the plaintext key in the case database.",
        }
        return [row], ""
    except Exception as exc:
        return [], str(exc)[:300]



def find_system_hive_for_ntds(root: Path, ntds_path: Path) -> Path | None:
    names = ("system", "SYSTEM")
    for base in [ntds_path.parent, ntds_path.parent.parent, ntds_path.parent.parent / "registry", ntds_path.parent / "registry"]:
        for name in names:
            candidate = base / name
            if candidate.is_file() and file_header(candidate, 4).startswith(b"regf"):
                return candidate
    if root.is_dir():
        for candidate in root.rglob("*"):
            if candidate.is_file() and candidate.name.lower() == "system" and file_header(candidate, 4).startswith(b"regf"):
                return candidate
    return None


def parse_ntds_dit_file(ntds_path: Path, root: Path, output_dir: Path, max_accounts: int = 50000) -> tuple[list[dict[str, Any]], str]:
    try:
        from impacket.examples.secretsdump import LocalOperations, NTDSHashes  # type: ignore
    except Exception as exc:
        return [], f"impacket NTDS parser unavailable: {exc}"
    system_hive = find_system_hive_for_ntds(root, ntds_path)
    if not system_hive:
        return [], "ntds.dit found but no SYSTEM registry hive was located nearby or recursively"
    rows: list[dict[str, Any]] = []
    controlled: list[dict[str, Any]] = []
    account_re = re.compile(r"^(.*?):(\d+):([0-9a-fA-F]{32}):([0-9a-fA-F]{32}):::$")
    truncated = False
    try:
        boot_key = LocalOperations(str(system_hive)).getBootKey()

        def callback(secret_type: Any, secret: str) -> None:
            nonlocal truncated
            text = str(secret).rstrip("\r\n")
            match = account_re.match(text)
            if match:
                if len(rows) >= max_accounts:
                    truncated = True
                    return
                account, rid, lm_hash, nt_hash = match.groups()
                domain, _, username = account.partition("\\")
                if not username:
                    username = account
                    domain = ""
                row = {
                    "record_type": "ntds_account_hash",
                    "source_file": str(ntds_path),
                    "system_hive": str(system_hive),
                    "username": username,
                    "domain": domain,
                    "rid": int(rid),
                    "lm_hash_present": lm_hash.lower() != "aad3b435b51404eeaad3b435b51404ee",
                    "nt_hash_sha256": hashlib.sha256(nt_hash.lower().encode()).hexdigest(),
                    "nt_hash_masked": nt_hash[:4] + "…" + nt_hash[-4:],
                    "controlled_secret_path": str(output_dir / "ntds_hashes_controlled.txt"),
                    "secret_type": str(secret_type),
                    "manual_next_step": "Offline NTDS/SYSTEM extraction succeeded. Exact secretsdump-format hash lines are restricted to chmod-600 controlled output. Crack or pass-the-hash only in an authorized analyst workspace; account enabled/status and password history require correlating additional NTDS attributes.",
                }
                rows.append(row)
                controlled.append({"record_type": "ntds_hash_line", "line": text})
            elif text:
                controlled.append({"record_type": "ntds_other_secret", "secret_type": str(secret_type), "line": text})

        parser = NTDSHashes(str(ntds_path), boot_key, isRemote=False, noLMHash=False, useVSSMethod=True, perSecretCallback=callback)
        parser.dump()
    except Exception as exc:
        return rows, f"ntds extraction failed: {exc}"[:300]
    cracked: dict[str, str] = {}
    if controlled:
        controlled_path = output_dir / "ntds_hashes_controlled.txt"
        controlled_lines = [str(item.get("line") or "") for item in controlled]
        controlled_path.write_text("\n".join(controlled_lines) + "\n", encoding="utf-8")
        controlled_path.chmod(0o600)
        cracked = crack_ntlm_hashes_with_wordlist(controlled_lines, output_dir)
    for row in rows:
        row["truncated"] = truncated
        account = (row.get("domain") + "\\" if row.get("domain") else "") + str(row.get("username") or "")
        password = cracked.get(account) or cracked.get(str(row.get("username") or "")) or ""
        if password:
            row["dictionary_password_recovered"] = True
            row["password_masked"] = password[:2] + "…" + password[-2:] if len(password) > 4 else "…"
            row["controlled_password_path"] = str(output_dir / "ntds_cracked_passwords_controlled.json")
            row["manual_next_step"] += " A weak plaintext password was additionally recovered with the bundled first-pass RockYou dictionary; exact plaintext is in the separate chmod-600 controlled JSON."
    return rows, ""

def crack_ntlm_hashes_with_wordlist(lines: list[str], output_dir: Path, max_candidates: int = 100000) -> dict[str, str]:
    """Cheap first-pass NT-hash dictionary recovery; exact plaintext stays controlled."""
    targets: dict[str, str] = {}
    account_re = re.compile(r"^(.*?):(\d+):([0-9a-fA-F]{32}):([0-9a-fA-F]{32}):::$")
    for line in lines:
        match = account_re.match(line.strip())
        if match and match.group(4).lower() != "31d6cfe0d16ae931b73c59d7e0c089c0":
            targets[match.group(4).lower()] = match.group(1)
    if not targets:
        return {}
    wordlists = [
        Path.home() / ".macdfir/toolchain/binaries/rockyou-wordlist/rockyou.txt",
        Path("/tmp/rockyou.txt"),
    ]
    wordlist = next((path for path in wordlists if path.is_file()), None)
    if not wordlist:
        return {}
    try:
        from .ad_forensics import nt_hash  # type: ignore
    except Exception:
        try:
            from ad_forensics import nt_hash  # type: ignore
        except Exception:
            return {}
    recovered: dict[str, str] = {}
    remaining = set(targets)
    try:
        with wordlist.open("rb") as handle:
            for index, raw in enumerate(handle, 1):
                if index > max_candidates or not remaining:
                    break
                candidate = raw.rstrip(b"\r\n")
                if not candidate or len(candidate) > 128:
                    continue
                try:
                    text = candidate.decode("latin1")
                    digest = nt_hash(text).hex()
                except Exception:
                    continue
                if digest in remaining:
                    remaining.remove(digest)
                    account = targets[digest]
                    recovered[account] = text
    except OSError:
        return {}
    if recovered:
        controlled_path = output_dir / "ntds_cracked_passwords_controlled.json"
        controlled_path.write_text(json.dumps([{"account": account, "password": password, "recovery_method": f"rockyou first {max_candidates} candidates"} for account, password in sorted(recovered.items())], ensure_ascii=False, indent=2), encoding="utf-8")
        controlled_path.chmod(0o600)
    return recovered


def parse_sam_hive_accounts(path: Path) -> tuple[list[dict[str, Any]], str]:
    system_path = next((path.parent / candidate for candidate in ("system", "SYSTEM") if (path.parent / candidate).is_file()), None)
    if system_path is None:
        return [], "SAM hive found without sibling SYSTEM hive; boot key cannot be derived"
    secrets: list[str] = []
    try:
        from impacket.examples.secretsdump import LocalOperations, SAMHashes  # type: ignore
        boot_key = LocalOperations(str(system_path)).getBootKey()
        sam = SAMHashes(str(path), boot_key, isRemote=False, perSecretCallback=lambda secret: secrets.append(secret), pwdLastSet=True)
        sam.dump()
    except Exception as exc:
        return [], str(exc)[:400]
    rows: list[dict[str, Any]] = []
    for secret in secrets:
        match = re.match(r"([^:]+):(\d+):([0-9a-fA-F]{32}):([0-9a-fA-F]{32}):::\s*(?:\(pwdLastSet=([^)]+)\))?", secret)
        if not match:
            rows.append({"record_type": "sam_account_raw", "raw_secret_format": secret, "source_file": str(path), "system_hive": str(system_path)})
            continue
        username, rid, lm_hash, nt_hash, pwd_last_set = match.groups()
        empty_lm = lm_hash.lower() == "aad3b435b51404eeaad3b435b51404ee"
        empty_nt = nt_hash.lower() == "31d6cfe0d16ae931b73c59d7e0c089c0"
        rows.append({
            "record_type": "sam_account",
            "username": username,
            "rid": int(rid),
            "lm_hash": "" if empty_lm else lm_hash.lower(),
            "nt_hash": "" if empty_nt else nt_hash.lower(),
            "lm_hash_empty": empty_lm,
            "nt_hash_empty": empty_nt,
            "password_last_set": "" if pwd_last_set == "never" else (pwd_last_set or ""),
            "hashcat_nt_mode": 1000 if not empty_nt else "",
            "source_file": str(path),
            "system_hive": str(system_path),
            "bootkey_sha256": hashlib.sha256(boot_key).hexdigest(),
            "manual_next_step": "NT hashes are crackable offline with hashcat mode 1000 or John nt/nt2. Password hashes are evidence credentials: keep them inside the controlled case workspace and never commit them to git.",
        })
    return rows, ""


def parse_security_hive_lsa(path: Path) -> tuple[list[dict[str, Any]], str]:
    system_path = next((path.parent / candidate for candidate in ("system", "SYSTEM") if (path.parent / candidate).is_file()), None)
    if system_path is None:
        return [], "SECURITY hive found without sibling SYSTEM hive; boot key cannot be derived"
    secrets: list[tuple[str, str]] = []
    try:
        from impacket.examples.secretsdump import LocalOperations, LSASecrets  # type: ignore
        boot_key = LocalOperations(str(system_path)).getBootKey()
        lsa = LSASecrets(str(path), boot_key, isRemote=False, perSecretCallback=lambda secret_type, secret: secrets.append((int(secret_type), str(secret))))
        lsa.dumpCachedHashes()
        lsa.dumpSecrets()
    except Exception as exc:
        return [], str(exc)[:400]
    rows: list[dict[str, Any]] = []
    type_names = {0: "LSA", 1: "LSA_HASHED", 2: "LSA_RAW", 3: "LSA_KERBEROS"}
    for secret_type, secret in secrets:
        encoded = secret.encode("utf-8", "replace")
        base = {
            "secret_type": type_names.get(secret_type, str(secret_type)),
            "source_file": str(path),
            "system_hive": str(system_path),
            "secret_sha256": hashlib.sha256(encoded).hexdigest(),
            "secret_bytes": len(encoded),
            "bootkey_sha256": hashlib.sha256(boot_key).hexdigest(),
        }
        if secret_type == 1 or "$DCC2$" in secret:
            parts = secret.split(":", 1)
            rows.append({**base, "record_type": "lsa_cached_domain_hash", "domain_user": parts[0], "dcc2_hash_format": parts[1].split(":", 1)[0] if len(parts) > 1 else secret, "hashcat_dcc2_mode": 2100, "manual_next_step": "Domain Cached Credentials v2 are slow hashes; crack offline with hashcat mode 2100 or John mscash2 using a targeted dictionary."})
        else:
            label = secret.split(":", 1)[0][:160]
            rows.append({**base, "record_type": "lsa_secret_metadata", "secret_label": label, "plaintext_redacted": True, "manual_next_step": "LSA plaintext secrets, service-account passwords, DPAPI_SYSTEM keys and machine-account material are intentionally redacted from case JSONL. Re-run impacket secretsdump in a controlled analyst workspace when the plaintext key material is required."})
    return rows, ""


THUMBCACHE_SIGNATURE = b"CMMM"
THUMBCACHE_VERSIONS = {20: "Windows Vista", 21: "Windows 7", 30: "Windows 8", 31: "Windows 8.1", 32: "Windows 10/11"}
THUMBCACHE_TYPES = {
    20: ("32", "96", "256", "1024", "sr"),
    21: ("32", "96", "256", "1024", "sr"),
    30: ("16", "32", "48", "96", "256", "1024", "sr", "wide", "exif"),
    31: ("16", "32", "48", "96", "256", "1024", "1600", "sr", "wide", "exif", "wide_alternate"),
    32: ("16", "32", "48", "96", "256", "768", "1280", "1920", "2560", "sr", "wide", "exif", "wide_alternate", "custom_stream"),
}
THUMBCACHE_MAX_PICTURE = 64 * 1024 * 1024


def embedded_picture_format(data: bytes) -> str:
    if data.startswith(b"\xff\xd8\xff"):
        return "jpg"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"BM"):
        return "bmp"
    return ""


def parse_thumbcache_entries(path: Path) -> tuple[list[dict[str, Any]], dict[str, Any], str]:
    """Parse thumbcache_*.db entries using the documented CMMM layout."""
    try:
        data = path.read_bytes()
    except OSError as exc:
        return [], {}, str(exc)
    if len(data) < 24 or data[:4] != THUMBCACHE_SIGNATURE:
        return [], {}, "missing CMMM thumbcache signature"
    version, cache_type = struct.unpack_from("<II", data, 4)
    if version not in THUMBCACHE_VERSIONS:
        return [], {}, f"unsupported thumbcache version {version}"
    names = THUMBCACHE_TYPES.get(version, ())
    cache_name = names[cache_type] if cache_type < len(names) else str(cache_type)
    entries: list[dict[str, Any]] = []
    offset = 24
    while offset + 8 <= len(data):
        header_size = 56 if version in {20} or version >= 30 else 48
        if offset + header_size > len(data) or data[offset:offset + 4] != THUMBCACHE_SIGNATURE:
            next_signature = data.find(THUMBCACHE_SIGNATURE, offset + 1)
            if next_signature < 0:
                break
            offset = next_signature
            continue
        size, entry_hash = struct.unpack_from("<IQ", data, offset + 4)
        if size < header_size or offset + size > len(data):
            offset += max(header_size, 8)
            continue
        extension = ""
        width = height = None
        if version == 20:
            extension = data[offset + 16:offset + 24].decode("utf-16le", "replace").split("\x00", 1)[0]
            id_size, padding, data_size = struct.unpack_from("<III", data, offset + 24)
        else:
            id_size, padding, data_size = struct.unpack_from("<III", data, offset + 16)
            if version >= 30:
                width, height = struct.unpack_from("<II", data, offset + 28)
        if id_size > 4096 or data_size > THUMBCACHE_MAX_PICTURE or header_size + id_size + padding + data_size > size:
            offset += size
            continue
        identifier_offset = offset + header_size
        data_offset = identifier_offset + id_size + padding
        if data_offset + data_size > len(data):
            break
        identifier = data[identifier_offset:identifier_offset + id_size].decode("utf-16le", "replace").strip("\x00")
        picture = data[data_offset:data_offset + min(data_size, 16)]
        entries.append({
            "index": len(entries) + 1,
            "entry_offset": offset,
            "entry_size": size,
            "cache_id_hash": f"{entry_hash:016x}",
            "identifier": identifier,
            "declared_extension": extension,
            "width": width,
            "height": height,
            "data_offset": data_offset,
            "data_size": data_size,
            "picture_format": embedded_picture_format(picture) if data_size else "",
        })
        offset += size
    metadata = {"version": version, "system": THUMBCACHE_VERSIONS.get(version, str(version)), "cache_type": cache_type, "cache_name": cache_name, "file_bytes": len(data)}
    return entries, metadata, ""


def export_thumbcache(path: Path, output_dir: Path, max_entries: int = 1500) -> tuple[list[dict[str, Any]], str]:
    entries, metadata, error = parse_thumbcache_entries(path)
    rows: list[dict[str, Any]] = []
    if error:
        return [{"record_type": "windows_thumbcache", "source_file": str(path), "error": error}], error
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", path.name)[:80]
    export_dir = output_dir / "thumbcache_images" / safe
    export_dir.mkdir(parents=True, exist_ok=True)
    try:
        data = path.read_bytes()
    except OSError as exc:
        return rows, str(exc)
    exported = 0
    for entry in entries[:max_entries]:
        extension = entry.get("picture_format") or "bin"
        target = export_dir / f"thumb_{entry['index']:04d}_{entry['cache_id_hash']}.{extension}"
        payload = data[entry["data_offset"]:entry["data_offset"] + entry["data_size"]]
        if payload:
            target.write_bytes(payload)
            exported += 1
        rows.append({
            "record_type": "windows_thumbcache_entry",
            "source_file": str(path),
            "cache_id_hash": entry["cache_id_hash"],
            "entry_index": entry["index"],
            "entry_offset": entry["entry_offset"],
            "identifier": entry["identifier"],
            "declared_extension": entry["declared_extension"],
            "width": entry["width"],
            "height": entry["height"],
            "picture_format": entry["picture_format"],
            "data_size": entry["data_size"],
            "image_path": str(target) if payload else "",
            "image_sha256": hashlib.sha256(payload).hexdigest() if payload else "",
            "manual_next_step": "Correlate cache_id_hash/identifier with Windows.edb System_ThumbnailCacheId, ShellBags, MFT and browser/download artifacts to identify the original file path; the embedded picture itself is exported for visual review.",
        })
    rows.insert(0, {
        "record_type": "windows_thumbcache",
        "source_file": str(path),
        **metadata,
        "entry_count": len(entries),
        "exported_image_count": exported,
        "exported_images_limited": len(entries) > max_entries,
        "export_dir": str(export_dir),
        "manual_next_step": "Review exported thumbnails visually. A thumbcache does not store the original filename: use cache_id_hash against Windows Search Windows.edb and nearby filesystem artifacts for attribution.",
    })
    return rows, ""



def parse_thumbs_db(path: Path) -> tuple[list[dict[str, Any]], str]:
    if olefile is None:
        return [], "olefile unavailable"
    try:
        data = path.read_bytes()
        ole = olefile.OleFileIO(io.BytesIO(data))
    except Exception as exc:
        return [], f"not a readable Thumbs.db OLE file: {exc}"
    rows: list[dict[str, Any]] = []
    try:
        streams = ["/".join(item) for item in ole.listdir(streams=True, storages=False)]
        catalog: dict[str, dict[str, Any]] = {}
        if "Catalog" in streams:
            raw = ole.openstream("Catalog").read()
            if len(raw) >= 16:
                header, _version, _count, width, height = struct.unpack_from("<HHIII", raw, 0)
                position = header or 16
                while position + 16 <= len(raw):
                    length, number, written = struct.unpack_from("<IIQ", raw, position)
                    if length < 16 or position + length > len(raw):
                        break
                    name = raw[position + 16:position + length].decode("utf-16le", "replace").split("\x00", 1)[0]
                    catalog[str(number)[::-1]] = {"name": name, "number": number, "modified": windows_filetime(written), "width": width, "height": height}
                    position += length
        for stream in streams:
            if stream == "Catalog":
                continue
            try:
                raw = ole.openstream(stream).read()
            except Exception:
                continue
            picture = b""
            offset_in_stream = 0
            if len(raw) >= 12:
                header = struct.unpack_from("<I", raw, 0)[0]
                if 8 <= header <= 64 and embedded_picture_format(raw[header:header + 16]):
                    picture = raw[header:]
                    offset_in_stream = header
            if not picture:
                for marker in (b"\xff\xd8\xff", b"\x89PNG", b"BM"):
                    index = raw.find(marker, 0, 256)
                    if index >= 0:
                        picture = raw[index:]
                        offset_in_stream = index
                        break
            known = catalog.get(stream, {})
            rows.append({
                "stream": stream,
                "original_name": known.get("name", ""),
                "catalog_number": known.get("number"),
                "modified": known.get("modified", ""),
                "declared_width": known.get("width"),
                "declared_height": known.get("height"),
                "cache_id": stream[4:] if stream.startswith("256_") else "",
                "picture": picture,
                "stream_offset": offset_in_stream,
                "picture_format": embedded_picture_format(picture[:16]),
            })
        present = {row["stream"] for row in rows}
        for stream, known in catalog.items():
            if stream not in present:
                rows.append({"stream": stream, "original_name": known.get("name", ""), "catalog_number": known.get("number"), "modified": known.get("modified", ""), "declared_width": known.get("width"), "declared_height": known.get("height"), "cache_id": "", "picture": b"", "stream_offset": 0, "picture_format": ""})
        rows.sort(key=lambda row: (row.get("catalog_number") is None, row.get("catalog_number") or 0, row.get("stream", "")))
        return rows, ""
    finally:
        ole.close()


def export_thumbs_db(path: Path, output_dir: Path, max_entries: int = 1500) -> tuple[list[dict[str, Any]], str]:
    parsed, error = parse_thumbs_db(path)
    if error:
        return [{"record_type": "windows_thumbs_db", "source_file": str(path), "error": error}], error
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", path.name)[:80]
    export_dir = output_dir / "thumbs_db_images" / safe
    export_dir.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []
    exported = 0
    for index, entry in enumerate(parsed[:max_entries], 1):
        picture = entry.get("picture") or b""
        extension = entry.get("picture_format") or "bin"
        label = re.sub(r"[^A-Za-z0-9_.\-\u4e00-\u9fff]+", "_", entry.get("original_name") or entry.get("stream") or f"entry_{index}")[:100]
        target = export_dir / f"{index:04d}_{label}.{extension}"
        if picture:
            target.write_bytes(picture)
            exported += 1
        rows.append({
            "record_type": "windows_thumbs_db_entry",
            "source_file": str(path),
            "stream": entry.get("stream", ""),
            "stream_offset": entry.get("stream_offset", 0),
            "original_name": entry.get("original_name", ""),
            "catalog_number": entry.get("catalog_number"),
            "modified": entry.get("modified", ""),
            "declared_width": entry.get("declared_width"),
            "declared_height": entry.get("declared_height"),
            "cache_id": entry.get("cache_id", ""),
            "picture_format": entry.get("picture_format", ""),
            "image_path": str(target) if picture else "",
            "image_sha256": hashlib.sha256(picture).hexdigest() if picture else "",
            "manual_next_step": "Thumbs.db Catalog can preserve original filename and modification time even when the file was deleted. Correlate original_name with the containing directory, MFT and USN records.",
        })
    rows.insert(0, {"record_type": "windows_thumbs_db", "source_file": str(path), "entry_count": len(parsed), "exported_image_count": exported, "exported_images_limited": len(parsed) > max_entries, "export_dir": str(export_dir), "manual_next_step": "Review exported thumbnail images and use Catalog original_name/modified values to reconstruct deleted or renamed files."})
    return rows, ""


def rgba_topdown_to_bgrx_bottomup(rgba: bytes, width: int, height: int) -> bytes:
    row_len = width * 4
    output = bytearray()
    for row_index in range(height - 1, -1, -1):
        row = rgba[row_index * row_len:(row_index + 1) * row_len]
        for pixel in range(0, row_len, 4):
            red, green, blue = row[pixel], row[pixel + 1], row[pixel + 2]
            output.extend((blue, green, red, 255))
    return bytes(output)


def infer_bmc_bpp(path: Path) -> list[int]:
    name = path.name.lower()
    if name == "bcache2.bmc":
        return [8]
    if name == "bcache22.bmc":
        return [16]
    if name == "bcache24.bmc":
        return [32]
    return [32, 16, 8, 24]


def decompress_bmc_tile(payload: bytes, path: Path, width: int, height: int) -> tuple[bytes, str, str]:
    errors: list[str] = []
    for bpp in infer_bmc_bpp(path):
        try:
            if bpp == 32 and Rdp6BitmapCodec is not None:
                rgba = Rdp6BitmapCodec.decompress(payload, width, height)
                codec = "rdp6-planar-32bpp"
            elif RleCodec is not None:
                rgba = RleCodec.decompress(payload, width, height, bpp, compressed=True)
                codec = f"interleaved-rle-{bpp}bpp"
            else:
                errors.append("vendored arrdipi codec unavailable")
                continue
            converted = rgba_topdown_to_bgrx_bottomup(rgba, width, height)
            if len(converted) == width * height * 4:
                return converted, codec, ""
        except Exception as exc:
            errors.append(f"{bpp}bpp:{str(exc)[:120]}")
    return b"", "", "; ".join(errors)[:500]


RDP_CACHE_MAGIC = b"RDP8bmp\x00"
RDP_CACHE_SLOT = 64
RDP_CACHE_COLLAGE_COLUMNS = 64


def rdp_cache_tile_image(tile: dict[str, Any]):
    from PIL import Image  # type: ignore
    return Image.frombuffer("RGB", (tile["width"], tile["height"]), tile["bgrx"], "raw", "BGRX", 0, -1)


def rdp_cache_opaque(pixels: bytes) -> bytes:
    out = bytearray(pixels)
    out[3::4] = b"\xff" * (len(out) // 4)
    return bytes(out)


def rdp_cache_565_to_bgrx(pixels: bytes) -> bytes:
    out = bytearray()
    for (value,) in struct.iter_unpack("<H", pixels[:len(pixels) & ~1]):
        red, green, blue = value >> 11, (value >> 5) & 0x3F, value & 0x1F
        out.extend(((blue << 3) | (blue >> 2), (green << 2) | (green >> 4), (red << 3) | (red >> 2), 255))
    return bytes(out)


def parse_rdp_bitmap_cache(path: Path) -> tuple[dict[str, Any], str]:
    """Parse Windows RDP bitmap caches into bottom-up BGRX tile pixels.

    The byte-level container parsing and Interleaved RLE implementation live in
    ``rdp_cache_forensics`` and are validated pixel-for-pixel against public
    bmc-tools oracle hashes.  This wrapper preserves the legacy row shape used
    by the Windows artifact exporter.
    """
    try:
        from .rdp_cache_forensics import parse_bmc, parse_cache_bin
    except ImportError:
        from rdp_cache_forensics import parse_bmc, parse_cache_bin  # type: ignore
    try:
        data = path.read_bytes()
    except OSError as exc:
        return {}, str(exc)
    cache_format = ""
    version: int | None = None
    problems: list[str] = []
    if data.startswith(RDP_CACHE_MAGIC):
        cache_format = "bin"
        if len(data) < 12:
            return {}, "truncated RDP8bmp header"
        version = struct.unpack_from("<I", data, 8)[0]
        parsed_tiles, problems = parse_cache_bin(data)
    else:
        cache_format = "bmc"
        parsed_tiles, problems, _bpp = parse_bmc(data, path.name)
    tiles: list[dict[str, Any]] = []
    for tile in parsed_tiles:
        rgba = tile.get("rgba") or b""
        converted = rgba_topdown_to_bgrx_bottomup(rgba, tile["width"], tile["height"]) if rgba else b""
        tiles.append({
            "index": int(tile["index"]) + 1,
            "key": f"{int(tile['key1']):08x}{int(tile['key2']):08x}",
            "width": tile["width"],
            "height": tile["height"],
            "offset": tile["source_offset"],
            "bgrx": converted,
            "compressed": bool(tile.get("compressed")),
            "codec": tile.get("compression", ""),
            "decode_error": tile.get("decode_error", "") or tile.get("unsupported_reason", ""),
        })
    compressed = sum(1 for tile in tiles if tile.get("compressed"))
    if not tiles:
        detail = "; ".join(problems) or "not a supported RDP bitmap cache"
        return {}, detail
    decoded_compressed = sum(1 for tile in tiles if tile.get("compressed") and tile.get("bgrx"))
    failed_compressed = sum(1 for tile in tiles if tile.get("compressed") and not tile.get("bgrx"))
    return {"format": cache_format, "version": version, "tiles": tiles, "compressed": compressed, "compressed_decoded": decoded_compressed, "compressed_failed": failed_compressed, "bytes": len(data), "problems": problems}, ""


def export_rdp_cache_images(path: Path, parsed: dict[str, Any], output_dir: Path, max_tiles: int = 600) -> tuple[list[dict[str, Any]], str]:
    rows: list[dict[str, Any]] = []
    tiles = parsed.get("tiles") or []
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", path.name)[:80]
    cache_dir = output_dir / "rdp_cache_tiles" / safe
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
        from PIL import Image  # type: ignore
    except Exception as exc:
        return [{"record_type": "windows_rdp_bitmap_cache", "source_file": str(path), "cache_format": parsed.get("format", ""), "tile_count": len(tiles), "compressed_tiles": parsed.get("compressed", 0), "error": f"Pillow unavailable: {exc}"}], ""
    try:
        exported_tiles: list[str] = []
        renderable_tiles = [tile for tile in tiles if tile.get("bgrx")]
        for tile in renderable_tiles[:max_tiles]:
            target = cache_dir / f"tile_{tile['index']:04d}_{tile['key']}.png"
            rdp_cache_tile_image(tile).save(target)
            exported_tiles.append(str(target))
        columns = max(1, min(RDP_CACHE_COLLAGE_COLUMNS, len(renderable_tiles)))
        collage = Image.new("RGB", (columns * RDP_CACHE_SLOT, max(1, -(-len(renderable_tiles) // columns)) * RDP_CACHE_SLOT), "white")
        for index, tile in enumerate(renderable_tiles):
            collage.paste(rdp_cache_tile_image(tile), ((index % columns) * RDP_CACHE_SLOT, (index // columns) * RDP_CACHE_SLOT))
        collage_path = cache_dir / "collage.png"
        collage.save(collage_path)
        rows.append({
            "record_type": "windows_rdp_bitmap_cache",
            "source_file": str(path),
            "cache_format": parsed.get("format", ""),
            "cache_version": parsed.get("version"),
            "cache_bytes": parsed.get("bytes", 0),
            "tile_count": len(tiles),
            "compressed_tiles": parsed.get("compressed", 0),
            "compressed_tiles_decoded": parsed.get("compressed_decoded", 0),
            "compressed_tiles_failed": parsed.get("compressed_failed", 0),
            "collage_path": str(collage_path),
            "collage_sha256": hashlib.sha256(collage_path.read_bytes()).hexdigest(),
            "exported_tile_count": len(exported_tiles),
            "exported_tiles_limited": len(tiles) > max_tiles,
            "first_exported_tiles": exported_tiles[:20],
            "manual_next_step": "Review collage.png first, then individual tile PNGs. Tiles are 64x64 maximum fragments in cache order; neighboring fragments often reconstruct windows, text and passwords visually. RDP event rows provide session time/source IP context.",
        })
        for tile in tiles[:50]:
            target = cache_dir / f"tile_{tile['index']:04d}_{tile['key']}.png"
            rows.append({
                "record_type": "windows_rdp_cache_tile",
                "source_file": str(path),
                "tile_index": tile["index"],
                "tile_key": tile["key"],
                "tile_offset": tile["offset"],
                "width": tile["width"],
                "height": tile["height"],
                "image_path": str(target) if target.exists() else "",
                "compressed": bool(tile.get("compressed")),
                "compression_codec": tile.get("codec", ""),
                "decode_error": tile.get("decode_error", ""),
                "pixel_sha256": hashlib.sha256(tile["bgrx"]).hexdigest() if tile.get("bgrx") else "",
            })
        return rows, ""
    except Exception as exc:
        return [{"record_type": "windows_rdp_bitmap_cache", "source_file": str(path), "tile_count": len(tiles), "compressed_tiles": parsed.get("compressed", 0), "error": str(exc)}], str(exc)


GENERIC_FLAG_RE = re.compile(r"(?i)\b[a-z][a-z0-9_]{2,32}\{[^\r\n}]{3,200}\}")
BASE64ISH_RE = re.compile(r"^[A-Za-z0-9+/=_-]{16,2000}$")


def split_cyberchef_operations(recipe: str) -> list[tuple[str, str]]:
    operations: list[tuple[str, str]] = []
    index = 0
    while index < len(recipe):
        name_match = re.match(r"[A-Za-z][A-Za-z0-9_ ]{0,60}", recipe[index:])
        if not name_match:
            index += 1
            continue
        name = name_match.group(0).replace(" ", "_")
        index += len(name_match.group(0))
        if index >= len(recipe) or recipe[index] != "(":
            continue
        start = index
        depth = 0
        quote_char = ""
        escaped = False
        while index < len(recipe):
            char = recipe[index]
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif quote_char:
                if char == quote_char:
                    quote_char = ""
            elif char in "'\"":
                quote_char = char
            elif char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    index += 1
                    break
            index += 1
        operations.append((name, recipe[start:index]))
    return operations


def cyberchef_key_bytes(args: str) -> bytes:
    match = re.search(r"['\"]string['\"]\s*:\s*['\"]((?:[^'\\]|\\.)*)['\"]", args)
    if not match:
        return b""
    text = match.group(1).encode("utf-8").decode("unicode_escape")
    if re.search(r"['\"]option['\"]\s*:\s*['\"]Hex['\"]", args, re.I):
        try:
            return bytes.fromhex(re.sub(r"\s+", "", text))
        except ValueError:
            return b""
    return text.encode("utf-8", "replace")


def inverse_cyberchef_operation(name: str, args: str, data: bytes) -> bytes | None:
    normalized = name.lower().replace(" ", "_")
    try:
        if normalized == "xor":
            key = cyberchef_key_bytes(args)
            if not key:
                return None
            return bytes(value ^ key[index % len(key)] for index, value in enumerate(data))
        if normalized == "to_base64":
            return base64.b64decode(data + b"=" * (-len(data) % 4), validate=False)
        if normalized == "from_base64":
            return base64.b64encode(data)
        if normalized == "to_hex":
            return bytes.fromhex(re.sub(rb"\s+", b"", data).decode("ascii"))
        if normalized == "from_hex":
            return data.hex().encode()
        if normalized == "rot13":
            return codecs.decode(data.decode("latin1"), "rot13").encode("latin1")
    except Exception:
        return None
    return None


def inverse_cyberchef_recipe(recipe: str, data: bytes) -> tuple[bytes | None, list[str]]:
    current: bytes | None = data
    inverse_names: list[str] = []
    operations = split_cyberchef_operations(recipe)
    for name, args in reversed(operations):
        inverse_name = {"to_base64": "from_base64", "from_base64": "to_base64", "to_hex": "from_hex", "from_hex": "to_hex"}.get(name.lower(), name.lower())
        inverse_names.append(inverse_name)
        if current is None:
            break
        current = inverse_cyberchef_operation(name, args, current)
    return current, inverse_names


def read_jsonl_values(path: Path, limit: int = 100000) -> list[dict[str, Any]]:
    rows = []
    try:
        with path.open(encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if not line.strip():
                    continue
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
                if len(rows) >= limit:
                    break
    except OSError:
        pass
    return rows


def analyze_browser_transform_decodings(output_paths: dict[str, Path]) -> list[dict[str, Any]]:
    from urllib.parse import parse_qs, unquote, urlsplit
    history_rows = read_jsonl_values(output_paths.get("browser", Path()))
    autofill_rows = read_jsonl_values(output_paths.get("autofill", Path()))
    recipes: list[dict[str, Any]] = []
    for row in history_rows:
        url = str(row.get("url") or "")
        if "cyberchef" not in url.lower() or "#recipe=" not in url:
            continue
        fragment = urlsplit(url).fragment
        recipe_value = ""
        input_value = ""
        for part in fragment.split("&"):
            if part.startswith("recipe="):
                recipe_value = unquote(part[7:])
            elif part.startswith("input="):
                input_value = part[6:]
        if recipe_value:
            recipes.append({"url": url, "recipe": recipe_value, "input": input_value, "history": row})
    if not recipes:
        return []
    encoded_candidates: list[dict[str, Any]] = []
    for row in autofill_rows:
        value = str(row.get("value") or "").strip()
        if BASE64ISH_RE.fullmatch(value):
            encoded_candidates.append({"value": value, "source": row, "candidate_source": "browser_form_or_autofill"})
    for recipe in recipes:
        encoded_input = str(recipe.get("input") or "")
        if encoded_input:
            try:
                padded = encoded_input + "=" * (-len(encoded_input) % 4)
                decoded_input = base64.urlsafe_b64decode(padded.encode())
                if decoded_input and BASE64ISH_RE.fullmatch(decoded_input.decode("utf-8", "ignore").strip()):
                    encoded_candidates.append({"value": decoded_input.decode("utf-8", "ignore").strip(), "source": recipe["history"], "candidate_source": "cyberchef_input_parameter"})
            except Exception:
                pass
    deduped_candidates = list({row["value"]: row for row in encoded_candidates}.values())[:200]
    output: list[dict[str, Any]] = []
    seen_rows = set()
    # Newest recipes usually represent the final encoding chain; try them first.
    for recipe in sorted(recipes, key=lambda item: str(item["history"].get("timestamp") or ""), reverse=True)[:100]:
        operations = split_cyberchef_operations(recipe["recipe"])
        best = None
        for candidate in deduped_candidates:
            encoded_text = candidate["value"]
            raw = encoded_text.encode("utf-8", "replace")
            decoded, inverse_names = inverse_cyberchef_recipe(recipe["recipe"], raw)
            if decoded is None:
                continue
            try:
                decoded_text = decoded.decode("utf-8")
            except UnicodeDecodeError:
                continue
            flag_match = GENERIC_FLAG_RE.search(decoded_text)
            printable = sum(32 <= byte < 127 or byte in (9, 10, 13) for byte in decoded) / max(1, len(decoded))
            if flag_match and printable >= 0.85:
                best = {"candidate": candidate, "decoded_text": decoded_text, "flag": flag_match.group(0), "inverse_names": inverse_names, "printable_ratio": round(printable, 3)}
                break
        key_material_present = any(name.lower() == "xor" for name, _args in operations)
        row_key = (recipe["url"], best["flag"] if best else "")
        if row_key in seen_rows:
            continue
        seen_rows.add(row_key)
        source = best["candidate"]["source"] if best else {}
        output.append({
            "record_type": "browser_transform_decoding" if best else "browser_recipe_correlation",
            "browser": recipe["history"].get("browser", ""),
            "timestamp": recipe["history"].get("timestamp", ""),
            "recipe_url": recipe["url"],
            "recipe": recipe["recipe"],
            "operations": [name for name, _args in operations],
            "key_material_present": key_material_present,
            "encoded_input": (best or {}).get("candidate", {}).get("value", ""),
            "encoded_input_sha256": hashlib.sha256((best or {}).get("candidate", {}).get("value", "").encode()).hexdigest() if best else "",
            "candidate_source": (best or {}).get("candidate", {}).get("candidate_source", ""),
            "decoded_value": (best or {}).get("decoded_text", "")[:2000],
            "answer_candidate": (best or {}).get("flag", ""),
            "transform": "/".join(["cyberchef-reverse"] + (best or {}).get("inverse_names", [])) if best else "cyberchef-recipe-correlation-only",
            "source_file": recipe["history"].get("source_file", ""),
            "form_source_file": source.get("source_file", "") if isinstance(source, dict) else "",
            "manual_next_step": "Exact decoded text validated against a flag-shaped token. Reproduce manually by opening recipe_url, pasting encoded_input, and applying the reverse operation order." if best else "CyberChef recipe URL correlated with browser form history, but no validated plaintext was recovered. Export recipe_url and plausible form values, then manually apply the reverse recipe; key material remains in the recipe URL rather than being copied into this row.",
        })
    return output



DCSYNC_GUIDS = {
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Get-Changes",
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Get-Changes-All",
    "1131f6ac-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Get-Changes-In-Filtered-Set",
}


def parse_evtx_timestamp(value: Any) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    text = text.replace(" UTC", "").replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def evtx_data(row: dict[str, Any], *names: str) -> str:
    for name in names:
        value = row.get("data_" + name)
        if value not in (None, "", "-"):
            return str(value).strip()
    return ""


def analyze_windows_security_attack_correlation(evtx_path: Path) -> list[dict[str, Any]]:
    """Turn Security.evtx rows into answer-oriented AD attack evidence."""
    rows = list(read_jsonl_values(evtx_path))
    output: list[dict[str, Any]] = []
    account_actions = {
        4720: ("windows_account_creation", "high", "user account created"),
        4722: ("windows_account_enabled", "medium", "user account enabled"),
        4723: ("windows_account_password_change_attempt", "medium", "account password change attempt"),
        4724: ("windows_account_password_reset", "high", "account password reset"),
        4725: ("windows_account_disabled", "medium", "user account disabled"),
        4726: ("windows_account_deleted", "high", "user account deleted"),
        4738: ("windows_account_changed", "low", "user account changed"),
    }
    group_event_actions = {
        4727: "global security group created",
        4728: "member added to global security group",
        4732: "member added to local security group",
        4756: "member added to universal security group",
    }
    for row in rows:
        try:
            event_id = int(row.get("event_id") or 0)
        except (TypeError, ValueError):
            continue
        actor_user = evtx_data(row, "SubjectUserName")
        actor_domain = evtx_data(row, "SubjectDomainName")
        actor = f"{actor_domain}\\{actor_user}".strip("\\")
        if event_id in account_actions:
            kind, severity, action = account_actions[event_id]
            target_user = evtx_data(row, "TargetUserName", "SamAccountName")
            target_domain = evtx_data(row, "TargetDomainName")
            answer_candidate = ""
            if event_id == 4720 and actor_user and actor_domain:
                answer_candidate = f"{actor_domain.lower()}\\{actor_user.lower()}_{event_id}"
            output.append({"kind": kind, "severity": severity, "timestamp": row.get("timestamp", ""), "event_id": event_id, "event_record_id": row.get("event_record_id"), "computer": row.get("computer", ""), "action": action, "actor_user": actor_user, "actor_domain": actor_domain, "actor_principal": actor, "target_user": target_user, "target_domain": target_domain, "target_principal": f"{target_domain}\\{target_user}".strip("\\"), "target_sid": evtx_data(row, "TargetSid"), "answer_candidate": answer_candidate, "source_file": row.get("source_file", ""), "manual_next_step": "Direct Security.evtx account-lifecycle evidence. The answer candidate is normalized to lowercase domain\\account_eventid because competitions use that format; verify exact separators/case before submission."})
        if event_id in group_event_actions:
            target_group = evtx_data(row, "TargetUserName")
            member_dn = evtx_data(row, "MemberName")
            member_name = member_dn[3:].split(",", 1)[0] if member_dn.upper().startswith("CN=") else ""
            high_value_group = target_group.lower() in {"administrators", "domain admins", "enterprise admins", "schema admins", "remote desktop users", "dnsadmins"}
            output.append({"kind": "windows_privilege_group_change", "severity": "critical" if high_value_group else "high", "timestamp": row.get("timestamp", ""), "event_id": event_id, "event_record_id": row.get("event_record_id"), "computer": row.get("computer", ""), "action": group_event_actions[event_id], "actor_user": actor_user, "actor_domain": actor_domain, "actor_principal": actor, "member_name": member_name, "member_dn": member_dn, "member_sid": evtx_data(row, "MemberSid"), "target_group": target_group, "target_domain": evtx_data(row, "TargetDomainName"), "high_value_group": high_value_group, "source_file": row.get("source_file", ""), "manual_next_step": "Group-change evidence preserves actor, member DN/SID and target group. Anonymous/machine actors can be execution-context artifacts; correlate surrounding logon/privilege events before attribution."})

    dcsync_groups: dict[tuple[str, str, str], dict[str, Any]] = {}
    for row in rows:
        try:
            if int(row.get("event_id") or 0) != 4662:
                continue
        except (TypeError, ValueError):
            continue
        text = json.dumps({key: value for key, value in row.items() if key.startswith("data_")}, ensure_ascii=False).lower()
        rights = [name for guid, name in DCSYNC_GUIDS.items() if guid in text]
        if not rights:
            continue
        subject = evtx_data(row, "SubjectUserName")
        domain = evtx_data(row, "SubjectDomainName")
        logon_id = evtx_data(row, "SubjectLogonId")
        key = (domain.lower(), subject.lower(), logon_id.lower())
        group = dcsync_groups.setdefault(key, {"rows": [], "rights": set()})
        group["rows"].append(row)
        group["rights"].update(rights)

    logon_rows = []
    for row in rows:
        try:
            if int(row.get("event_id") or 0) == 4624:
                logon_rows.append(row)
        except (TypeError, ValueError):
            pass
    for (domain_key, user_key, logon_key), group in sorted(dcsync_groups.items()):
        events = sorted(group["rows"], key=lambda item: str(item.get("timestamp") or ""))
        first = events[0]
        subject = evtx_data(first, "SubjectUserName")
        domain = evtx_data(first, "SubjectDomainName")
        logon_id = evtx_data(first, "SubjectLogonId")
        matching_logons = [row for row in logon_rows if str(row.get("data_TargetUserName") or "").lower() == user_key and str(row.get("data_TargetLogonId") or "").lower() == logon_key]
        if not matching_logons:
            matching_logons = [row for row in logon_rows if str(row.get("data_TargetUserName") or "").lower() == user_key and str(row.get("timestamp") or "") <= str(first.get("timestamp") or "")]
        matching_logons.sort(key=lambda item: str(item.get("timestamp") or ""))
        attack_logon = matching_logons[-1] if matching_logons else {}
        attacker_ip = evtx_data(attack_logon, "IpAddress", "SourceAddress") if attack_logon else ""
        # The exact DCSync session is useful, but competition questions often
        # define attack start as the first use of that same source IP/account
        # before replication rather than only the final replicated logon.
        first_replication_stamp = parse_evtx_timestamp(first.get("timestamp"))
        if attacker_ip and first_replication_stamp:
            earlier_same_ip = [row for row in logon_rows if str(row.get("data_TargetUserName") or "").lower() == user_key and evtx_data(row, "IpAddress", "SourceAddress") == attacker_ip and (parse_evtx_timestamp(row.get("timestamp")) or first_replication_stamp) <= first_replication_stamp]
            if earlier_same_ip:
                attack_logon = sorted(earlier_same_ip, key=lambda item: str(item.get("timestamp") or ""))[0]
        attack_time = parse_evtx_timestamp(attack_logon.get("timestamp")) or parse_evtx_timestamp(first.get("timestamp"))
        prior_legitimate = []
        if attack_time:
            for row in logon_rows:
                if str(row.get("data_TargetUserName") or "").lower() != user_key:
                    continue
                stamp = parse_evtx_timestamp(row.get("timestamp"))
                ip = evtx_data(row, "IpAddress", "SourceAddress")
                if stamp and stamp < attack_time and ip and ip != attacker_ip:
                    prior_legitimate.append(row)
        prior_legitimate.sort(key=lambda item: str(item.get("timestamp") or ""))
        last_legit = prior_legitimate[-1] if prior_legitimate else {}
        attack_start_text = attack_time.strftime("%d/%m/%Y-%H:%M:%S") if attack_time else ""
        machine_account = subject.endswith("$")
        replication_count = len(events)
        severity = "critical" if (not machine_account or replication_count >= 10) else "medium"
        output.append({"kind": "windows_dcsync_attack_correlation", "severity": severity, "timestamp": first.get("timestamp", ""), "event_id": 4662, "event_record_id_start": first.get("event_record_id"), "event_record_id_end": events[-1].get("event_record_id"), "computer": first.get("computer", ""), "subject_user": subject, "subject_domain": domain, "subject_principal": f"{domain}\\{subject}".strip("\\"), "subject_logon_id": logon_id, "replication_event_count": replication_count, "replication_rights": sorted(group["rights"]), "first_replication_time": first.get("timestamp", ""), "last_replication_time": events[-1].get("timestamp", ""), "matched_logon_event_record_id": attack_logon.get("event_record_id", ""), "attack_start_time": attack_logon.get("timestamp", first.get("timestamp", "")), "attack_start_competition_format": attack_start_text, "attacker_ip": attacker_ip, "attacker_ip_port": evtx_data(attack_logon, "IpPort") if attack_logon else "", "attacker_workstation": evtx_data(attack_logon, "WorkstationName") if attack_logon else "", "logon_type": str(attack_logon.get("data_LogonType") or "") if attack_logon else "", "last_legitimate_ip_before_attack": evtx_data(last_legit, "IpAddress", "SourceAddress") if last_legit else "", "last_legitimate_logon_time": last_legit.get("timestamp", "") if last_legit else "", "last_legitimate_workstation": evtx_data(last_legit, "WorkstationName") if last_legit else "", "sam_account_name_lowercase": subject.lower(), "answer_candidate": f"dcsync:{domain.lower()}\\{subject.lower()}@{attacker_ip}" if attacker_ip else f"dcsync:{domain.lower()}\\{subject.lower()}", "source_file": first.get("source_file", ""), "manual_next_step": "DCSync burst grouped from event 4662 replication GUIDs and correlated to 4624 by TargetLogonId when possible. Timezone and the meaning of legitimate IP are question-specific: loopback, host-only gateway and missing prior network logons are not guessed. Use the emitted components rather than blindly concatenating a flag."})
    # Password-spray correlation across NTLM (4625) and Kerberos pre-auth
    # failures (4771). The key indicator is many distinct target users from
    # one source, not merely many failures for one user.
    failures_by_ip: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        try:
            event_id = int(row.get("event_id") or 0)
        except (TypeError, ValueError):
            continue
        if event_id not in {4625, 4771}:
            continue
        ip = evtx_data(row, "IpAddress", "SourceAddress")
        user = evtx_data(row, "TargetUserName")
        if not ip or not user or user.upper() in {"ANONYMOUS LOGON", "SYSTEM"}:
            continue
        item = dict(row)
        item["_auth_failure_protocol"] = "kerberos-preauth" if event_id == 4771 else "ntlm-logon"
        failures_by_ip.setdefault(ip, []).append(item)
    for ip, failures in sorted(failures_by_ip.items()):
        failures.sort(key=lambda item: str(item.get("timestamp") or ""))
        users = sorted({str(row.get("data_TargetUserName") or "") for row in failures if row.get("data_TargetUserName") not in (None, "", "-")})
        if len(users) < 5 or len(failures) < 5:
            continue
        first_failure = parse_evtx_timestamp(failures[0].get("timestamp"))
        success_rows = []
        for row in logon_rows:
            if evtx_data(row, "IpAddress", "SourceAddress") != ip:
                continue
            user = evtx_data(row, "TargetUserName")
            if not user or user.upper() in {"ANONYMOUS LOGON", "SYSTEM"} or user.endswith("$"):
                continue
            stamp = parse_evtx_timestamp(row.get("timestamp"))
            if first_failure and stamp and stamp < first_failure:
                continue
            success_rows.append(row)
        success_rows.sort(key=lambda item: str(item.get("timestamp") or ""))
        successful_users = sorted({evtx_data(row, "TargetUserName") for row in success_rows if evtx_data(row, "TargetUserName")})
        status_counts: dict[str, int] = {}
        protocol_counts: dict[str, int] = {}
        for row in failures:
            status = evtx_data(row, "Status", "FailureCode") or "unknown"
            status_counts[status] = status_counts.get(status, 0) + 1
            protocol = str(row.get("_auth_failure_protocol") or "unknown")
            protocol_counts[protocol] = protocol_counts.get(protocol, 0) + 1
        output.append({
            "kind": "windows_password_spray_correlation",
            "severity": "critical" if successful_users else "high",
            "timestamp": failures[0].get("timestamp", ""),
            "event_id": "4625/4771",
            "computer": failures[0].get("computer", ""),
            "source_ip": ip,
            "failure_count": len(failures),
            "targeted_user_count": len(users),
            "targeted_users": users[:120],
            "protocol_counts": protocol_counts,
            "status_counts": status_counts,
            "first_failure_time": failures[0].get("timestamp", ""),
            "last_failure_time": failures[-1].get("timestamp", ""),
            "successful_logon_count_after_spray": len(success_rows),
            "successful_users_after_spray": successful_users,
            "first_success_time": success_rows[0].get("timestamp", "") if success_rows else "",
            "answer_candidate": ip,
            "source_file": failures[0].get("source_file", ""),
            "manual_next_step": "Password-spray evidence groups many distinct target users from one source across NTLM 4625 and Kerberos 4771. Review whether the host is a jump box/terminal server before attribution, and use successful_users_after_spray as account-compromise leads rather than proof by themselves.",
        })

    # SMB share/named-pipe behavior grouped by account and source. This keeps
    # high-volume object access as one analyst row instead of thousands of raw
    # 5140/5145 events.
    share_groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in rows:
        try:
            if int(row.get("event_id") or 0) not in {5140, 5145}:
                continue
        except (TypeError, ValueError):
            continue
        user = evtx_data(row, "SubjectUserName")
        ip = evtx_data(row, "IpAddress", "SourceAddress")
        if not user or not ip:
            continue
        share_groups.setdefault((user.lower(), ip), []).append(row)
    suspicious_pipe_names = {"svcctl", "samr", "lsarpc", "winreg", "atsvc", "spoolss", "wkssvc", "srvsvc", "netdfs", "lsass"}
    for (user_key, ip), group_rows in sorted(share_groups.items()):
        if len(group_rows) < 3:
            continue
        group_rows.sort(key=lambda item: str(item.get("timestamp") or ""))
        first = group_rows[0]
        user = evtx_data(first, "SubjectUserName")
        pipe_counts: dict[str, int] = {}
        share_counts: dict[str, int] = {}
        object_counts: dict[str, int] = {}
        suspicious_hits: dict[str, int] = {}
        for row in group_rows:
            relative = evtx_data(row, "RelativeTargetName")
            share = evtx_data(row, "ShareName")
            if relative:
                object_counts[relative] = object_counts.get(relative, 0) + 1
                pipe_counts[relative] = pipe_counts.get(relative, 0) + 1
                if relative.lower() in suspicious_pipe_names:
                    suspicious_hits[relative.lower()] = suspicious_hits.get(relative.lower(), 0) + 1
            if share:
                share_counts[share] = share_counts.get(share, 0) + 1
        top_objects = sorted(object_counts.items(), key=lambda item: item[1], reverse=True)[:30]
        high_volume = len(group_rows) >= 100
        remote_control_pipe = bool(suspicious_hits)
        machine_account = user.endswith("$")
        policy_accesses = sum(count for name, count in object_counts.items() if "\\policies\\" in name.lower() or name.lower().endswith("gpt.ini") or name.lower().endswith("registry.pol"))
        routine_group_policy_noise = machine_account and object_counts and policy_accesses / max(1, sum(object_counts.values())) >= 0.75 and not remote_control_pipe
        severity = "medium" if routine_group_policy_noise else "critical" if high_volume or sum(suspicious_hits.values()) >= 3 else "high" if remote_control_pipe else "medium"
        output.append({
            "kind": "windows_smb_share_access_correlation",
            "severity": severity,
            "timestamp": first.get("timestamp", ""),
            "event_id": "5140/5145",
            "computer": first.get("computer", ""),
            "subject_user": user,
            "subject_domain": evtx_data(first, "SubjectDomainName"),
            "source_ip": ip,
            "share_access_event_count": len(group_rows),
            "share_names": sorted(share_counts.items(), key=lambda item: item[1], reverse=True)[:30],
            "top_relative_targets": top_objects,
            "remote_control_pipe_counts": suspicious_hits,
            "first_access_time": first.get("timestamp", ""),
            "last_access_time": group_rows[-1].get("timestamp", ""),
            "high_volume_file_access": high_volume,
            "routine_group_policy_noise": routine_group_policy_noise,
            "answer_candidate": f"{user}@{ip}",
            "source_file": first.get("source_file", ""),
            "manual_next_step": "SMB share rows aggregate 5140/5145 by account+source. Named pipes such as svcctl/samr/lsarpc are remote administration leads, while high-volume file objects may indicate staging or exfiltration. Confirm whether the source is an administrative jump host before attribution.",
        })

    output.sort(key=lambda row: str(row.get("timestamp") or ""))
    return output


def write_windows_attack_correlation_handoff(output_dir: Path, rows: list[dict[str, Any]]) -> str:
    if not rows:
        return ""
    md = output_dir / "windows_attack_correlation_analyst_handoff.md"
    js = output_dir / "windows_attack_correlation_analyst_handoff.json"
    lines = ["# Windows Security Attack Correlation Handoff", "", "Raw Security.evtx rows remain authoritative. These correlations are intermediate evidence, not blind flag submissions.", ""]
    for row in rows:
        lines.append(f"## {row.get('kind', 'row')} — {row.get('timestamp', '')}")
        for key in ("severity", "event_id", "event_record_id", "actor_principal", "target_principal", "target_group", "member_name", "subject_principal", "replication_event_count", "replication_rights", "attacker_ip", "attack_start_competition_format", "last_legitimate_ip_before_attack", "answer_candidate", "source_ip", "targeted_user_count", "successful_users_after_spray", "share_access_event_count", "remote_control_pipe_counts", "high_volume_file_access", "event_record_id_start", "event_record_id_end", "source_file"):
            value = row.get(key)
            if value not in (None, "", []):
                lines.append(f"- `{key}`: `{value}`")
        lines.append(f"- manual next step: {row.get('manual_next_step', '')}")
        lines.append("")
    md.write_text("\n".join(lines), encoding="utf-8")
    js.write_text(json.dumps({"rows": rows, "manual_next_step": "Correlate account lifecycle, group privilege changes and DCSync bursts with raw EVTX event record IDs before attribution or answer submission."}, ensure_ascii=False, indent=2), encoding="utf-8")
    return str(md)


def extract_rdp_event_rows(evtx_jsonl: Path, max_rows: int = 20000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not evtx_jsonl.exists():
        return rows
    def field(row: dict[str, Any], names: list[str]) -> str:
        lowered = {str(key).lower(): value for key, value in row.items()}
        for name in names:
            for key, value in lowered.items():
                if key == name or key.endswith("_" + name) or key.endswith("data_" + name):
                    return str(value)
        return ""
    try:
        handle = evtx_jsonl.open(encoding="utf-8")
    except OSError:
        return rows
    with handle:
        for line in handle:
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            channel = str(row.get("channel") or "")
            provider = str(row.get("provider") or "")
            event_id = str(row.get("event_id") or "")
            logon_type = field(row, ["logontype"])
            ip = field(row, ["ipaddress", "ipaddressornull", "clientaddress", "sourceaddress"])
            user = field(row, ["targetusername", "subjectusername", "username", "user", "param1"])
            terminal = "terminalservices" in (channel + provider).lower() or "remotedesktopservices" in (channel + provider).lower()
            is_rdp = (event_id == "4624" and logon_type in {"10", "7"}) or terminal
            if not is_rdp:
                continue
            rows.append({"record_type": "windows_rdp_event", "timestamp": row.get("timestamp", ""), "event_id": event_id, "event_record_id": row.get("event_record_id", ""), "event_kind": "remote_interactive_logon" if event_id == "4624" and logon_type == "10" else "terminal_services_event", "channel": channel, "provider": provider, "computer": row.get("computer", ""), "username": user, "source_ip": ip, "logon_type": logon_type, "source_file": row.get("source_file", ""), "raw_event_subset": {key: value for key, value in row.items() if any(token in str(key).lower() for token in ["ip", "user", "session", "logon", "client", "address"])}, "answer_candidate": ip, "manual_next_step": "RDP/Terminal Services event row. Validate exact source IP by correlating Security 4624 LogonType 10 with TerminalServices connection events at adjacent timestamps."})
            if len(rows) >= max_rows:
                break
    return rows



GPP_AES_KEY = bytes.fromhex("4e9906e8fcb66cc9faf49310620ffee8f496e806cc057990209b09a433b66c1b")


def decrypt_gpp_cpassword(encoded: str) -> str:
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        encrypted = base64.b64decode(encoded + "=" * (-len(encoded) % 4), validate=False)
        if not encrypted or len(encrypted) % 16:
            return ""
        decryptor = Cipher(algorithms.AES256(GPP_AES_KEY), modes.CBC(b"\x00" * 16)).decryptor()
        padded = decryptor.update(encrypted) + decryptor.finalize()
        padding = padded[-1]
        if 0 < padding <= 16 and padded.endswith(bytes([padding]) * padding):
            padded = padded[:-padding]
        plaintext = padded.decode("utf-16le", errors="strict").rstrip("\x00")
        return plaintext if plaintext and all(char.isprintable() or char in "\r\n\t" for char in plaintext) else ""
    except Exception:
        return ""


def scan_gpp_xml_files(root: Path, output_dir: Path, max_files: int = 500) -> tuple[list[dict[str, Any]], list[str]]:
    import xml.etree.ElementTree as ET
    rows: list[dict[str, Any]] = []
    controlled: list[dict[str, Any]] = []
    errors: list[str] = []
    candidates = [root] if root.is_file() and root.suffix.lower() == ".xml" else sorted(root.rglob("*.xml"))[:max_files] if root.is_dir() else []
    flag_re = re.compile(r"[A-Za-z0-9_]{2,32}\{[A-Za-z0-9_!@#$%^&*+=:;,.?/\\|-]{4,160}\}")
    for path in candidates:
        try:
            if path.stat().st_size > 8 * 1024 * 1024:
                continue
            tree = ET.parse(path)
        except Exception as exc:
            if b"cpassword" in path.read_bytes()[:4096].lower():
                errors.append(f"{path}: {exc}"[:300])
            continue
        for element in tree.iter():
            encoded = str(element.attrib.get("cpassword") or "")
            if not encoded:
                continue
            plaintext = decrypt_gpp_cpassword(encoded)
            if not plaintext:
                continue
            attrs = {str(key): str(value)[:500] for key, value in element.attrib.items() if key.lower() != "cpassword"}
            username = attrs.get("userName") or attrs.get("username") or attrs.get("newName") or attrs.get("name") or ""
            flags = sorted(set(flag_re.findall(plaintext)))
            row = {
                "record_type": "gpp_cpassword",
                "source_file": str(path),
                "xml_tag": element.tag.rsplit("}", 1)[-1],
                "username": username,
                "attributes": attrs,
                "cpassword_sha256": hashlib.sha256(encoded.encode()).hexdigest(),
                "plaintext_length": len(plaintext),
                "plaintext_sha256": hashlib.sha256(plaintext.encode("utf-16-le")).hexdigest(),
                "plaintext_masked": plaintext[:2] + "…" + plaintext[-2:] if len(plaintext) > 4 else "…",
                "flag_candidates": flags,
                "controlled_plaintext_path": str(output_dir / "gpp_cpasswords_controlled_plaintext.json"),
                "manual_next_step": "Microsoft GPP cpassword uses the published static AES-256-CBC key and zero IV, so decryption is deterministic. Plaintext is kept only in the chmod-600 controlled export; validate account enabled/status and surrounding GPO XML before use.",
            }
            rows.append(row)
            controlled.append({"source_file": str(path), "username": username, "plaintext": plaintext, "attributes": attrs, "cpassword_sha256": row["cpassword_sha256"]})
    if controlled:
        controlled_path = output_dir / "gpp_cpasswords_controlled_plaintext.json"
        controlled_path.write_text(json.dumps(controlled, ensure_ascii=False, indent=2), encoding="utf-8")
        controlled_path.chmod(0o600)
    return rows, errors

SYSMON_EVENT_NAMES = {
    1: "process_creation", 2: "file_creation_time_changed", 3: "network_connection", 4: "service_state_change", 5: "process_terminated", 6: "driver_loaded", 7: "image_loaded", 8: "create_remote_thread", 9: "raw_access_read", 10: "process_access", 11: "file_create", 12: "registry_object_create_delete", 13: "registry_value_set", 14: "registry_object_rename", 15: "file_create_stream_hash", 16: "sysmon_config_change", 17: "pipe_created", 18: "pipe_connected", 19: "wmi_filter_activity", 20: "wmi_consumer_activity", 21: "wmi_consumer_filter_binding", 22: "dns_query", 23: "file_delete", 24: "clipboard_change", 25: "process_tampering", 26: "file_delete_logged", 27: "file_block_executable", 28: "file_block_shredding", 29: "file_executable_detected",
}


def extract_sysmon_analysis_rows(evtx_jsonl: Path, max_rows: int = 50000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not evtx_jsonl.exists():
        return rows
    suspicious_parent_child = {
        ("winword.exe", "cmd.exe"), ("winword.exe", "powershell.exe"), ("excel.exe", "cmd.exe"), ("excel.exe", "powershell.exe"), ("powerpnt.exe", "powershell.exe"), ("outlook.exe", "powershell.exe"), ("mshta.exe", "powershell.exe"), ("explorer.exe", "powershell.exe"), ("iexplore.exe", "cmd.exe"), ("iexplore.exe", "powershell.exe"), ("chrome.exe", "cmd.exe"), ("chrome.exe", "powershell.exe"), ("msedge.exe", "cmd.exe"), ("msedge.exe", "powershell.exe"), ("firefox.exe", "cmd.exe"), ("firefox.exe", "powershell.exe"),
    }
    lolbin_names = {"powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe", "wmic.exe", "certutil.exe", "bitsadmin.exe", "installutil.exe", "msbuild.exe", "cscript.exe", "wscript.exe"}
    def field(row: dict[str, Any], *names: str) -> str:
        lowered = {str(key).lower().replace(" ", "").replace("_", ""): value for key, value in row.items()}
        for name in names:
            key = name.lower().replace(" ", "").replace("_", "")
            value = lowered.get(key)
            if value not in (None, ""):
                return str(value)
            for actual_key, actual_value in lowered.items():
                if actual_key.endswith(key) and actual_value not in (None, ""):
                    return str(actual_value)
        return ""
    try:
        handle = evtx_jsonl.open(encoding="utf-8", errors="replace")
    except OSError:
        return rows
    with handle:
        for line in handle:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            provider_channel = (str(event.get("provider") or "") + " " + str(event.get("channel") or "")).lower()
            if "sysmon" not in provider_channel:
                continue
            try:
                event_id = int(str(event.get("event_id") or "0"))
            except ValueError:
                continue
            kind = SYSMON_EVENT_NAMES.get(event_id, f"sysmon_event_{event_id}")
            image = field(event, "Image", "ProcessImage")
            image_name = image.rsplit("\\", 1)[-1].lower()
            parent = field(event, "ParentImage", "ParentProcessImage")
            parent_name = parent.rsplit("\\", 1)[-1].lower()
            command = field(event, "CommandLine", "Command")
            parent_command = field(event, "ParentCommandLine")
            target = field(event, "TargetFilename", "TargetObject", "DestinationHostname", "DestinationIp", "QueryName", "ImageLoaded", "PipeName")
            user = field(event, "User", "AccountName")
            hashes = field(event, "Hashes")
            signature = field(event, "Signature")
            signed = field(event, "Signed")
            combined = (command + " " + parent_command + " " + target).lower()
            reasons: list[str] = []
            severity = "info"
            if (parent_name, image_name) in suspicious_parent_child:
                reasons.append("office_or_browser_parent_spawning_script_shell")
                severity = "critical"
            if image_name in lolbin_names and any(token in combined for token in ("-enc", "-ec ", "frombase64string", "downloadstring", "invoke-expression", "iex ", "hidden", "bypass", "amsi", "reflection", "http://", "https://")):
                reasons.append("lolbin_script_or_download_cradle")
                severity = "critical" if any(token in combined for token in ("downloadstring", "frombase64string", "invoke-expression", "-enc")) else "high"
            if event_id in {8, 10, 25}:
                reasons.append("process_injection_or_tampering_primitive")
                severity = "high"
            if event_id in {19, 20, 21}:
                reasons.append("wmi_persistence_primitive")
                severity = "critical"
            if event_id in {12, 13, 14} and any(token in target.lower() for token in ("\\run\\", "runonce", "image file execution options", "winlogon", "services\\")):
                reasons.append("registry_persistence_location")
                severity = "high"
            if event_id in {11, 15, 23, 26, 27, 28, 29} and any(token in target.lower() for token in ("\\temp\\", "\\appdata\\", "\\programdata\\", "\\users\\public\\")):
                reasons.append("user_writable_file_operation")
                if severity == "info":
                    severity = "medium"
            if signed.lower() in {"false", "0"} and any(token in image.lower() for token in ("\\temp\\", "\\appdata\\", "\\programdata\\")):
                reasons.append("unsigned_user_writable_binary")
                if severity in {"info", "medium"}:
                    severity = "high"
            rows.append({
                "record_type": "sysmon_semantic_event",
                "kind": kind,
                "severity": severity,
                "timestamp": event.get("timestamp", ""),
                "event_id": event_id,
                "event_record_id": event.get("event_record_id", ""),
                "computer": event.get("computer", ""),
                "user": user,
                "image": image,
                "image_name": image_name,
                "command_line": command[:2000],
                "parent_image": parent,
                "parent_command_line": parent_command[:1000],
                "target": target[:2000],
                "hashes": hashes,
                "signature": signature,
                "signed": signed,
                "analysis_reasons": reasons,
                "answer_candidate": target or image or command[:200],
                "source_file": event.get("source_file", ""),
                "manual_next_step": "Sysmon event normalized with behavior hints. Validate full EventData in the original EVTX row, correlate ProcessGuid/LogonId/network and file events, and treat heuristic reasons as leads rather than proof of maliciousness.",
            })
            if len(rows) >= max_rows:
                break
    return rows

IIS_STANDARD_MODULES = {
    "uricachemodule", "filecachemodule", "tokencachemodule", "httpcachemodule", "staticcompressionmodule", "defaultdocumentmodule", "directorylistingmodule", "protocolsupportmodule", "staticfilemodule", "anonymousauthenticationmodule", "requestfilteringmodule", "customerrormodule", "httploggingmodule", "isapimodule", "isapifiltermodule", "managedenginev4.0_32bit", "managedenginev4.0_64bit", "configurationvalidationmodule", "cgimodule", "fastcgimodule", "urlroutingmodule-4.0", "scriptmodule-4.0", "outputcache", "session", "windowsauthentication", "formsauthentication", "defaultauthentication", "rolemanager", "urlauthorization", "fileauthorization", "anonymousidentification", "profile", "urlmappingsmodule",
}


def scan_iis_forensics(root: Path, output_dir: Path, max_log_rows: int = 50000) -> list[dict[str, Any]]:
    import xml.etree.ElementTree as ET
    rows: list[dict[str, Any]] = []
    candidates = [root] if root.is_file() else sorted(root.rglob("applicationHost.config")) + sorted(root.rglob("web.config")) if root.is_dir() else []
    for config_path in candidates[:100]:
        try:
            if config_path.stat().st_size > 20 * 1024 * 1024:
                continue
            tree = ET.parse(config_path)
        except Exception:
            continue
        root_element = tree.getroot()
        config_name = config_path.name.lower()
        for element in root_element.iter():
            tag = element.tag.rsplit("}", 1)[-1].lower()
            if tag == "add" and element.attrib.get("name") and (element.attrib.get("image") or element.attrib.get("type") or config_name == "applicationhost.config"):
                name = str(element.attrib.get("name") or "")
                image = str(element.attrib.get("image") or "")
                type_name = str(element.attrib.get("type") or "")
                normalized_name = name.lower()
                trusted_name = normalized_name in IIS_STANDARD_MODULES or normalized_name.startswith(("managedengine", "urlroutingmodule", "scriptmodule"))
                trusted_path = not image or any(token in image.lower() for token in ("%windir%\\system32\\inetsrv\\", "%windir%\\microsoft.net\\", "c:\\windows\\system32\\inetsrv\\", "c:\\windows\\microsoft.net\\"))
                suspicious = bool(image and (not trusted_name or not trusted_path)) or bool(type_name and any(token in type_name.lower() for token in ("evil", "backdoor", "shell")))
                if suspicious or config_name == "applicationhost.config":
                    rows.append({
                        "record_type": "iis_module",
                        "severity": "critical" if suspicious and not trusted_name else "high" if suspicious else "info",
                        "source_file": str(config_path),
                        "module_name": name,
                        "image_path": image,
                        "managed_type": type_name,
                        "precondition": element.attrib.get("preCondition", ""),
                        "lock_item": element.attrib.get("lockItem", ""),
                        "trusted_standard_name": trusted_name,
                        "trusted_standard_path": trusted_path,
                        "answer_candidate": image or name,
                        "manual_next_step": "IIS module registration extracted from configuration. Nonstandard module names or modules outside inetsrv/Microsoft.NET are high-value persistence leads; hash and reverse the referenced DLL manually before declaring it malicious.",
                    })
            elif tag == "site":
                rows.append({
                    "record_type": "iis_site",
                    "severity": "info",
                    "source_file": str(config_path),
                    "site_name": element.attrib.get("name", ""),
                    "site_id": element.attrib.get("id", ""),
                    "server_auto_start": element.attrib.get("serverAutoStart", ""),
                    "manual_next_step": "IIS site entry. Correlate child application/virtualDirectory physicalPath and binding protocol/port with access logs and wwwroot content.",
                })
            elif tag in {"virtualdirectory", "application"} and element.attrib.get("physicalPath"):
                rows.append({
                    "record_type": "iis_content_root",
                    "severity": "info",
                    "source_file": str(config_path),
                    "config_tag": tag,
                    "path": element.attrib.get("path", ""),
                    "physical_path": element.attrib.get("physicalPath", ""),
                    "manual_next_step": "IIS physical content root. Scan this tree for web shells, recent writes and unexpected script extensions.",
                })
    shell_tokens = ("wscript.shell", "processstartinfo", "cmd.exe", "powershell", "eval(", "execute(", "createobject", "response.binarywrite", "password", "shell")
    script_exts = {".asp", ".aspx", ".ashx", ".asmx", ".cshtml", ".php", ".jsp", ".jspx", ".dll.config"}
    scan_roots = [root] if root.is_dir() else []
    for scan_root in scan_roots:
        count = 0
        for path in scan_root.rglob("*"):
            if count >= 500 or not path.is_file() or path.suffix.lower() not in script_exts or path.stat().st_size > 2 * 1024 * 1024:
                continue
            lowered_path = str(path).lower().replace("\\", "/")
            if not any(token in lowered_path for token in ("inetpub", "wwwroot", "web", "site")):
                continue
            count += 1
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            hits = [token for token in shell_tokens if token in text.lower()]
            if hits:
                rows.append({
                    "record_type": "iis_webshell_content_lead",
                    "severity": "high" if len(hits) >= 2 else "medium",
                    "source_file": str(path),
                    "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                    "size_bytes": path.stat().st_size,
                    "token_hits": hits,
                    "content_preview": re.sub(r"\s+", " ", text[:1000]),
                    "answer_candidate": path.name,
                    "manual_next_step": "Script content contains shell/code-execution primitives. Review the full source file manually; static token hits are leads, not proof of a webshell.",
                })
    # W3C IIS access logs: parse #Fields and retain attack/suspicious rows plus per-IP summaries.
    log_files = []
    if root.is_dir():
        log_files = sorted(root.rglob("u_ex*.log")) + [path for path in sorted(root.rglob("*.log")) if "inetpub" in str(path).lower().replace("\\", "/")][:200]
    elif root.is_file() and root.suffix.lower() == ".log":
        log_files = [root]
    deduped_logs = []
    seen_logs = set()
    for log_path in log_files:
        key = str(log_path)
        if key not in seen_logs:
            seen_logs.add(key)
            deduped_logs.append(log_path)
    for log_path in deduped_logs[:100]:
        fields: list[str] = []
        parsed_rows: list[dict[str, str]] = []
        try:
            lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            if line.startswith("#Fields:"):
                fields = line.split(":", 1)[1].strip().split()
            elif line.strip() and not line.startswith("#") and fields:
                values = line.split()
                if len(values) >= len(fields):
                    parsed_rows.append(dict(zip(fields, values)))
                if len(parsed_rows) >= max_log_rows:
                    break
        by_ip: dict[str, dict[str, Any]] = defaultdict(lambda: {"count": 0, "statuses": defaultdict(int), "uris": set(), "methods": set()})
        for item in parsed_rows:
            ip = item.get("c-ip", "")
            status = item.get("sc-status", "")
            uri = item.get("cs-uri-stem", "") + (("?" + item.get("cs-uri-query", "")) if item.get("cs-uri-query") not in {"", "-"} else "")
            method = item.get("cs-method", "")
            if ip:
                by_ip[ip]["count"] += 1
                by_ip[ip]["statuses"][status] += 1
                by_ip[ip]["uris"].add(uri[:300])
                by_ip[ip]["methods"].add(method)
            lowered = uri.lower()
            reasons = []
            if any(token in lowered for token in ("union select", "xp_cmdshell", "information_schema", "cmd.exe", "powershell", "../", "..\\", "eval(", "cmd=", "shell", "w3wp", "whoami")):
                reasons.append("attack_or_webshell_uri_token")
            if method in {"POST", "PUT"} and any(token in lowered for token in (".asp", ".aspx", ".ashx", ".asmx", "upload", "shell")):
                reasons.append("write_or_script_post")
            if status.startswith("5"):
                reasons.append("server_error_response")
            if reasons:
                rows.append({
                    "record_type": "iis_access_log_suspicious_request",
                    "severity": "high" if "attack_or_webshell_uri_token" in reasons else "medium",
                    "source_file": str(log_path),
                    "date": item.get("date", ""),
                    "time": item.get("time", ""),
                    "client_ip": ip,
                    "method": method,
                    "uri": uri[:2000],
                    "status": status,
                    "user_agent": item.get("cs(User-Agent)", ""),
                    "analysis_reasons": reasons,
                    "answer_candidate": uri[:500],
                    "manual_next_step": "Suspicious IIS W3C request. Pivot by client IP, adjacent timestamps, cs-bytes/sc-bytes and application content; access logs do not contain POST bodies, so pair them with disk/pcap evidence.",
                })
        for ip, stats in by_ip.items():
            if stats["count"] >= 20 or len(stats["uris"]) >= 10:
                rows.append({
                    "record_type": "iis_access_log_client_summary",
                    "severity": "medium" if len(stats["uris"]) >= 20 else "info",
                    "source_file": str(log_path),
                    "client_ip": ip,
                    "request_count": stats["count"],
                    "distinct_uri_count": len(stats["uris"]),
                    "status_counts": dict(stats["statuses"]),
                    "methods": sorted(stats["methods"]),
                    "sample_uris": sorted(stats["uris"])[:20],
                    "answer_candidate": ip,
                    "manual_next_step": "High-volume or broad-enumeration IIS client summary. Compare scan breadth, status transitions and timestamps before attributing attack versus legitimate monitoring.",
                })
    return rows

def extract_com_analysis_rows(registry_jsonl: Path, max_rows: int = 50000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not registry_jsonl.exists():
        return rows
    try:
        handle = registry_jsonl.open(encoding="utf-8", errors="replace")
    except OSError:
        return rows
    clsid_records: dict[str, dict[str, Any]] = {}
    with handle:
        for line in handle:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            key_path = str(event.get("key_path") or "")
            normalized = key_path.replace("/", "\\").lower()
            if "\\classes\\clsid\\" not in normalized and "\\software\\classes\\clsid\\" not in normalized and "\\wow6432node\\clsid\\" not in normalized:
                continue
            match = re.search(r"\{[0-9a-fA-F-]{36}\}", key_path)
            clsid = match.group(0).upper() if match else ""
            values = event.get("values") if isinstance(event.get("values"), list) else []
            flattened = {str(item.get("name") or "(default)").lower(): str(item.get("value") or "") for item in values if isinstance(item, dict)}
            default_value = flattened.get("(default)", "")
            record = clsid_records.setdefault(key_path.lower(), {
                "timestamp": event.get("timestamp", ""),
                "key_path": key_path,
                "clsid": clsid,
                "hive_type": event.get("hive_type", ""),
                "source_file": event.get("source_file", ""),
                "values": {},
            })
            record["values"].update(flattened)
            if default_value:
                record["values"]["(default)"] = default_value
    for record in clsid_records.values():
        if len(rows) >= max_rows:
            break
        key_lower = str(record["key_path"]).lower()
        values = record.get("values") or {}
        server_path = values.get("(default)", "") if any(token in key_lower for token in ("inprocserver32", "localserver32", "inprocserver", "localserver")) else ""
        if not server_path and ("scriptleturl" in key_lower or "scriptleturl" in values):
            server_path = values.get("scriptleturl", "") or values.get("(default)", "")
        reasons: list[str] = []
        severity = "info"
        per_user = any(token in str(record.get("source_file") or "").lower() for token in ("ntuser.dat", "usrclass.dat")) or record.get("hive_type") in {"user", "usrclass"}
        if per_user:
            reasons.append("per_user_com_registration_can_shadow_machine_registration")
        server_lower = server_path.lower()
        if any(token in server_lower for token in ("\\temp\\", "\\users\\public\\", "\\downloads\\", "\\recycler\\", "$recycle.bin")):
            reasons.append("server_binary_in_high_risk_user_writable_location")
            severity = "critical" if per_user else "high"
        elif any(token in server_lower for token in ("\\appdata\\", "\\programdata\\")):
            reasons.append("server_binary_in_user_or_machine_writable_application_location")
            severity = "medium"
        elif server_lower.startswith(("http://", "https://")):
            reasons.append("server_binary_in_remote_location")
            severity = "critical"
        if "scriptleturl" in key_lower or "scriptleturl" in values or server_path.lower().startswith(("http://", "https://", "scrobj")):
            reasons.append("scriptlet_or_remote_com_execution")
            severity = "critical"
        if server_path.lower().endswith((".dll", ".exe", ".ocx", ".scr")) and server_path:
            reasons.append("com_server_binary_path")
        if not reasons and server_path:
            reasons.append("com_registration_metadata")
        rows.append({
            "record_type": "windows_com_registration",
            "severity": severity,
            "timestamp": record.get("timestamp", ""),
            "clsid": record.get("clsid", ""),
            "key_path": record.get("key_path", ""),
            "hive_type": record.get("hive_type", ""),
            "source_file": record.get("source_file", ""),
            "server_path": server_path,
            "values": {key: value[:500] for key, value in values.items()},
            "analysis_reasons": reasons,
            "answer_candidate": server_path or record.get("key_path", ""),
            "manual_next_step": "COM registration normalized from registry hive. Compare HKCU versus HKLM registration precedence, inspect the server binary/hash/signature, and determine which process or service instantiated the CLSID before concluding hijacking.",
        })
    return rows

def write_dpapi_chromium_handoff(output_dir: Path) -> dict[str, Any]:
    dpapi_path = output_dir / "windows_dpapi.jsonl"
    credentials_path = output_dir / "browser_credentials.jsonl"
    cookies_path = output_dir / "browser_cookies.jsonl"
    if not dpapi_path.exists() and not credentials_path.exists():
        return {"generated": False}
    def read_rows(path: Path) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        if not path.exists():
            return rows
        try:
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
        except OSError:
            pass
        return rows
    masterkeys = [row for row in read_rows(dpapi_path) if row.get("record_type") == "dpapi_masterkey_file"]
    credential_rows = read_rows(credentials_path)
    os_crypt_rows = [row for row in credential_rows if row.get("credential_type") == "os_crypt_encrypted_master_key"]
    login_rows = [row for row in credential_rows if row.get("browser") == "chromium" and row.get("encrypted_base64") and row.get("credential_type") != "os_crypt_encrypted_master_key"]
    cookie_rows = [row for row in read_rows(cookies_path) if row.get("encrypted_base64")]
    if not (masterkeys or os_crypt_rows or login_rows or cookie_rows):
        return {"generated": False}
    guid_map: dict[str, dict[str, Any]] = {}
    for row in masterkeys:
        guid = str(row.get("masterkey_guid") or "").strip("{}").lower()
        if guid:
            guid_map.setdefault(guid, {"masterkey_files": [], "os_crypt_sources": []})["masterkey_files"].append(row.get("source_file", ""))
    for row in os_crypt_rows:
        guid = str(row.get("dpapi_masterkey_guid") or "").strip("{}").lower()
        if guid:
            guid_map.setdefault(guid, {"masterkey_files": [], "os_crypt_sources": []})["os_crypt_sources"].append(row.get("source_file", ""))
    login_sources = sorted({str(row.get("source_file") or "") for row in login_rows if row.get("source_file")})
    cookie_sources = sorted({str(row.get("source_file") or "") for row in cookie_rows if row.get("source_file")})
    local_states = sorted({str(row.get("source_file") or "") for row in os_crypt_rows if row.get("source_file")})
    controlled_dir = output_dir / "controlled_plaintext"
    examples = []
    if masterkeys and local_states and (login_sources or cookie_sources):
        masterkey = str(masterkeys[0].get("source_file") or "")
        local_state = local_states[0]
        database = (login_sources or cookie_sources)[0]
        examples.append(
            "printf '%s' '<windows-account-password-or-empty>' | <windows-artifacts-python> scripts/dpapi_decrypt.py "
            f"--masterkey {json.dumps(masterkey)} --password-stdin --local-state {json.dumps(local_state)} "
            f"--chromium-db {json.dumps(database)} --output-jsonl {json.dumps(str(controlled_dir / 'chromium_decrypted_controlled.jsonl'))}"
        )
    handoff = {
        "record_type": "dpapi_chromium_decryption_handoff",
        "generated": True,
        "masterkey_file_count": len(masterkeys),
        "os_crypt_key_count": len(os_crypt_rows),
        "encrypted_login_row_count": len(login_rows),
        "encrypted_cookie_row_count": len(cookie_rows),
        "masterkey_guid_correlation": guid_map,
        "local_state_files": local_states,
        "login_database_sources": login_sources,
        "cookie_database_sources": cookie_sources,
        "controlled_output_directory": str(controlled_dir),
        "example_commands": examples,
        "secret_handling": "Passwords/NT hashes must be supplied interactively or via stdin. Do not paste secrets into shell command lines, artifacts, reports or git. Plaintext Chromium output is controlled evidence, chmod 600, and must not be committed.",
        "manual_next_steps": [
            "Choose the Protect/<SID>/<GUID> masterkey whose GUID matches dpapi_masterkey_guid in the Local State row.",
            "Derive/decrypt the masterkey using the account password, NTLM hash, CredHist or domain backup key; absence of a password is a hard cryptographic boundary.",
            "Decrypt Local State os_crypt.encrypted_key, then batch-decrypt Login Data/Cookies only into controlled_plaintext.",
            "Validate AES-GCM authentication success; plaintext-looking strings without tag verification are not decrypted evidence.",
        ],
    }
    controlled_dir.mkdir(parents=True, exist_ok=True)
    try:
        controlled_dir.chmod(0o700)
    except OSError:
        pass
    handoff_json = output_dir / "windows_dpapi_chromium_handoff.json"
    handoff_md = output_dir / "windows_dpapi_chromium_handoff.md"
    handoff_json.write_text(json.dumps(handoff, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = [
        "# DPAPI → Chromium decryption handoff",
        "",
        f"- DPAPI masterkey files: {len(masterkeys)}",
        f"- Chromium os_crypt keys: {len(os_crypt_rows)}",
        f"- encrypted Chromium login rows: {len(login_rows)}",
        f"- encrypted Chromium cookie rows: {len(cookie_rows)}",
        "",
        "## GUID correlation",
    ]
    for guid, item in guid_map.items():
        lines.append(f"- `{guid}`: masterkey files={len(item.get('masterkey_files') or [])}, os_crypt sources={len(item.get('os_crypt_sources') or [])}")
    lines.extend(["", "## Sources", "### Local State"] + [f"- `{value}`" for value in local_states] + ["", "### Login Data"] + [f"- `{value}`" for value in login_sources] + ["", "### Cookies"] + [f"- `{value}`" for value in cookie_sources])
    lines.extend(["", "## Controlled continuation", ""])
    if examples:
        lines.extend("```bash\n" + "\n".join(examples) + "\n```" for _ in [0])
    else:
        lines.append("No complete masterkey+Local State+database triple was found in this scan; use the source rows above to assemble the chain manually.")
    lines.extend(["", "The example reads the Windows password from stdin, decrypts the DPAPI masterkey and Chromium os_crypt key, authenticates AES-GCM values, and writes plaintext only under controlled_plaintext. Never commit that directory."])
    handoff_md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return handoff

def extract_service_analysis_rows(registry_jsonl: Path, max_rows: int = 50000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not registry_jsonl.exists():
        return rows
    services: dict[tuple[str, str], dict[str, Any]] = {}
    try:
        handle = registry_jsonl.open(encoding="utf-8", errors="replace")
    except OSError:
        return rows
    with handle:
        for line in handle:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            key_path = str(event.get("key_path") or "")
            normalized = key_path.replace("/", "\\")
            match = re.search(r"\\ControlSet\d+\\Services\\([^\\]+)(\\.*)?$", normalized, re.I)
            if not match:
                # Some hives expose CurrentControlSet rather than ControlSetNNN.
                match = re.search(r"\\CurrentControlSet\\Services\\([^\\]+)(\\.*)?$", normalized, re.I)
            if not match:
                continue
            service_name = match.group(1)
            subkey = (match.group(2) or "").strip("\\").lower()
            service_key = (str(event.get("source_file") or ""), service_name.lower())
            record = services.setdefault(service_key, {
                "service_name": service_name,
                "source_file": event.get("source_file", ""),
                "hive_type": event.get("hive_type", ""),
                "timestamps": [],
                "values": {},
                "subkeys": set(),
            })
            if event.get("timestamp"):
                record["timestamps"].append(str(event.get("timestamp")))
            values = event.get("values") if isinstance(event.get("values"), list) else []
            flattened = {str(item.get("name") or "(default)").lower(): str(item.get("value") or "") for item in values if isinstance(item, dict)}
            if not subkey:
                record["values"].update(flattened)
            else:
                record["subkeys"].add(subkey)
                for name, value in flattened.items():
                    record["values"][subkey + "\\" + name] = value
    start_names = {"0": "boot", "1": "system", "2": "automatic", "3": "manual", "4": "disabled"}
    for record in services.values():
        if len(rows) >= max_rows:
            break
        values = record.get("values") or {}
        image_path = values.get("imagepath", "")
        service_dll = values.get("parameters\\servicedll", "") or values.get("parameters\\servicedllpath", "")
        display_name = values.get("displayname", "")
        description = values.get("description", "")
        start_raw = str(values.get("start", ""))
        service_type = str(values.get("type", ""))
        binary = service_dll or image_path
        binary_unquoted = binary.strip().strip('"')
        if binary_unquoted.lower().startswith(("\\systemroot\\system32\\", "%systemroot%\\system32\\")):
            pass
        lowered = (record["service_name"] + " " + display_name + " " + binary + " " + description).lower()
        binary_lower = binary_unquoted.lower()
        reasons: list[str] = []
        severity = "info"
        trusted_system_binary = any(token in binary_lower for token in ("\\windows\\system32\\", "\\windows\\syswow64\\", "%systemroot%\\system32\\", "\\systemroot%\\system32\\", "\\system32\\drivers\\", "system32\\drivers\\", "system32\\driverstore\\", "\\systemroot\\system32\\driverstore\\", "%systemroot%\\system32\\driverstore\\", "svchost.exe"))
        microsoft_impersonation = any(token in (record["service_name"] + " " + display_name).lower() for token in ("microsoft", "windows", "defender", "update", "security")) and not trusted_system_binary
        high_risk_location = any(token in binary_lower for token in ("\\temp\\", "\\users\\public\\", "\\downloads\\", "\\recycler\\", "$recycle.bin"))
        appdata_location = any(token in binary_lower for token in ("\\appdata\\", "\\programdata\\"))
        if microsoft_impersonation:
            reasons.append("microsoft_or_windows_impersonating_name_outside_trusted_system_path")
            severity = "medium"
        if high_risk_location:
            reasons.append("service_binary_in_high_risk_user_writable_location")
            severity = "critical"
        elif appdata_location:
            reasons.append("service_binary_in_user_or_machine_writable_application_location")
            severity = "high" if microsoft_impersonation else "medium"
        if any(token in binary_lower for token in ("powershell", "cmd.exe", "mshta", "rundll32", "regsvr32", "wscript", "cscript", "certutil", "bitsadmin")):
            reasons.append("service_uses_script_or_lolbin_command")
            if severity in {"info", "medium"}:
                severity = "high"
        if service_dll and service_dll.lower().endswith((".dll", ".exe")):
            reasons.append("service_dll_persistence")
            if severity == "info":
                severity = "medium"
        if start_raw in {"0", "1", "2"} and severity in {"info", "medium"} and reasons:
            reasons.append("boot_system_or_automatic_start")
        rows.append({
            "record_type": "windows_service_registry_analysis",
            "severity": severity,
            "service_name": record.get("service_name", ""),
            "display_name": display_name,
            "description": description[:500],
            "image_path": image_path,
            "service_dll": service_dll,
            "binary_path": binary,
            "start": start_raw,
            "start_meaning": start_names.get(start_raw, start_raw),
            "service_type": service_type,
            "registry_timestamps": sorted(set(record.get("timestamps") or []))[:10],
            "subkeys": sorted(record.get("subkeys") or []),
            "source_file": record.get("source_file", ""),
            "analysis_reasons": reasons,
            "answer_candidate": binary_unquoted or record.get("service_name", ""),
            "manual_next_step": "Service registration normalized from SYSTEM hive. Validate whether the binary exists, hash/signature, service type/share flags, failure actions and service control manager event 7045/7036/4697 before declaring persistence; registry presence alone does not prove execution.",
        })
    return rows

def scan_scheduled_task_files(root: Path, max_files: int = 1000) -> list[dict[str, Any]]:
    import xml.etree.ElementTree as ET
    rows: list[dict[str, Any]] = []
    candidates: list[Path] = []
    if root.is_file():
        candidates = [root]
    elif root.is_dir():
        for path in sorted(root.rglob("*")):
            if len(candidates) >= max_files:
                break
            if not path.is_file() or path.stat().st_size > 2 * 1024 * 1024 or path.stat().st_size == 0:
                continue
            lowered = str(path).lower().replace("\\", "/")
            # Microsoft task files are commonly extensionless under System32/Tasks.
            if "/system32/tasks" in lowered or path.suffix.lower() in {".xml", ".task"}:
                candidates.append(path)
    def texts(element: Any, local_name: str) -> list[str]:
        return [str(item.text or "").strip() for item in element.iter() if item.tag.rsplit("}", 1)[-1].lower() == local_name.lower() and str(item.text or "").strip()]

    def first_text(element: Any, local_name: str) -> str:
        values = texts(element, local_name)
        return values[0] if values else ""
    for path in candidates:
        try:
            head = path.read_bytes()[:4096]
            if b"<Task" not in head and b"<task" not in head and b"<\x00T\x00" not in head and not head.startswith((b"\xff\xfe", b"\xfe\xff")):
                continue
            tree = ET.parse(path)
            task = tree.getroot()
        except Exception:
            continue
        if task.tag.rsplit("}", 1)[-1].lower() != "task":
            continue
        actions: list[dict[str, str]] = []
        for action in task.iter():
            action_tag = action.tag.rsplit("}", 1)[-1].lower()
            if action_tag == "exec":
                command = first_text(action, "command")
                arguments = first_text(action, "arguments")
                working_dir = first_text(action, "workingdirectory")
                actions.append({"action_type": "exec", "command": command, "arguments": arguments, "working_directory": working_dir})
            elif action_tag == "comhandler":
                class_id = first_text(action, "classid")
                data_text = first_text(action, "data")
                actions.append({"action_type": "comhandler", "command": class_id, "arguments": data_text, "working_directory": ""})
        combined = " ".join((item.get("command", "") + " " + item.get("arguments", "")) for item in actions)
        lowered_combined = combined.lower()
        reasons: list[str] = []
        severity = "info"
        high_risk_location = any(token in lowered_combined for token in ("\\temp\\", "\\users\\public\\", "\\downloads\\", "\\recycler\\", "$recycle.bin"))
        appdata_location = any(token in lowered_combined for token in ("\\appdata\\", "\\programdata\\"))
        if high_risk_location:
            reasons.append("task_binary_or_script_in_high_risk_user_writable_location")
            severity = "critical"
        elif appdata_location:
            reasons.append("task_binary_or_script_in_user_or_machine_writable_application_location")
            severity = "medium"
        if any(token in lowered_combined for token in ("powershell", "pwsh")) and any(token in lowered_combined for token in ("-enc", "-ec ", "frombase64string", "downloadstring", "invoke-expression", "iex", "hidden", "bypass", "http://", "https://")):
            reasons.append("powershell_encoded_download_or_cradle")
            severity = "critical"
        elif any(token in lowered_combined for token in ("powershell", "cmd.exe", "mshta", "rundll32", "regsvr32", "wscript", "cscript", "certutil", "bitsadmin")):
            trusted_system_action = any(token in lowered_combined for token in ("%windir%\\system32\\", "%systemroot%\\system32\\", "c:\\windows\\system32\\")) and not any(token in lowered_combined for token in ("http://", "https://", "\\temp\\", "\\appdata\\", "\\users\\public\\", ".ps1", ".vbs", ".js"))
            if not trusted_system_action:
                reasons.append("script_or_lolbin_task_action")
                if severity == "info":
                    severity = "medium"
        if any(item.get("action_type") == "comhandler" for item in actions):
            reasons.append("com_handler_task_action")
        triggers = []
        for trigger_name in ("BootTrigger", "LogonTrigger", "TimeTrigger", "CalendarTrigger", "EventTrigger", "RegistrationTrigger", "SessionStateChangeTrigger"):
            if any(item.tag.rsplit("}", 1)[-1].lower() == trigger_name.lower() for item in task.iter()):
                triggers.append(trigger_name)
        if any(trigger in triggers for trigger in ("BootTrigger", "LogonTrigger")) and severity == "info":
            reasons.append("boot_or_logon_persistence_trigger")
        principals = texts(task, "userid") + texts(task, "logon type") + texts(task, "logontype")
        author = first_text(task, "author")
        description = first_text(task, "description")
        date = first_text(task, "date")
        uri = first_text(task, "uri")
        rows.append({
            "record_type": "windows_scheduled_task",
            "severity": severity,
            "source_file": str(path),
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "task_uri": uri,
            "author": author,
            "description": description[:1000],
            "registration_date": date,
            "principals": principals[:10],
            "triggers": triggers,
            "actions": actions,
            "analysis_reasons": reasons,
            "answer_candidate": combined[:1000] or uri,
            "manual_next_step": "Task XML parsed offline. Validate action binary/script existence, hash/signature, arguments, principal, trigger and Task Scheduler event IDs 106/140/141/200/201 before declaring malicious persistence.",
        })
    return rows

def extract_autostart_persistence_rows(registry_jsonl: Path, max_rows: int = 20000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not registry_jsonl.exists():
        return rows
    try:
        handle = registry_jsonl.open(encoding="utf-8", errors="replace")
    except OSError:
        return rows
    with handle:
        for line in handle:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            key_path = str(event.get("key_path") or "")
            normalized = key_path.replace("/", "\\").lower()
            mechanism = ""
            if "\\software\\microsoft\\windows\\currentversion\\runonceex" in normalized or "\\wow6432node\\microsoft\\windows\\currentversion\\runonceex" in normalized:
                mechanism = "runonceex"
            elif "\\software\\microsoft\\windows\\currentversion\\runonce" in normalized or "\\wow6432node\\microsoft\\windows\\currentversion\\runonce" in normalized:
                mechanism = "runonce"
            elif "\\software\\microsoft\\windows\\currentversion\\run" in normalized or "\\wow6432node\\microsoft\\windows\\currentversion\\run" in normalized or "\\software\\microsoft\\windows\\currentversion\\policies\\explorer\\run" in normalized:
                mechanism = "run_key"
            elif "\\microsoft\\windows nt\\currentversion\\winlogon" in normalized:
                mechanism = "winlogon"
            elif "\\image file execution options\\" in normalized:
                mechanism = "ifeo"
            elif "\\windows\\currentversion\\appinit_dlls" in normalized:
                mechanism = "appinit_dlls"
            if not mechanism:
                continue
            values = event.get("values") if isinstance(event.get("values"), list) else []
            for item in values:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("name") or "(default)")
                value = str(item.get("value") or "")
                if not value or value in {"0", ""}:
                    continue
                if mechanism == "winlogon" and name.lower() not in {"shell", "userinit", "taskman", "ginaDLL".lower()}:
                    continue
                if mechanism == "ifeo" and name.lower() not in {"debugger", "verifierdlls", "globalflag"}:
                    continue
                if mechanism == "appinit_dlls" and name.lower() not in {"appinit_dlls", "loadappinit_dlls"}:
                    continue
                lowered = value.lower()
                reasons: list[str] = []
                severity = "info"
                if any(token in lowered for token in ("\\temp\\", "\\users\\public\\", "\\downloads\\", "\\recycler\\", "$recycle.bin")):
                    reasons.append("autostart_payload_in_high_risk_user_writable_location")
                    severity = "critical"
                elif any(token in lowered for token in ("\\appdata\\", "\\programdata\\")):
                    reasons.append("autostart_payload_in_user_or_machine_writable_application_location")
                    severity = "medium"
                if any(token in lowered for token in ("powershell", "mshta", "rundll32", "regsvr32", "wscript", "cscript", "certutil", "bitsadmin", "cmd.exe")) and not any(token in lowered for token in ("%windir%\\system32\\", "%systemroot%\\system32\\", "c:\\windows\\system32\\")):
                    reasons.append("script_or_lolbin_autostart_command")
                    if severity == "info":
                        severity = "medium"
                if any(token in lowered for token in ("http://", "https://", "-enc", "frombase64string", "downloadstring", "invoke-expression")):
                    reasons.append("network_or_encoded_autostart_content")
                    severity = "critical"
                if mechanism in {"ifeo", "appinit_dlls", "winlogon"}:
                    reasons.append(mechanism + "_persistence_surface")
                    if severity == "info" and mechanism == "ifeo":
                        severity = "medium"
                rows.append({
                    "record_type": "windows_autostart_persistence",
                    "severity": severity,
                    "mechanism": mechanism,
                    "timestamp": event.get("timestamp", ""),
                    "key_path": key_path,
                    "value_name": name,
                    "command": value[:2000],
                    "source_file": event.get("source_file", ""),
                    "hive_type": event.get("hive_type", ""),
                    "analysis_reasons": reasons,
                    "answer_candidate": value[:1000],
                    "manual_next_step": "Autostart registry value normalized. Validate binary/script existence, hash/signature, expansion of environment variables, user context and execution telemetry; presence is persistence configuration, not proof the payload executed.",
                })
                if len(rows) >= max_rows:
                    return rows
    return rows


def main() -> int:
    if len(sys.argv) not in {3, 4}:
        print("usage: windows_worker.py input_path output_dir [max_rows_per_source]", file=sys.stderr)
        return 2
    input_path = Path(sys.argv[1])
    output_dir = Path(sys.argv[2])
    output_dir.mkdir(parents=True, exist_ok=True)
    max_rows = int(sys.argv[3]) if len(sys.argv) == 4 else MAX_ROWS_PER_SOURCE

    output_paths = {
        "evtx": output_dir / "windows_evtx_events.jsonl",
        "attack_correlation": output_dir / "windows_attack_correlation.jsonl",
        "registry": output_dir / "windows_registry_keys.jsonl",
        "browser": output_dir / "browser_history.jsonl",
        "downloads": output_dir / "browser_downloads.jsonl",
        "cookies": output_dir / "browser_cookies.jsonl",
        "credentials": output_dir / "browser_credentials.jsonl",
        "autofill": output_dir / "browser_autofill.jsonl",
        "browser_transforms": output_dir / "browser_transform_decodings.jsonl",
        "browser_behavior": output_dir / "browser_behavior_analysis.jsonl",
        "bookmarks": output_dir / "browser_bookmarks.jsonl",
        "mft": output_dir / "windows_mft_entries.jsonl",
        "mft_timestomp": output_dir / "windows_mft_timestomp.jsonl",
        "mft_slack": output_dir / "windows_mft_slack.jsonl",
        "usn": output_dir / "windows_usn_journal.jsonl",
        "registry_logs": output_dir / "windows_registry_transaction_logs.jsonl",
        "lnk": output_dir / "windows_lnk_files.jsonl",
        "userassist": output_dir / "windows_userassist.jsonl",
        "prefetch": output_dir / "windows_prefetch.jsonl",
        "recycle_bin": output_dir / "windows_recycle_bin.jsonl",
        "typed_urls": output_dir / "windows_typed_urls.jsonl",
        "amcache": output_dir / "windows_amcache_programs.jsonl",
        "shimcache": output_dir / "windows_shimcache_entries.jsonl",
        "shellbags": output_dir / "windows_shellbags.jsonl",
        "jumplists": output_dir / "windows_jumplist_entries.jsonl",
        "registry_activity": output_dir / "windows_registry_activity.jsonl",
        "sam_accounts": output_dir / "windows_sam_accounts.jsonl",
        "lsa_secrets": output_dir / "windows_lsa_secrets.jsonl",
        "gpp_cpasswords": output_dir / "windows_gpp_cpasswords.jsonl",
        "ntds_accounts": output_dir / "windows_ntds_accounts.jsonl",
        "sysmon": output_dir / "windows_sysmon_analysis.jsonl",
        "iis": output_dir / "windows_iis_analysis.jsonl",
        "com": output_dir / "windows_com_analysis.jsonl",
        "services": output_dir / "windows_service_analysis.jsonl",
        "tasks": output_dir / "windows_scheduled_tasks.jsonl",
        "autostart": output_dir / "windows_autostart_persistence.jsonl",
        "dedup": output_dir / "windows_dedup_reconstruction.jsonl",
        "npm_supply_chain": output_dir / "windows_npm_supply_chain.jsonl",
        "onedrive_sync": output_dir / "windows_onedrive_sync.jsonl",
        "recall": output_dir / "windows_recall.jsonl",
        "teams": output_dir / "windows_teams.jsonl",
        "winhello": output_dir / "windows_hello_pin.jsonl",
        "ese_records": output_dir / "windows_ese_records.jsonl",
        "ese_tables": output_dir / "windows_ese_tables.jsonl",
        "browser_sessions": output_dir / "windows_browser_sessions.jsonl",
        "browser_cache": output_dir / "browser_cache.jsonl",
        "browser_extensions": output_dir / "browser_extensions.jsonl",
        "remote_access": output_dir / "windows_remote_access.jsonl",
        "notifications": output_dir / "windows_notifications.jsonl",
        "windows_timeline": output_dir / "windows_timeline.jsonl",
        "wifi_profiles": output_dir / "windows_wifi_profiles.jsonl",
        "everything_history": output_dir / "windows_everything_history.jsonl",
        "generic_sqlite": output_dir / "windows_generic_sqlite.jsonl",
        "rdp_configs": output_dir / "windows_rdp_connections.jsonl",
        "rdp_bitmap_cache": output_dir / "windows_rdp_cache.jsonl",
        "thumbcache": output_dir / "windows_thumbcache.jsonl",
        "thumbs_db": output_dir / "windows_thumbs_db.jsonl",
        "dpapi": output_dir / "windows_dpapi.jsonl",
        "leveldb": output_dir / "windows_leveldb_records.jsonl",
        "wechat_dat": output_dir / "windows_wechat_media.jsonl",
        "print_spool": output_dir / "windows_print_spool.jsonl",
    }
    for output_path in [*output_paths.values(), output_dir / "windows_artifact_sources.jsonl"]:
        if output_path.exists():
            output_path.unlink()
    row_counts = {"evtx": 0, "attack_correlation": 0, "registry": 0, "browser_cache": 0, "browser_extensions": 0, "sam_accounts": 0, "lsa_secrets": 0, "browser": 0, "downloads": 0, "cookies": 0, "credentials": 0, "autofill": 0, "browser_transforms": 0, "browser_behavior": 0, "bookmarks": 0, "lnk": 0, "prefetch": 0, "recycle_bin": 0, "userassist": 0, "typed_urls": 0, "amcache": 0, "shimcache": 0, "shellbags": 0, "jumplists": 0, "registry_activity": 0, "ese_records": 0, "ese_tables": 0, "browser_sessions": 0, "remote_access": 0, "notifications": 0, "wifi_profiles": 0, "everything_history": 0, "generic_sqlite": 0, "windows_timeline": 0, "rdp_configs": 0, "rdp_bitmap_cache": 0, "thumbcache": 0, "thumbs_db": 0, "dpapi": 0, "mft": 0, "mft_timestomp": 0, "mft_slack": 0, "usn": 0, "registry_logs": 0, "leveldb": 0, "wechat_dat": 0, "gpp_cpasswords": 0, "ntds_accounts": 0, "sysmon": 0, "iis": 0, "com": 0, "services": 0, "tasks": 0, "autostart": 0, "dedup": 0, "npm_supply_chain": 0, "onedrive_sync": 0, "recall": 0, "teams": 0, "winhello": 0, "print_spool": 0}
    sources: list[dict[str, Any]] = []
    all_mft_slack_rows: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    counts = {"candidate_files": 0, "parsed_files": 0, "errors": 0, "skipped_files": 0}

    for path in iter_candidates(input_path):
        kind = candidate_kind(path)
        if not kind:
            counts["skipped_files"] += 1
            continue
        counts["candidate_files"] += 1
        source_info: dict[str, Any] = {"path": str(path), "kind": kind, "size_bytes": path.stat().st_size}
        error = ""
        if kind == "evtx":
            rows, error = parse_evtx_file(path, max_rows)
            row_counts["evtx"] += append_jsonl(output_paths["evtx"], iter(rows))
            source_info["rows"] = len(rows)
        elif kind == "registry":
            rows, error = parse_registry_file(path, max_rows)
            row_counts["registry"] += append_jsonl(output_paths["registry"], iter(rows))
            behavior = decode_registry_behavior_rows(rows)
            row_counts["userassist"] += append_jsonl(output_paths["userassist"], iter(behavior["userassist"]))
            row_counts["typed_urls"] += append_jsonl(output_paths["typed_urls"], iter(behavior["typed_urls"]))
            row_counts["amcache"] += append_jsonl(output_paths["amcache"], iter(behavior["amcache"]))
            direct_shimcache = extract_shimcache_direct(path) if path.name.upper() == "SYSTEM" else []
            behavior["shimcache"].extend(direct_shimcache)
            row_counts["shimcache"] += append_jsonl(output_paths["shimcache"], iter(behavior["shimcache"]))
            row_counts["registry_activity"] += append_jsonl(output_paths["registry_activity"], iter(behavior.get("registry_activity") or []))
            remote_registry_rows = extract_remote_access_registry_rows(rows)
            row_counts["remote_access"] += append_jsonl(output_paths["remote_access"], iter(remote_registry_rows))
            shellbag_rows = parse_shellbags_hive(path) if path.name.upper() in {"USRCLASS.DAT", "NTUSER.DAT"} else []
            row_counts["shellbags"] += append_jsonl(output_paths["shellbags"], iter(shellbag_rows))
            source_info["rows"] = len(rows) + len(behavior["userassist"]) + len(behavior["typed_urls"]) + len(behavior["amcache"]) + len(behavior["shimcache"])
        elif kind == "sam_hive":
            rows, error = parse_sam_hive_accounts(path)
            row_counts["sam_accounts"] += append_jsonl(output_paths["sam_accounts"], iter(rows))
            source_info["rows"] = len(rows)
        elif kind == "security_hive":
            rows, error = parse_security_hive_lsa(path)
            row_counts["lsa_secrets"] += append_jsonl(output_paths["lsa_secrets"], iter(rows))
            source_info["rows"] = len(rows)
        elif kind == "dpapi_masterkey":
            rows, error = parse_dpapi_masterkey_file(path)
            row_counts["dpapi"] += append_jsonl(output_paths["dpapi"], iter(rows))
            source_info["rows"] = len(rows)
        elif kind == "rdp_config":
            rows, error = parse_rdp_config_file(path)
            row_counts["rdp_configs"] += append_jsonl(output_paths["rdp_configs"], iter(rows))
            source_info["rows"] = len(rows)
        elif kind == "rdp_bitmap_cache":
            parsed_cache, error = parse_rdp_bitmap_cache(path)
            rows = []
            if parsed_cache:
                rows, export_error = export_rdp_cache_images(path, parsed_cache, output_dir)
                error = error or export_error
            row_counts["rdp_bitmap_cache"] += append_jsonl(output_paths["rdp_bitmap_cache"], iter(rows))
            source_info["rows"] = len(rows)
        elif kind == "thumbcache":
            rows, error = export_thumbcache(path, output_dir)
            row_counts["thumbcache"] += append_jsonl(output_paths["thumbcache"], iter(rows))
            source_info["rows"] = len(rows)
        elif kind == "thumbs_db":
            rows, error = export_thumbs_db(path, output_dir)
            row_counts["thumbs_db"] += append_jsonl(output_paths["thumbs_db"], iter(rows))
            source_info["rows"] = len(rows)
        elif kind == "generic_sqlite":
            rows, error = parse_generic_sqlite_file(path, max_rows)
            row_counts["generic_sqlite"] += append_jsonl(output_paths["generic_sqlite"], iter(rows))
            source_info["rows"] = len(rows)
        elif kind == "everything_config":
            rows, error = parse_everything_config_file(path, max_rows)
            row_counts["everything_history"] += append_jsonl(output_paths["everything_history"], iter(rows))
            source_info["rows"] = len(rows)
        elif kind == "wifi_profile":
            rows, error = parse_wifi_profile_file(path)
            row_counts["wifi_profiles"] += append_jsonl(output_paths["wifi_profiles"], iter(rows))
            source_info["rows"] = len(rows)
        elif kind == "windows_timeline":
            rows, error = parse_windows_timeline_db(path, max_rows)
            row_counts["windows_timeline"] += append_jsonl(output_paths["windows_timeline"], iter(rows))
            source_info["rows"] = len(rows)
        elif kind == "windows_notifications":
            rows, error = parse_windows_notifications_db(path, max_rows)
            row_counts["notifications"] += append_jsonl(output_paths["notifications"], iter(rows))
            source_info["rows"] = len(rows)
        elif kind == "remote_access_log":
            rows = parse_remote_access_log_file(path)
            row_counts["remote_access"] += append_jsonl(output_paths["remote_access"], iter(rows))
            if not rows:
                error = "no remote access events recognized"
        elif kind == "browser_session":
            rows, error = extract_browser_session_rows(path)
            if error and not rows:
                errors.append({"file": str(path), "error": error})
            row_counts["browser_sessions"] += append_jsonl(output_paths["browser_sessions"], iter(rows))
        elif kind == "print_spool":
            rows, error = parse_print_spool_file(path, output_dir)
            row_counts["print_spool"] += append_jsonl(output_paths["print_spool"], iter(rows))
            source_info["rows"] = len(rows)
        elif kind == "browser":
            history, downloads, extras, error = parse_browser_file(path, max_rows)
            row_counts["browser"] += append_jsonl(output_paths["browser"], iter(history))
            row_counts["downloads"] += append_jsonl(output_paths["downloads"], iter(downloads))
            for extra_kind in ["cookies", "credentials", "autofill", "bookmarks"]:
                row_counts[extra_kind] += append_jsonl(output_paths[extra_kind], iter(extras.get(extra_kind) or []))
            source_info["rows"] = len(history) + len(downloads) + sum(len(extras.get(extra_kind) or []) for extra_kind in ["cookies", "credentials", "autofill", "bookmarks"])
        elif kind == "jumplist":
            entries, error = parse_jumplist_file(path)
            if error:
                errors.append({"file": str(path), "error": error})
            row_counts["jumplists"] += append_jsonl(output_paths["jumplists"], iter(entries))
        elif kind == "ntds_dit":
            rows, error = parse_ntds_dit_file(path, input_path, output_dir)
            row_counts["ntds_accounts"] += append_jsonl(output_paths["ntds_accounts"], iter(rows))
            source_info["rows"] = len(rows)
        elif kind == "ese_database":
            records, tables, error = parse_ese_database_file(path)
            if error:
                errors.append({"file": str(path), "error": error})
            row_counts["ese_records"] += append_jsonl(output_paths["ese_records"], iter(records))
            row_counts["ese_tables"] += append_jsonl(output_paths["ese_tables"], iter(tables))
        elif kind == "lnk":
            row, error = parse_lnk_file(path)
            rows = [row]
            row_counts["lnk"] += append_jsonl(output_paths["lnk"], iter(rows))
            source_info["rows"] = 1
        elif kind == "recycle_bin":
            row = parse_recycle_bin_info_file(path)
            error = "" if row else "not a supported recycle bin $I metadata file"
            if row:
                content_path = path.with_name("$R" + path.name[2:])
                if content_path.is_file() and content_path.stat().st_size <= 100 * 1024 * 1024:
                    recovered_dir = output_dir / "recycled_files"
                    recovered_dir.mkdir(exist_ok=True)
                    digest = hashlib.sha256(content_path.read_bytes()).hexdigest()
                    suffix = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in str(row.get("original_path") or content_path.name).rsplit("\\", 1)[-1])[:120]
                    target = recovered_dir / f"{digest[:16]}_{suffix}"
                    if not target.exists():
                        shutil.copy2(content_path, target)
                    row["recovered_content_path"] = str(target)
                    row["recovered_content_sha256"] = digest
                    row["manual_next_step"] = "The paired $R content file has been copied here for manual inspection or recursive analysis; original path and deletion time are preserved in this row."
                row_counts["recycle_bin"] += append_jsonl(output_paths["recycle_bin"], iter([row]))
                source_info["rows"] = 1
        elif kind == "prefetch":
            row = parse_prefetch_file(path)
            error = "" if row else "not a supported uncompressed prefetch"
            if row:
                row_counts["prefetch"] += append_jsonl(output_paths["prefetch"], iter([row]))
                source_info["rows"] = 1
        elif kind == "usn":
            rows, error = parse_usn_journal(path, max_rows)
            row_counts["usn"] += append_jsonl(output_paths["usn"], iter(rows))
            source_info["rows"] = len(rows)
        else:
            rows, error = parse_mft_file(path, max_rows)
            row_counts["mft"] += append_jsonl(output_paths["mft"], iter(rows))
            timestomp_rows = analyze_mft_timestamp_discrepancies(rows)
            row_counts["mft_timestomp"] += append_jsonl(output_paths["mft_timestomp"], iter(timestomp_rows))
            slack_rows, slack_error = parse_mft_slack_file(path, output_dir)
            row_counts["mft_slack"] += append_jsonl(output_paths["mft_slack"], iter(slack_rows))
            all_mft_slack_rows.extend(slack_rows)
            if slack_error and not slack_rows:
                error = (error + "; " if error else "") + slack_error
            source_info["rows"] = len(rows) + len(slack_rows)
            source_info["mft_slack_rows"] = len(slack_rows)
        source_info["error"] = error
        if error:
            counts["errors"] += 1
        else:
            counts["parsed_files"] += 1
        sources.append(source_info)

    mft_slack_handoff = write_mft_slack_handoff(output_dir, all_mft_slack_rows)

    wechat_tried = 0
    for path in iter_candidates(input_path):
        if wechat_tried >= 300 or path.suffix.lower() != ".dat":
            continue
        lowered = str(path).lower().replace("\\", "/")
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if not any(token in lowered for token in ["wechat", "weixin", "tencent", "micromsg", "filestorage", "xwechat"]):
            if size > 4 * 1024 * 1024:
                continue
        wechat_tried += 1
        try:
            row = decrypt_wechat_dat(path, output_dir / "wechat_dat_decoded")
        except Exception as exc:
            errors.append({"file": str(path), "error": f"wechat dat decode failed: {exc}"[:500]})
            counts["errors"] += 1
            continue
        if row:
            row_counts["wechat_dat"] += append_jsonl(output_paths["wechat_dat"], iter([row]))
            counts["parsed_files"] += 1

    registry_log_rows: list[dict[str, Any]] = []
    registry_log_errors: list[dict[str, str]] = []
    for log_path in iter_registry_transaction_logs(input_path):
        rows, error = scan_registry_transaction_log(log_path)
        registry_log_rows.extend(rows)
        if error:
            registry_log_errors.append({"path": str(log_path), "error": error})
    row_counts["registry_logs"] += append_jsonl(output_paths["registry_logs"], iter(registry_log_rows))
    registry_log_handoff = write_registry_log_handoff(output_dir, registry_log_rows)

    gpp_rows, gpp_errors = scan_gpp_xml_files(input_path, output_dir)
    row_counts["gpp_cpasswords"] += append_jsonl(output_paths["gpp_cpasswords"], iter(gpp_rows))
    for error in gpp_errors:
        errors.append({"path": str(input_path), "error": f"gpp xml parse: {error}"[:500]})

    leveldb_sources = 0
    teams_source_rows: list[dict[str, Any]] = []
    teams_summary: dict[str, Any] = {}
    if iter_leveldb_directories is not None and parse_leveldb_directory is not None:
        for leveldb_dir in iter_leveldb_directories(input_path):
            leveldb_rows, leveldb_error = parse_leveldb_directory(leveldb_dir, output_dir)
            leveldb_sources += 1
            row_counts["leveldb"] += append_jsonl(output_paths["leveldb"], iter(leveldb_rows))
            lowered_leveldb = str(leveldb_dir).lower()
            if "teams.microsoft.com" in lowered_leveldb or "msteams" in lowered_leveldb or "\\teams\\" in lowered_leveldb or "/teams/" in lowered_leveldb:
                teams_source_rows.extend(leveldb_rows)
            if leveldb_error:
                errors.append({"path": str(leveldb_dir), "error": leveldb_error})
    if teams_source_rows and analyze_teams_records is not None:
        try:
            teams_rows, teams_summary = analyze_teams_records(teams_source_rows, output_dir / "teams_forensics")
            row_counts["teams"] += append_jsonl(output_paths["teams"], iter(teams_rows))
        except Exception as exc:
            errors.append({"path": str(input_path), "error": f"Teams semantic analysis failed: {exc}"[:500]})
    if scan_browser_caches is not None and input_path.is_dir():
        try:
            cache_rows = scan_browser_caches(input_path, output_dir)
            row_counts["browser_cache"] += append_jsonl(output_paths["browser_cache"], iter(cache_rows))
        except Exception as exc:
            errors.append({"path": str(input_path), "error": f"browser cache scan failed: {exc}"[:500]})

    if scan_browser_extensions is not None and input_path.is_dir():
        try:
            extension_rows = scan_browser_extensions(input_path, output_dir)
            row_counts["browser_extensions"] += append_jsonl(output_paths["browser_extensions"], iter(extension_rows))
        except Exception as exc:
            errors.append({"path": str(input_path), "error": f"browser extension scan failed: {exc}"[:500]})

    browser_transform_rows = analyze_browser_transform_decodings(output_paths)
    row_counts["browser_transforms"] += append_jsonl(output_paths["browser_transforms"], iter(browser_transform_rows))

    browser_behavior_rows = analyze_browser_behavior_files(output_paths)
    row_counts["browser_behavior"] = append_jsonl(output_paths["browser_behavior"], iter(browser_behavior_rows))

    rdp_event_rows = extract_rdp_event_rows(output_paths["evtx"])
    append_jsonl(output_dir / "windows_rdp_events.jsonl", iter(rdp_event_rows))

    attack_correlation_rows = analyze_windows_security_attack_correlation(output_paths["evtx"])
    row_counts["attack_correlation"] += append_jsonl(output_paths["attack_correlation"], iter(attack_correlation_rows))
    attack_correlation_handoff = write_windows_attack_correlation_handoff(output_dir, attack_correlation_rows)

    sysmon_rows = extract_sysmon_analysis_rows(output_paths["evtx"])
    row_counts["sysmon"] += append_jsonl(output_paths["sysmon"], iter(sysmon_rows))

    iis_rows = scan_iis_forensics(input_path, output_dir)
    row_counts["iis"] += append_jsonl(output_paths["iis"], iter(iis_rows))

    com_rows = extract_com_analysis_rows(output_paths["registry"])
    row_counts["com"] += append_jsonl(output_paths["com"], iter(com_rows))

    service_rows = extract_service_analysis_rows(output_paths["registry"])
    row_counts["services"] += append_jsonl(output_paths["services"], iter(service_rows))

    task_rows = scan_scheduled_task_files(input_path)
    row_counts["tasks"] += append_jsonl(output_paths["tasks"], iter(task_rows))

    autostart_rows = extract_autostart_persistence_rows(output_paths["registry"])
    row_counts["autostart"] += append_jsonl(output_paths["autostart"], iter(autostart_rows))

    dedup_rows: list[dict[str, Any]] = []
    dedup_summary: dict[str, Any] = {}
    if scan_dedup_chunkstore is not None and input_path.is_dir():
        try:
            has_dedup_layout = any(path.is_file() and path.name.lower() in {"$mft", "mft"} for path in input_path.iterdir()) and any(path.suffix.lower() == ".ccc" for path in input_path.rglob("*.ccc"))
            if has_dedup_layout:
                dedup_rows, dedup_summary = scan_dedup_chunkstore(input_path, output_dir)
                row_counts["dedup"] += append_jsonl(output_paths["dedup"], iter(dedup_rows))
        except Exception as exc:
            errors.append({"path": str(input_path), "error": f"dedup reconstruction failed: {exc}"[:500]})

    npm_supply_summary: dict[str, Any] = {}
    if scan_npm_supply_chain is not None and input_path.is_dir():
        try:
            has_npm_layout = (input_path / "node_modules").is_dir() or (input_path / "package.json").is_file()
            if not has_npm_layout:
                checked = 0
                for path in input_path.rglob("*"):
                    checked += 1
                    if checked > 2000:
                        break
                    try:
                        depth = len(path.relative_to(input_path).parts)
                    except ValueError:
                        continue
                    if depth > 6:
                        continue
                    if path.name in {"package.json", "package-lock.json", "npm-shrinkwrap.json"} or (path.is_dir() and path.name == "node_modules"):
                        has_npm_layout = True
                        break
            if has_npm_layout:
                npm_rows, npm_supply_summary = scan_npm_supply_chain(input_path, output_dir / "npm_supply_chain")
                row_counts["npm_supply_chain"] += append_jsonl(output_paths["npm_supply_chain"], iter(npm_rows))
        except Exception as exc:
            errors.append({"path": str(input_path), "error": f"npm supply-chain scan failed: {exc}"[:500]})

    onedrive_summary: dict[str, Any] = {}
    if scan_onedrive is not None and input_path.is_dir():
        try:
            has_onedrive_layout = any(part.lower() == "onedrive" for part in input_path.parts)
            if not has_onedrive_layout:
                checked = 0
                for path in input_path.rglob("*"):
                    checked += 1
                    if checked > 5000:
                        break
                    try:
                        depth = len(path.relative_to(input_path).parts)
                    except ValueError:
                        continue
                    if depth > 8:
                        continue
                    if path.is_dir() and path.name.lower() == "onedrive":
                        has_onedrive_layout = True
                        break
            if has_onedrive_layout:
                onedrive_rows, onedrive_summary = scan_onedrive(input_path, output_dir / "onedrive_sync")
                row_counts["onedrive_sync"] += append_jsonl(output_paths["onedrive_sync"], iter(onedrive_rows))
        except Exception as exc:
            errors.append({"path": str(input_path), "error": f"OneDrive sync scan failed: {exc}"[:500]})

    recall_summary: dict[str, Any] = {}
    if scan_recall is not None and input_path.is_dir():
        try:
            has_recall_layout = any(part.lower() == "coreaiplatform.00" for part in input_path.parts) or (input_path / "ukg.db").is_file()
            if not has_recall_layout:
                checked = 0
                for path in input_path.rglob("*"):
                    checked += 1
                    if checked > 8000:
                        break
                    try:
                        depth = len(path.relative_to(input_path).parts)
                    except ValueError:
                        continue
                    if depth > 8:
                        continue
                    if path.name.lower() == "ukg.db" or (path.is_dir() and path.name.lower() == "coreaiplatform.00"):
                        has_recall_layout = True
                        break
            if has_recall_layout:
                recall_rows, recall_summary = scan_recall(input_path, output_dir / "windows_recall")
                row_counts["recall"] += append_jsonl(output_paths["recall"], iter(recall_rows))
        except Exception as exc:
            errors.append({"path": str(input_path), "error": f"Windows Recall scan failed: {exc}"[:500]})

    winhello_summary: dict[str, Any] = {}
    if scan_winhello is not None and input_path.is_dir():
        try:
            has_ngc_layout = any(part.lower() == "ngc" for part in input_path.parts)
            if not has_ngc_layout:
                checked = 0
                for path in input_path.rglob("*"):
                    checked += 1
                    if checked > 8000:
                        break
                    try:
                        depth = len(path.relative_to(input_path).parts)
                    except ValueError:
                        continue
                    if depth > 9:
                        continue
                    if path.is_dir() and path.name.lower() == "ngc":
                        has_ngc_layout = True
                        break
            if has_ngc_layout:
                winhello_rows, winhello_summary = scan_winhello(input_path, output_dir / "windows_hello_pin")
                row_counts["winhello"] += append_jsonl(output_paths["winhello"], iter(winhello_rows))
        except Exception as exc:
            errors.append({"path": str(input_path), "error": f"Windows Hello PIN scan failed: {exc}"[:500]})

    dpapi_chromium_handoff = write_dpapi_chromium_handoff(output_dir)
    if dpapi_chromium_handoff.get("generated"):
        handoff_rows = [dpapi_chromium_handoff]
        append_jsonl(output_dir / "windows_dpapi_chromium_handoff.jsonl", iter(handoff_rows))

    for output_path in output_paths.values():
        if not output_path.exists():
            output_path.write_text("", encoding="utf-8")
    usn_enriched = enrich_usn_with_mft(output_paths)
    output_counts = {
        "windows_evtx_events.jsonl": row_counts["evtx"],
        "windows_registry_keys.jsonl": row_counts["registry"],
        "browser_history.jsonl": row_counts["browser"],
        "browser_downloads.jsonl": row_counts["downloads"],
        "browser_cookies.jsonl": row_counts["cookies"],
        "browser_credentials.jsonl": row_counts["credentials"],
        "browser_autofill.jsonl": row_counts["autofill"],
        "browser_transform_decodings.jsonl": row_counts["browser_transforms"],
        "browser_behavior_analysis.jsonl": row_counts["browser_behavior"],
        "browser_bookmarks.jsonl": row_counts["bookmarks"],
        "browser_cache.jsonl": row_counts["browser_cache"],
        "browser_extensions.jsonl": row_counts["browser_extensions"],
        "windows_mft_entries.jsonl": row_counts["mft"],
        "windows_mft_timestomp.jsonl": row_counts["mft_timestomp"],
        "windows_mft_slack.jsonl": row_counts["mft_slack"],
        "windows_mft_slack_handoff.jsonl": 1 if mft_slack_handoff.get("generated") else 0,
        "windows_usn_journal.jsonl": row_counts["usn"],
        "windows_registry_transaction_logs.jsonl": row_counts["registry_logs"],
        "windows_lnk_files.jsonl": row_counts["lnk"],
        "windows_userassist.jsonl": row_counts["userassist"],
        "windows_prefetch.jsonl": row_counts["prefetch"],
        "windows_recycle_bin.jsonl": row_counts["recycle_bin"],
        "windows_typed_urls.jsonl": row_counts["typed_urls"],
        "windows_amcache_programs.jsonl": row_counts["amcache"],
        "windows_shimcache_entries.jsonl": row_counts["shimcache"],
        "windows_shellbags.jsonl": row_counts["shellbags"],
        "windows_dpapi.jsonl": row_counts["dpapi"],
        "windows_rdp_events.jsonl": len(rdp_event_rows),
        "windows_rdp_cache.jsonl": row_counts["rdp_bitmap_cache"],
        "windows_thumbcache.jsonl": row_counts["thumbcache"],
        "windows_thumbs_db.jsonl": row_counts["thumbs_db"],
        "windows_leveldb_records.jsonl": row_counts["leveldb"],
        "windows_wechat_media.jsonl": row_counts["wechat_dat"],
        "windows_dedup_reconstruction.jsonl": row_counts["dedup"],
        "windows_npm_supply_chain.jsonl": row_counts["npm_supply_chain"],
        "windows_onedrive_sync.jsonl": row_counts["onedrive_sync"],
        "windows_recall.jsonl": row_counts["recall"],
        "windows_teams.jsonl": row_counts["teams"],
        "windows_hello_pin.jsonl": row_counts["winhello"],
        "windows_artifact_sources.jsonl": append_jsonl(output_dir / "windows_artifact_sources.jsonl", iter(sources)),
    }
    summary = {
        "status": "completed",
        **counts,
        "evtx_events": row_counts["evtx"],
        "registry_keys": row_counts["registry"],
        "browser_history_rows": row_counts["browser"],
        "browser_download_rows": row_counts["downloads"],
        "browser_cookie_rows": row_counts["cookies"],
        "browser_credential_rows": row_counts["credentials"],
        "browser_autofill_rows": row_counts["autofill"],
        "browser_transform_rows": row_counts["browser_transforms"],
        "browser_transform_validated_rows": sum(1 for row in browser_transform_rows if row.get("answer_candidate")),
        "browser_behavior_rows": row_counts["browser_behavior"],
        "browser_behavior_anomaly_rows": sum(1 for row in browser_behavior_rows if row.get("kind") == "browser_anomaly"),
        "browser_high_risk_rows": sum(1 for row in browser_behavior_rows if row.get("kind") in {"browser_history_risk", "browser_download_risk"}),
        "browser_bookmark_rows": row_counts["bookmarks"],
        "browser_cache_rows": row_counts["browser_cache"],
        "browser_extension_rows": row_counts["browser_extensions"],
        "mft_entries": row_counts["mft"],
        "mft_timestomp_rows": row_counts["mft_timestomp"],
        "mft_slack_rows": row_counts["mft_slack"],
        "mft_slack_handoff_md": str(output_dir / "windows_mft_slack_handoff.md") if mft_slack_handoff.get("generated") else "",
        "usn_records": row_counts["usn"],
        "registry_transaction_log_rows": row_counts["registry_logs"],
        "lnk_files": row_counts["lnk"],
        "userassist_rows": row_counts["userassist"],
        "prefetch_rows": row_counts["prefetch"],
        "recycle_bin_rows": row_counts["recycle_bin"],
        "typed_url_rows": row_counts["typed_urls"],
        "amcache_program_rows": row_counts["amcache"],
        "shimcache_entry_rows": row_counts["shimcache"],
        "shellbag_rows": row_counts["shellbags"],
        "jumplist_entry_rows": row_counts["jumplists"],
        "registry_activity_rows": row_counts["registry_activity"],
        "sam_account_rows": row_counts["sam_accounts"],
        "lsa_secret_rows": row_counts["lsa_secrets"],
        "gpp_cpassword_rows": row_counts["gpp_cpasswords"],
        "gpp_flag_candidates": sum(len(row.get("flag_candidates") or []) for row in gpp_rows),
        "ntds_account_rows": row_counts["ntds_accounts"],
        "sysmon_analysis_rows": row_counts["sysmon"],
        "sysmon_high_risk_rows": sum(1 for row in sysmon_rows if row.get("severity") in {"high", "critical"}),
        "iis_analysis_rows": row_counts["iis"],
        "iis_high_risk_rows": sum(1 for row in iis_rows if row.get("severity") in {"high", "critical"}),
        "com_analysis_rows": row_counts["com"],
        "com_high_risk_rows": sum(1 for row in com_rows if row.get("severity") in {"high", "critical"}),
        "service_analysis_rows": row_counts["services"],
        "service_high_risk_rows": sum(1 for row in service_rows if row.get("severity") in {"high", "critical"}),
        "scheduled_task_rows": row_counts["tasks"],
        "scheduled_task_high_risk_rows": sum(1 for row in task_rows if row.get("severity") in {"high", "critical"}),
        "autostart_persistence_rows": row_counts["autostart"],
        "autostart_high_risk_rows": sum(1 for row in autostart_rows if row.get("severity") in {"high", "critical"}),
        "dedup_reconstruction_rows": row_counts["dedup"],
        "dedup_reparse_records": dedup_summary.get("reparse_records", 0),
        "dedup_recovered_files": dedup_summary.get("recovered_files", 0),
        "dedup_handoff_md": dedup_summary.get("handoff_md", ""),
        "npm_supply_chain_rows": row_counts["npm_supply_chain"],
        "npm_supply_chain_high_risk_rows": npm_supply_summary.get("high_risk_rows", 0),
        "npm_supply_chain_handoff_md": npm_supply_summary.get("handoff_md", ""),
        "onedrive_sync_rows": row_counts["onedrive_sync"],
        "onedrive_interesting_rows": onedrive_summary.get("interesting_rows", 0),
        "onedrive_handoff_md": onedrive_summary.get("handoff_md", ""),
        "recall_rows": row_counts["recall"],
        "recall_window_events": recall_summary.get("window_events", 0),
        "recall_snapshots": recall_summary.get("snapshots", 0),
        "recall_encrypted_stores": recall_summary.get("encrypted_stores", 0),
        "recall_handoff_md": recall_summary.get("handoff_md", ""),
        "teams_rows": row_counts["teams"],
        "teams_messages": teams_summary.get("messages", 0),
        "teams_calls": teams_summary.get("calls", 0),
        "teams_contacts": teams_summary.get("contacts", 0),
        "teams_handoff_md": teams_summary.get("handoff_md", ""),
        "winhello_rows": row_counts["winhello"],
        "winhello_pin_protectors": winhello_summary.get("pin_protectors", 0),
        "winhello_hashcat_rows": winhello_summary.get("hashcat_rows", 0),
        "winhello_hashcat_path": winhello_summary.get("hashcat_path", ""),
        "winhello_handoff_md": winhello_summary.get("handoff_md", ""),
        "dpapi_chromium_handoff_generated": bool(dpapi_chromium_handoff.get("generated")),
        "dpapi_chromium_masterkey_files": dpapi_chromium_handoff.get("masterkey_file_count", 0),
        "dpapi_chromium_encrypted_logins": dpapi_chromium_handoff.get("encrypted_login_row_count", 0),
        "ese_record_rows": row_counts["ese_records"],
        "ese_table_rows": row_counts["ese_tables"],
        "browser_session_rows": row_counts["browser_sessions"],
        "remote_access_rows": row_counts["remote_access"],
        "notification_rows": row_counts["notifications"],
        "windows_timeline_rows": row_counts["windows_timeline"],
        "wifi_profile_rows": row_counts["wifi_profiles"],
        "everything_history_rows": row_counts["everything_history"],
        "generic_sqlite_rows": row_counts["generic_sqlite"],
        "rdp_connection_rows": row_counts["rdp_configs"],
        "rdp_bitmap_cache_rows": row_counts["rdp_bitmap_cache"],
        "thumbcache_rows": row_counts["thumbcache"],
        "thumbs_db_rows": row_counts["thumbs_db"],
        "registry_transaction_log_flag_candidates": sum(1 for row in registry_log_rows if row.get("flag_candidate")),
        "leveldb_record_rows": row_counts["leveldb"],
        "leveldb_sources": leveldb_sources,
        "wechat_media_rows": row_counts["wechat_dat"],
        "print_spool_rows": row_counts["print_spool"],
        "registry_transaction_log_handoff": registry_log_handoff,
        "registry_transaction_log_errors": len(registry_log_errors),
        "usn_mft_enriched": usn_enriched,
        "attack_correlation_rows": row_counts["attack_correlation"],
        "attack_correlation_dcsync_rows": sum(1 for row in attack_correlation_rows if row.get("kind") == "windows_dcsync_attack_correlation"),
        "attack_correlation_handoff_md": attack_correlation_handoff,
        "output_counts": output_counts,
    }
    (output_dir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

from __future__ import annotations

import hashlib
import json
import plistlib
import re
import os
import gzip
import lzma
import tarfile
import zipfile
import zlib
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, row_to_dict, utc_now

MEMORY_EXTENSIONS = {".raw", ".mem", ".dmp", ".vmem", ".lime", ".avml", ".aff4", ".vmss", ".vmemz"}
DISK_EXTENSIONS = {".e01", ".ex01", ".dd", ".img", ".dmg", ".sparseimage", ".vmdk", ".vhd", ".vhdx", ".qcow2", ".aff", ".001", ".iso"}
ARCHIVE_EXTENSIONS = {".zip", ".tar", ".gz", ".tgz", ".xz", ".bz2", ".zst", ".tzst", ".7z", ".rar", ".z01", ".ad1", ".ufdr"}
MEDIA_EXTENSIONS = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff", ".webp", ".heic", ".heif", ".wav", ".mp3", ".flac", ".ogg", ".m4a", ".caf", ".aac", ".amr", ".wma", ".3gp", ".3gpp", ".avif", ".jxl", ".wem", ".astc", ".ktx", ".mp4", ".mov", ".avi", ".mkv", ".webm"}
NETWORK_EXTENSIONS = {".pcap", ".pcapng", ".cap"}


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_directory(path: Path) -> str:
    digest = hashlib.sha256()
    for file_path in sorted(p for p in path.rglob("*") if p.is_file()):
        rel = file_path.relative_to(path).as_posix()
        digest.update(rel.encode("utf-8", "surrogateescape"))
        digest.update(b"\0")
        digest.update(sha256_file(file_path).encode("ascii"))
        digest.update(b"\n")
    return digest.hexdigest()


def path_size(path: Path) -> int:
    if path.is_file():
        return path.stat().st_size
    total = 0
    for child in path.rglob("*"):
        if child.is_file():
            try:
                total += child.stat().st_size
            except OSError:
                pass
    return total


def archive_names(path: Path, limit: int = 500) -> list[str]:
    try:
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as archive:
                return archive.namelist()[:max(limit, 10000)]
        if tarfile.is_tarfile(path):
            with tarfile.open(path) as archive:
                return archive.getnames()[:limit]
    except (OSError, EOFError, tarfile.TarError, zipfile.BadZipFile, gzip.BadGzipFile, lzma.LZMAError, zlib.error):
        return []
    return []


def sniff_binary_type(path: Path) -> str:
    try:
        with path.open("rb") as handle:
            header = handle.read(4096)
            handle.seek(1080)
            ext_superblock = handle.read(2)
            handle.seek(32769)
            iso_magic = handle.read(5)
    except OSError:
        return ""
    if header.startswith(b"SQLite format 3\x00"):
        name = path.name.lower()
        if name in {"history", "places.sqlite"}:
            return "browser_history"
        return "sqlite_database"
    if header.startswith(b"\x7fELF") and len(header) >= 20:
        byteorder = "little" if header[5] == 1 else "big"
        elf_type = int.from_bytes(header[16:18], byteorder)
        if elf_type == 4:
            return "memory_image"
        return "program_binary"
    if header.startswith(b"MZ"):
        return "program_binary"
    if header.startswith(b"ElfFile\x00"):
        return "windows_event_log"
    if header.startswith(b"%PDF-"):
        return "pdf_document"
    if header.startswith((b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"BM", b"RIFF", b"ID3", b"\xff\xfb", b"\xff\xf3", b"\xff\xf2")):
        return "media_file"
    if len(header) >= 12 and header[4:8] == b"ftyp" and any(brand in header[8:32] for brand in (b"heic", b"heix", b"hevc", b"hevx", b"mif1", b"msf1")):
        return "media_file"
    if len(header) >= 4 and int.from_bytes(header[:4], "little") == 0x8943DD9E:
        return "vmware_encrypted_checkpoint"
    if header.startswith(b"regf"):
        return "windows_registry_hive"
    if len(header) >= 512:
        import struct
        try:
            if struct.unpack_from("<II", header, 0) == (0x0A324655, 0x9E5D5157) and struct.unpack_from("<I", header, 508)[0] == 0x0AB16F30:
                return "firmware_image"
        except Exception:
            pass
    if header[:4] in {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"} or header.startswith(b"\x0a\x0d\x0d\x0a"):
        return "network_capture"
    if header.startswith((b"\xa3\x95", b"\xa3\x96")) and b"FMT" in header[:64]:
        return "drone_log"
    if len(header) >= 20 and header[16:20] == b"\xed\xda\x0c\xed":
        return "etcd_snapshot"
    if header.startswith(b"LUKS\xba\xbe") or header.startswith(b"-FVE-FS-") or header[3:11] == b"-FVE-FS" or header.startswith(b"age-encryption.org/v1\n") or header.startswith(b"-----BEGIN AGE ENCRYPTED FILE-----") or header.startswith(b"Salted__") or header.lstrip().startswith(b"U2FsdGVk"):
        return "encrypted_container"
    if iso_magic == b"CD001" or header[3:11] == b"NTFS    " or header[54:62] in {b"FAT12   ", b"FAT16   "} or header[82:90] == b"FAT32   " or ext_superblock == b"\x53\xef":
        return "disk_image"
    if len(header) >= 512 and header[512:520] == b"EFI PART":
        return "disk_image"
    if len(header) >= 512 and header[510:512] == b"\x55\xaa":
        partition_types = {header[446 + index * 16 + 4] for index in range(4)}
        if partition_types - {0}:
            return "disk_image"
    return ""


def detect_evidence_type(path: Path) -> tuple[str, dict[str, Any]]:
    metadata: dict[str, Any] = {}
    if path.is_dir():
        names = {p.relative_to(path).as_posix() for p in list(path.rglob("*"))[:2000]}
        if "Manifest.db" in names or "Manifest.plist" in names:
            metadata = {"layout": "itunes_backup"}
            manifest = path / "Manifest.plist"
            if manifest.exists():
                try:
                    plist = plistlib.loads(manifest.read_bytes())
                    metadata["encrypted"] = bool(plist.get("IsEncrypted"))
                    metadata["ios_version"] = str((plist.get("ProductVersion") or plist.get("Product Version") or ""))
                except Exception:
                    pass
            return "ios_backup", metadata
        lowered_names = {name.lower() for name in names}
        if any(name.endswith("acquisition.json") or name.endswith("backup.ab") or name.endswith("bugreport.zip") for name in lowered_names):
            return "androidqf_acquisition", {"layout": "androidqf"}
        if any(name.startswith("data/data/") or name == "data/data" for name in names):
            return "android_extraction", {"layout": "filesystem"}
        lowered_relative = {name.lower() for name in names}
        if any(name.endswith("/.info.json") or name == ".info.json" or "/data/storage/el2/" in name or "/haps/" in name for name in lowered_relative):
            return "harmonyos_backup", {"layout": "harmonyos_backup"}
        try:
            from .ethereum_forensics import looks_like_ethereum_dataset
            from .cloud_forensics import looks_like_cloud_dataset
            from .grafana_forensics import looks_like_grafana_dataset
            from .helm_forensics import looks_like_helm_chart
            from .ad_graph_forensics import looks_like_ad_graph_dataset
            if looks_like_ad_graph_dataset(path):
                return "ad_graph_dataset", {"layout": "bloodhound_json"}
            if looks_like_helm_chart(path):
                return "helm_chart_dataset", {"layout": "helm_chart"}
            if looks_like_grafana_dataset(path):
                return "grafana_dataset", {"layout": "grafana_dataset"}
            if looks_like_ethereum_dataset(path):
                return "ethereum_forensic_dataset", {"layout": "ethereum_dataset"}
            if looks_like_cloud_dataset(path):
                return "cloud_object_dataset", {"layout": "cloud_object_dataset"}
            nested_candidates = [child for child in path.iterdir() if child.is_dir()][:8]
            for child in nested_candidates:
                if looks_like_ethereum_dataset(child):
                    return "ethereum_forensic_dataset", {"layout": "ethereum_dataset", "nested_dataset_root": child.name}
                if looks_like_cloud_dataset(child):
                    return "cloud_object_dataset", {"layout": "cloud_object_dataset", "nested_dataset_root": child.name}
        except Exception:
            pass
        if "System/Library" in names or "private/var" in names:
            return "macos_filesystem", {"layout": "filesystem"}
        if path.suffix.lower() == ".logarchive" or {"Info.plist", "timesync", "dsc"}.issubset(names):
            return "macos_logarchive", {"layout": "logarchive"}
        lowered_suffixes = {Path(name).suffix.lower() for name in names}
        lowered_file_names = {Path(name).name.lower() for name in names}
        if any(name.endswith((".enc", ".encrypted")) for name in lowered_file_names) and ".evtx" in lowered_suffixes and lowered_suffixes & {".pcap", ".pcapng", ".cap"}:
            return "ransomware_incident", {"layout": "incident_directory"}
        return "directory", {"layout": "generic"}

    sniffed = sniff_binary_type(path)
    if sniffed:
        metadata["detection"] = "magic"
        return sniffed, metadata
    suffix = path.suffix.lower()
    lowered_name = path.name.lower()
    cloudtrail_json_name = lowered_name.endswith((".json", ".jsonl", ".ndjson", ".json.gz"))
    if cloudtrail_json_name:
        try:
            from .cloudtrail_forensics import looks_like_cloudtrail_file
            if looks_like_cloudtrail_file(path):
                return "cloud_object_dataset", {"layout": "aws_cloudtrail", "detection": "cloudtrail-schema"}
        except Exception:
            pass
    if suffix in {".json", ".jsonl", ".ndjson", ".csv"}:
        try:
            from .entra_forensics import looks_like_entra_signin_file
            if looks_like_entra_signin_file(path):
                return "cloud_object_dataset", {"layout": "entra_signin_logs", "detection": "entra-signin-schema"}
        except Exception:
            pass
        try:
            from .message_trace_forensics import looks_like_message_trace_file
            if looks_like_message_trace_file(path):
                return "cloud_object_dataset", {"layout": "exchange_message_trace", "detection": "exchange-message-trace-schema"}
        except Exception:
            pass
        try:
            from .m365_defender_forensics import looks_like_m365_defender_file
            if looks_like_m365_defender_file(path):
                return "cloud_object_dataset", {"layout": "m365_defender_advanced_hunting", "detection": "m365-defender-schema"}
        except Exception:
            pass
        try:
            from .azure_activity_forensics import looks_like_azure_activity_file
            if looks_like_azure_activity_file(path):
                return "cloud_object_dataset", {"layout": "azure_activity_logs", "detection": "azure-activity-schema"}
        except Exception:
            pass
        try:
            from .entra_forensics import looks_like_entra_audit_file
            if looks_like_entra_audit_file(path):
                return "cloud_object_dataset", {"layout": "entra_directory_audit_logs", "detection": "entra-directory-audit-schema"}
        except Exception:
            pass
        try:
            from .cloud_forensics import looks_like_m365_audit_file
            if looks_like_m365_audit_file(path):
                return "cloud_object_dataset", {"layout": "m365_unified_audit_log", "detection": "m365-audit-schema"}
        except Exception:
            pass
    if suffix == ".json":
        from .ad_graph_forensics import looks_like_bloodhound_json
        if looks_like_bloodhound_json(path):
            return "ad_graph_dataset", {"layout": "bloodhound_json"}
    if suffix in {".kdbx", ".kdb"}:
        return "encrypted_container", {"extension": suffix, "detection": "keepass-database-suffix", "possible_types": ["KeePass KDBX"]}
    try:
        head = path.read_bytes()[:4096]
    except OSError:
        head = b""
    if suffix in {".gpg", ".pgp"} or b"-----BEGIN PGP MESSAGE-----" in head:
        if b"-----BEGIN PGP PRIVATE KEY BLOCK-----" not in head and b"-----BEGIN PGP PUBLIC KEY BLOCK-----" not in head:
            return "encrypted_container", {"extension": suffix, "detection": "openpgp-message", "possible_types": ["OpenPGP/GPG encrypted message"]}
    if suffix in {".hc", ".tc", ".vc", ".crypt", ".encrypted", ".age"} or not suffix:
        try:
            sample = path.read_bytes()[:1024 * 1024]
        except OSError:
            sample = b""
        if len(sample) >= 292 * 1024 and len(sample) % 512 != 1:
            counts = [0] * 256
            for byte in sample:
                counts[byte] += 1
            entropy_value = 0.0
            import math
            for count in counts:
                if count:
                    probability = count / len(sample)
                    entropy_value -= probability * math.log2(probability)
            if entropy_value >= 7.98 and path.stat().st_size % 512 == 0:
                return "encrypted_container", {"detection": "high-entropy-heuristic", "entropy": round(entropy_value, 4), "possible_types": ["VeraCrypt", "TrueCrypt"]}
    if re.search(r"\.(7z|zip)\.001$", lowered_name):
        return "archive", {"extension": suffix, "multipart_archive": True}
    if re.search(r"\.001$", lowered_name) and not lowered_name.endswith((".e01", ".7z.001", ".zip.001")):
        base = path.with_name(path.name[:-4])
        if base.with_name(base.name + ".002").exists() or path.with_name(path.name[:-4] + ".002").exists():
            return "disk_image", {"extension": suffix, "multipart_raw": True}
    if suffix == ".ab":
        return "android_backup", {"extension": suffix}
    if suffix == ".apk":
        return "android_apk", {"extension": suffix}
    if suffix in {".app", ".hap"} and zipfile.is_zipfile(path):
        return "harmonyos_app", {"extension": suffix}
    if suffix == ".ufd":
        return "cellebrite_ufd_metadata", {"extension": suffix}
    if suffix in {".xry", ".xrycase"}:
        return "msab_xry_container", {"extension": suffix}
    if suffix == ".evtx":
        return "windows_event_log", {"extension": suffix}
    if path.name.upper() in {"SAM", "SYSTEM", "SECURITY", "SOFTWARE", "NTUSER.DAT", "USRCLASS.DAT", "DEFAULT"}:
        return "windows_registry_hive", {"filename": path.name}
    if suffix in {".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".wps", ".et", ".dps", ".doc", ".xls", ".ppt", ".odt", ".ods", ".odp"}:
        return "office_document", {"extension": suffix}
    if suffix == ".hex":
        try:
            from .blockchain_forensics import looks_like_bitcoin_transaction_export
            if looks_like_bitcoin_transaction_export(path):
                return "bitcoin_transaction_export", {"extension": suffix, "detection": "legacy-transaction-lines"}
        except Exception:
            pass
    if suffix in {".uf2", ".hex"}:
        return "firmware_image", {"extension": suffix}
    if suffix in {".bin", ".img", ".fw"} and any(token in path.name.lower() for token in ("firmware", "router", "rootfs", "uimage", "uboot", "iot", "flash")):
        return "firmware_image", {"extension": suffix, "filename_hint": path.name}
    if suffix in {".exe", ".dll", ".sys", ".so", ".elf", ".dylib", ".pyc"}:
        return "program_binary", {"extension": suffix}
    if suffix in {".enc", ".encrypted"}:
        return "ransomware_encrypted_file", {"extension": suffix}
    if suffix in NETWORK_EXTENSIONS:
        return "network_capture", {"extension": suffix}
    if suffix == ".vmx":
        return "vmware_config", {"extension": suffix}
    if suffix in {".vmsn", ".nvram"}:
        return "vmware_checkpoint_metadata", {"extension": suffix}
    if suffix in MEMORY_EXTENSIONS:
        return "memory_image", {"extension": suffix}
    if suffix in DISK_EXTENSIONS:
        if suffix == ".e01":
            stem = path.name[:-4]
            segments = []
            for candidate in sorted(path.parent.iterdir()):
                if not re.fullmatch(re.escape(stem) + r"\.[eE][0-9A-Za-z]{2}", candidate.name):
                    continue
                try:
                    segments.append({"name": candidate.name, "size_bytes": candidate.stat().st_size})
                except OSError:
                    pass
            if len(segments) > 1:
                metadata["ewf_segments"] = segments
                metadata["ewf_segment_count"] = len(segments)
                metadata["ewf_total_segment_bytes"] = sum(item["size_bytes"] for item in segments)
        return "disk_image", {"extension": suffix, **metadata}
    if suffix == ".sql" or lowered_name.endswith(".sql.gz"):
        return "sqldump_database", {"extension": suffix, "compressed": lowered_name.endswith(".sql.gz")}
    if re.fullmatch(r"cache\d{4}\.bin", lowered_name) or re.fullmatch(r"bcache\d*\.bmc", lowered_name):
        return "rdp_bitmap_cache", {"extension": suffix, "detection": "rdp-cache-filename"}
    try:
        with path.open("rb") as handle:
            rdp_head = handle.read(8)
        if rdp_head == b"RDP8bmp\x00":
            return "rdp_bitmap_cache", {"extension": suffix, "detection": "rdp8bmp-signature"}
    except OSError:
        pass
    if suffix == ".fit":
        return "fitness_activity", {"extension": suffix, "detection": "fit-extension"}
    try:
        with path.open("rb") as handle:
            fit_head = handle.read(14)
        if len(fit_head) >= 12 and fit_head[8:12] == b".FIT":
            return "fitness_activity", {"extension": suffix, "detection": "garmin-fit-signature"}
    except OSError:
        pass
    if suffix in {".tlog", ".ulg"}:
        return "drone_log", {"extension": suffix}
    if suffix in {".log", ".asc", ".trc", ".txt"}:
        try:
            from .vehicle import is_probable_can_log
            if is_probable_can_log(path):
                return "vehicle_can_log", {"extension": suffix}
        except Exception:
            pass
        try:
            from .drone import is_probable_dataflash_log
            if is_probable_dataflash_log(path) or "djiflightrecord" in path.name.lower():
                return "drone_log", {"extension": suffix}
        except Exception:
            pass
        if suffix == ".log":
            return "log_file", {"extension": suffix}
    if suffix == ".pdf":
        return "pdf_document", {"extension": suffix}
    if suffix in {".csv", ".tsv"}:
        return "tabular_data", {"extension": suffix}
    if suffix in {".eml", ".emlx", ".mbox", ".msg"}:
        return "email_evidence", {"extension": suffix}
    if suffix in {".pst", ".ost"}:
        return "email_archive", {"extension": suffix}
    if suffix in {".mid", ".midi"}:
        return "midi_file", {"extension": suffix}
    if suffix in MEDIA_EXTENSIONS:
        return "media_file", {"extension": suffix}
    zip_container_suffixes = {".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".jar", ".apk", ".app", ".hap"}
    zip_magic_container = suffix not in zip_container_suffixes and zipfile.is_zipfile(path)
    if suffix in ARCHIVE_EXTENSIONS or zip_magic_container:
        names = archive_names(path)
        metadata["disguised_zip_extension"] = bool(zip_magic_container and suffix not in ARCHIVE_EXTENSIONS)
        metadata["archive_entries_preview"] = names[:100]
        lowered = [name.lower() for name in names]
        if any(name.endswith("manifest.db") for name in lowered):
            return "ios_backup_archive", metadata
        if any(name.startswith("c/users/") or "ntuser.dat" in name or "usrclass.dat" in name or "windows/system32/config/" in name for name in lowered):
            return "archive", metadata
        if any("private/var/db/dslocal/" in name or name.startswith("users/") or "system/library/coreservices/finder.app" in name for name in lowered):
            return "macos_filesystem_archive", metadata
        if any("private/var/mobile/" in name or "private/var/mobile/library/" in name for name in lowered):
            return "ios_filesystem_archive", metadata
        if any(name.endswith("acquisition.json") or name.endswith("backup.ab") or name.endswith("bugreport.zip") for name in lowered):
            return "androidqf_acquisition", metadata
        if any("data/data/" in name or name.endswith("build.prop") for name in lowered):
            return "android_archive", metadata
        if any(name == "report.xml" or name.endswith("/report.xml") or "dbdata/database.db" in name for name in lowered):
            return "cellebrite_ufdr_archive", metadata
        return "archive", metadata
    return "file", {"extension": suffix}


def import_evidence(case_path: str, source_path: str, label: str | None = None, evidence_type_override: str = "") -> dict[str, Any]:
    source = Path(source_path).expanduser().resolve()
    if not source.exists():
        raise FileNotFoundError(f"证据路径不存在：{source}")
    evidence_type, metadata = detect_evidence_type(source)
    if evidence_type_override:
        evidence_type = evidence_type_override
        metadata["evidence_type_override"] = True
    size = path_size(source)
    digest = sha256_file(source) if source.is_file() else sha256_directory(source)
    conn = connect(case_path)
    case_id = get_case_id(conn)
    cur = conn.execute(
        """
        INSERT INTO evidence(case_id, label, path, evidence_type, size_bytes, sha256, imported_at, metadata_json)
        VALUES(?,?,?,?,?,?,?,?)
        """,
        (
            case_id,
            label or source.name,
            str(source),
            evidence_type,
            size,
            digest,
            utc_now(),
            json.dumps(metadata, ensure_ascii=False),
        ),
    )
    conn.commit()
    evidence_id = int(cur.lastrowid)
    audit(conn, "evidence.import", {"evidence_id": evidence_id, "type": evidence_type, "sha256": digest})
    row = conn.execute("SELECT * FROM evidence WHERE id=?", (evidence_id,)).fetchone()
    result = row_to_dict(row)
    result["metadata"] = json.loads(result.pop("metadata_json"))
    return result


def remove_evidence(case_path: str, evidence_id: int) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    conn = connect(case_path)
    try:
        metadata = json.loads(evidence.get("metadata_json") or "{}")
    except (TypeError, ValueError):
        metadata = {}
    metadata["deleted_at"] = utc_now()
    metadata["delete_note"] = "界面移除；原始登记、哈希和历史 artifact 仍保留在案件审计链中"
    conn.execute("UPDATE evidence SET metadata_json=? WHERE id=?", (json.dumps(metadata, ensure_ascii=False), evidence_id))
    conn.commit()
    result = {"evidence_id": evidence_id, "removed": True, "preserved_in_audit": True, "label": evidence.get("label")}
    audit(conn, "evidence.remove", result)
    return result


def verify_evidence(case_path: str, evidence_id: int) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    source = Path(evidence["path"]).expanduser().resolve()
    if not source.exists():
        result = {
            "evidence_id": evidence_id,
            "exists": False,
            "matches": False,
            "expected_sha256": evidence["sha256"],
            "error": f"证据路径不存在：{source}",
        }
    else:
        actual = sha256_file(source) if source.is_file() else sha256_directory(source)
        size = path_size(source)
        result = {
            "evidence_id": evidence_id,
            "exists": True,
            "matches": actual == evidence["sha256"] and size == int(evidence["size_bytes"]),
            "hash_matches": actual == evidence["sha256"],
            "size_matches": size == int(evidence["size_bytes"]),
            "expected_sha256": evidence["sha256"],
            "actual_sha256": actual,
            "expected_size_bytes": int(evidence["size_bytes"]),
            "actual_size_bytes": size,
        }
    conn = connect(case_path)
    audit(conn, "evidence.verify", result)
    return result


def list_evidence(case_path: str, include_removed: bool = False) -> list[dict[str, Any]]:
    conn = connect(case_path)
    rows = conn.execute("SELECT * FROM evidence ORDER BY id DESC LIMIT 500").fetchall()
    output = []
    for row in rows:
        item = row_to_dict(row)
        try:
            metadata = json.loads(item.get("metadata_json") or "{}")
        except (TypeError, ValueError):
            metadata = {}
        if metadata.get("deleted_at") and not include_removed:
            continue
        item["removed"] = bool(metadata.get("deleted_at"))
        output.append(item)
    return output


def get_evidence(case_path: str, evidence_id: int) -> dict[str, Any]:
    conn = connect(case_path)
    row = conn.execute("SELECT * FROM evidence WHERE id=?", (evidence_id,)).fetchone()
    if not row:
        raise ValueError(f"证据不存在：{evidence_id}")
    return row_to_dict(row)

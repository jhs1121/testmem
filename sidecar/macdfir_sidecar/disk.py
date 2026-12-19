from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import zipfile
import sys
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .ext4_forensics import looks_like_ext4_at_offset, looks_like_ext4_image, scan_ext4_image
from .jobs import create_job, update_job
from .toolchain import install_marker, load_manifests, venv_python

FLS_LINE = re.compile(r"^(\S+)\s+(\*\s+)?([0-9][0-9-]*):\s*(.+)$")
PARTITION_LINE = re.compile(r"^\s*\d+:\s+\d+:\d+\s+(\d+)\s+\d+\s+\d+\s+(.+)$")


def sleuthkit_image() -> str:
    manifest = load_manifests().get("sleuthkit", {})
    configured = str(manifest.get("install", {}).get("image") or "macdfir/sleuthkit:4.12")
    state_path = install_marker("sleuthkit")
    if state_path.exists():
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
            return str(state.get("image") or state.get("install_path") or configured)
        except json.JSONDecodeError:
            pass
    return configured


def docker_run(evidence_path: Path, args: list[str], timeout: int = 1800, binary: bool = False) -> subprocess.CompletedProcess:
    if not evidence_path.is_file():
        raise RuntimeError("磁盘镜像分析当前要求证据是单个镜像文件")
    command = [
        "docker", "run", "--rm",
        "-v", f"{evidence_path.parent}:/evidence:ro",
        sleuthkit_image(),
        *args,
    ]
    completed = subprocess.run(command, capture_output=True, timeout=timeout)
    if not binary:
        completed.stdout = (completed.stdout or b"").decode("utf-8", errors="replace")
        completed.stderr = (completed.stderr or b"").decode("utf-8", errors="replace")
    return completed


def evidence_container_path(evidence_path: Path) -> str:
    return f"/evidence/{evidence_path.name}"


def parse_partitions(mmls_output: str) -> list[dict[str, Any]]:
    partitions = []
    for line in mmls_output.splitlines():
        tokens = line.split()
        parsed_modern = False
        if len(tokens) >= 6 and tokens[0].rstrip(":").isdigit() and not ("meta" in tokens[1].lower() or "-------" in tokens[1]):
            numeric_index = 2 if len(tokens) > 4 else 1
            if len(tokens) > numeric_index + 2 and all(token.isdigit() for token in tokens[numeric_index:numeric_index + 3]):
                start, end, length = (int(tokens[numeric_index]), int(tokens[numeric_index + 1]), int(tokens[numeric_index + 2]))
                description = " ".join(tokens[numeric_index + 3:]) or "filesystem partition"
                if end > start and length > 0 and "unallocated" not in description.lower():
                    partitions.append({"offset_sectors": start, "end_sector": end, "length_sectors": length, "description": description.strip(), "raw": line.strip()})
                    parsed_modern = True
        if parsed_modern:
            continue
        legacy = PARTITION_LINE.match(line)
        if legacy:
            start, description = legacy.groups()
            partitions.append({"offset_sectors": int(start), "description": description.strip(), "raw": line.strip()})
            continue
    return partitions


def parse_fls(output: str, partition_offset: int, max_rows: int) -> list[dict[str, Any]]:
    rows = []
    for line in output.splitlines():
        match = FLS_LINE.match(line.strip())
        if not match:
            continue
        entry_type, deleted_marker, inode, path = match.groups()
        name = path.strip()
        if name in {".", ".."}:
            continue
        type_parts = inode.split("-")
        parsed_entry_type = "directory" if entry_type.startswith("d/") or entry_type.endswith("/d") else "file" if entry_type.startswith("r/") or entry_type.endswith("/r") else entry_type
        if ":" in name and len(type_parts) >= 3 and type_parts[-2] == "128":
            parsed_entry_type = "file"
        rows.append({
            "partition_offset": partition_offset,
            "entry_type": parsed_entry_type,
            "inode": inode.split("-", 1)[0],
            "inode_detail": inode,
            "deleted": bool(deleted_marker),
            "path": name if name.startswith("/") else f"/{name}",
            "name": name.rsplit("/", 1)[-1],
        })
        if len(rows) >= max_rows:
            break
    return rows



def analyze_extended_partition_chain(image_path: Path, max_chain: int = 4096) -> list[dict[str, Any]]:
    """Decode hidden bitstreams carried by extended-partition boot flags.

    Extended boot records form a linked list. Most forensic tools treat them as
    container metadata, but CTF/anti-forensic samples can use the active/boot
    indicator bit of each logical partition as an ordered covert channel.
    """
    try:
        size = image_path.stat().st_size
        with image_path.open("rb") as handle:
            mbr = handle.read(512)
            if len(mbr) < 512 or mbr[510:512] != b"\x55\xaa":
                return []
            rows = []
            for slot in range(4):
                entry = mbr[446 + slot * 16:446 + (slot + 1) * 16]
                ptype = entry[4]
                if ptype not in {0x05, 0x0F, 0x85}:
                    continue
                extended_start = int.from_bytes(entry[8:12], "little")
                extended_size = int.from_bytes(entry[12:16], "little")
                if not extended_start or not extended_size:
                    continue
                chain = []
                seen = set()
                ebr_sector = extended_start
                while ebr_sector and ebr_sector not in seen and len(chain) < max_chain and ebr_sector * 512 + 512 <= size:
                    seen.add(ebr_sector)
                    handle.seek(ebr_sector * 512)
                    ebr = handle.read(512)
                    if len(ebr) < 512:
                        break
                    first = ebr[446:462]
                    second = ebr[462:478]
                    bootable = first[0] == 0x80
                    own_type = first[4]
                    next_type = second[4]
                    next_relative = int.from_bytes(second[8:12], "little")
                    chain.append({
                        "ebr_sector": ebr_sector,
                        "bootable": bootable,
                        "partition_type": hex(own_type),
                        "signature": ebr[510:512] == b"\x55\xaa",
                        "next_type": hex(next_type),
                        "next_relative": next_relative,
                    })
                    if next_type not in {0x05, 0x0F, 0x85} or not next_relative:
                        break
                    ebr_sector = extended_start + next_relative
                if len(chain) >= 8:
                    bits = "".join("1" if item["bootable"] else "0" for item in chain)
                    payload = int(bits[:len(bits) // 8 * 8], 2).to_bytes(len(bits) // 8, "big") if len(bits) >= 8 else b""
                    printable = sum(byte in b"\t\n\r" or 32 <= byte < 127 for byte in payload)
                    flags = [match.group(0).decode("ascii", "replace") for match in re.finditer(rb"[A-Za-z0-9_]{2,32}\{[A-Za-z0-9_!@#$%^&*+=:;,.?/\\|-]{4,160}\}", payload)]
                    rows.append({
                        "kind": "extended_partition_chain",
                        "extended_start_sector": extended_start,
                        "extended_size_sectors": extended_size,
                        "chain_length": len(chain),
                        "active_count": sum(1 for item in chain if item["bootable"]),
                        "signature_count": sum(1 for item in chain if item["signature"]),
                        "boot_bitstream": bits[:4096],
                        "decoded_bytes_hex": payload.hex(),
                        "decoded_ascii_preview": payload.decode("utf-8", "replace") if printable / max(1, len(payload)) >= 0.7 else "",
                        "flag_candidates": flags,
                        "chain_preview": chain[:80],
                    })
            return rows
    except OSError:
        return []


def scan_orphaned_filesystem_offsets(image_path: Path, existing_offsets: set[int], max_scan_bytes: int = 1024 * 1024 * 1024, allocated_extents: list[tuple[int, int]] | None = None) -> list[dict[str, Any]]:
    """Find filesystem signatures in unallocated space after partition-table loss.

    This is not a replacement for partition recovery: it only proposes aligned
    candidate offsets, which are then validated by Sleuth Kit fls. Ext backup
    superblocks may produce a few false candidates; those fail fast and are
    recorded as partition errors rather than evidence.
    """
    candidates: list[dict[str, Any]] = []
    seen: set[int] = set()
    try:
        size = image_path.stat().st_size
    except OSError:
        return candidates
    scan_size = min(size, max_scan_bytes)
    if scan_size < 4096:
        return candidates
    chunk_size = 8 * 1024 * 1024
    overlap = 131072
    absolute_start = 0
    try:
        with image_path.open("rb") as handle:
            while absolute_start < scan_size:
                handle.seek(absolute_start)
                data = handle.read(min(chunk_size + overlap, scan_size - absolute_start + overlap))
                if not data:
                    break
                base = absolute_start
                searches = [
                    (b"NTFS    ", -3, "ntfs"),
                    (b"\x53\xef", -1080, "ext"),
                    (b"XFSB", 0, "xfs"),
                ]
                for magic, delta, filesystem in searches:
                    position = 0
                    while True:
                        position = data.find(magic, position)
                        if position < 0:
                            break
                        absolute = base + position + delta
                        if absolute >= 0 and absolute % 512 == 0 and absolute < scan_size:
                            sector = absolute // 512
                            inside_allocated = False
                            backup_boot_sector = False
                            for start_extent, end_extent in allocated_extents or []:
                                if start_extent <= sector <= end_extent:
                                    inside_allocated = True
                                    # NTFS stores a backup boot sector in the final sector of
                                    # the volume. It is normal filesystem metadata, not a lost
                                    # partition boundary, even when it sits adjacent to unallocated space.
                                    backup_boot_sector = filesystem == "ntfs" and sector == end_extent
                                    break
                            if sector not in existing_offsets and sector not in seen and not inside_allocated:
                                seen.add(sector)
                                candidates.append({"offset_sectors": sector, "description": f"recovered unallocated {filesystem} filesystem candidate", "raw": "signature-scan"})
                            elif backup_boot_sector:
                                seen.add(sector)
                        position += 1
                        if len(candidates) >= 24:
                            return candidates
                if base + len(data) >= scan_size:
                    break
                absolute_start += chunk_size
    except OSError:
        return candidates
    candidates.sort(key=lambda row: int(row["offset_sectors"]))
    return candidates[:24]


def inspect_virtual_disk_metadata(evidence_path: Path, timeout: int = 30) -> dict[str, Any]:
    qemu = shutil.which("qemu-img")
    if not qemu:
        return {"inspection_error": "qemu-img unavailable"}
    try:
        completed = subprocess.run([qemu, "info", "--output=json", str(evidence_path)], capture_output=True, text=True, timeout=timeout)
    except Exception as exc:
        return {"inspection_error": str(exc)[:300]}
    if completed.returncode != 0:
        return {"inspection_error": (completed.stderr or completed.stdout or "qemu-img info failed").strip()[:500]}
    try:
        parsed = json.loads(completed.stdout or "{}")
    except json.JSONDecodeError:
        return {"inspection_error": "invalid qemu-img info JSON"}
    result = {
        "qemu_format": parsed.get("format"),
        "virtual_size": parsed.get("virtual-size"),
        "actual_size": parsed.get("actual-size"),
        "cluster_size": parsed.get("cluster-size"),
        "encrypted": parsed.get("encrypted"),
        "dirty_flag": parsed.get("dirty-flag"),
        "backing_filename": parsed.get("backing-filename") or (parsed.get("full-backing-filename")),
        "full_backing_filename": parsed.get("full-backing-filename"),
    }
    format_specific = parsed.get("format-specific") or {}
    if isinstance(format_specific, dict):
        data = format_specific.get("data") or {}
        if isinstance(data, dict):
            result["format_specific_type"] = format_specific.get("type")
            result["create_type"] = data.get("create-type") or data.get("compat") or data.get("compression-type")
            result["corrupt"] = data.get("corrupt")
    return {key: value for key, value in result.items() if value not in {None, ""}}


def analysis_image_path(case_path: str, evidence_path: Path, evidence_id: int, timeout: int = 1800) -> tuple[Path, dict[str, Any]]:
    root = Path(case_path).expanduser().resolve()
    if re.search(r"\.001$", evidence_path.name.lower()) and evidence_path.suffix.lower() not in {".e01", ".ex01", ".l01", ".lx01"}:
        cache_dir = root / "cache" / "multipart-raw"
        cache_dir.mkdir(parents=True, exist_ok=True)
        target = cache_dir / f"evidence-{evidence_id}.raw"
        base = evidence_path.name[:-4]
        segments = [p for p in sorted(evidence_path.parent.glob(base + ".*")) if re.fullmatch(re.escape(base) + r"\.\d{3}", p.name)]
        if len(segments) < 2:
            return evidence_path, {"converted": False}
        if target.exists() and target.stat().st_size > 0:
            return target, {"converted": True, "multipart_raw": True, "segments": len(segments), "cache_path": str(target), "cached": True, "size_bytes": target.stat().st_size}
        with target.open("wb") as output:
            copied = 0
            for segment in segments:
                with segment.open("rb") as source:
                    while chunk := source.read(8 * 1024 * 1024):
                        output.write(chunk)
                        copied += len(chunk)
        return target, {"converted": True, "multipart_raw": True, "segments": len(segments), "cache_path": str(target), "cached": False, "size_bytes": copied}
    if evidence_path.suffix.lower() in {".vhd", ".vhdx", ".vmdk", ".qcow2"}:
        cache_dir = root / "cache" / "virtual-disk"
        cache_dir.mkdir(parents=True, exist_ok=True)
        target = cache_dir / f"evidence-{evidence_id}.raw"
        disk_info = inspect_virtual_disk_metadata(evidence_path)
        if target.exists() and target.stat().st_size > 0:
            return target, {"converted": True, "virtual_disk": True, "cache_path": str(target), "cached": True, "size_bytes": target.stat().st_size, "virtual_disk_info": disk_info, "manual_next_step": "Raw bytes are a converted analysis cache, not the original virtual-disk container. Preserve the source VHD/VHDX/VMDK/QCOW2 plus any backing/extent files; qemu format/backing metadata in this row is required for provenance."}
        qemu = shutil.which("qemu-img")
        if qemu:
            completed = subprocess.run([qemu, "convert", "-O", "raw", str(evidence_path), str(target)], capture_output=True, text=True, timeout=timeout)
        else:
            completed = subprocess.run([
                "docker", "run", "--rm",
                "-v", f"{evidence_path.parent}:/evidence:ro",
                "-v", f"{cache_dir}:/out",
                sleuthkit_image(),
                "qemu-img", "convert", "-O", "raw", f"/evidence/{evidence_path.name}", f"/out/{target.name}",
            ], capture_output=True, text=True, timeout=timeout)
        if completed.returncode != 0 or not target.exists() or target.stat().st_size == 0:
            raise RuntimeError((completed.stderr or completed.stdout or "虚拟磁盘转换失败").strip()[-1000:])
        return target, {"converted": True, "virtual_disk": True, "cache_path": str(target), "cached": False, "size_bytes": target.stat().st_size, "virtual_disk_info": disk_info, "manual_next_step": "Raw bytes are a converted analysis cache, not the original virtual-disk container. Preserve the source VHD/VHDX/VMDK/QCOW2 plus any backing/extent files; qemu format/backing metadata in this row is required for provenance."}
    if evidence_path.suffix.lower() not in {".e01", ".ex01", ".l01", ".lx01"}:
        return evidence_path, {"converted": False}
    cache_dir = root / "cache" / "ewf"
    cache_dir.mkdir(parents=True, exist_ok=True)
    target_base = cache_dir / f"evidence-{evidence_id}"
    target = cache_dir / f"evidence-{evidence_id}.raw"
    if target.exists() and target.stat().st_size > 0:
        return target, {"converted": True, "cache_path": str(target), "cached": True, "size_bytes": target.stat().st_size}
    command = [
        "docker", "run", "--rm",
        "-v", f"{evidence_path.parent}:/evidence:ro",
        "-v", f"{cache_dir}:/out",
        sleuthkit_image(),
        "ewfexport", "-u", "-q", "-f", "raw", "-t", f"/out/{target_base.name}", f"/evidence/{evidence_path.name}",
    ]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    if completed.returncode != 0 or not target.exists() or target.stat().st_size == 0:
        raise RuntimeError((completed.stderr or completed.stdout or "EWF 转换失败").strip()[-1000:])
    return target, {"converted": True, "cache_path": str(target), "cached": False, "size_bytes": target.stat().st_size}

APFS_RUNNER = r"""
import datetime as dt
import json
import sys

import pyfsapfs

image_path, output_path, max_rows_text = sys.argv[1], sys.argv[2], int(sys.argv[3])
rows = []
errors = []


def iso(value):
    try:
        if isinstance(value, dt.datetime):
            return value.isoformat() + ("Z" if value.tzinfo is None else "")
    except Exception:
        pass
    return None


def safe(callable_obj, default=None):
    try:
        return callable_obj()
    except Exception:
        return default


def walk(entry, volume_index, volume_name, path):
    if len(rows) >= max_rows_text:
        return
    name = safe(entry.get_name, "") or ""
    identifier = safe(entry.get_identifier, 0) or 0
    mode = safe(entry.get_file_mode, 0) or 0
    subcount = safe(entry.get_number_of_sub_file_entries, 0) or 0
    is_directory = bool(subcount) or (mode & 0o170000) == 0o040000
    if path != "/":
        rows.append({
            "partition_offset": 0,
            "entry_type": "directory" if is_directory else "file",
            "inode": f"apfs-{volume_index}-{identifier}",
            "inode_detail": str(identifier),
            "deleted": False,
            "path": path,
            "name": path.rsplit("/", 1)[-1],
            "size_bytes": safe(entry.get_size, 0) or 0,
            "created_at": iso(safe(entry.get_creation_time)),
            "modified_at": iso(safe(entry.get_modification_time)),
            "accessed_at": iso(safe(entry.get_access_time)),
            "changed_at": iso(safe(entry.get_inode_change_time)),
            "filesystem": "apfs",
            "volume": volume_name,
        })
    if is_directory and len(rows) < max_rows_text:
        for index in range(subcount):
            try:
                child = entry.get_sub_file_entry(index)
            except Exception:
                continue
            child_name = safe(child.get_name, "") or f"entry-{index}"
            child_path = (path.rstrip("/") + "/" + child_name) if path != "/" else "/" + volume_name + "/" + child_name
            walk(child, volume_index, volume_name, child_path)
            if len(rows) >= max_rows_text:
                break


try:
    container = pyfsapfs.container()
    container.open(image_path)
    for volume_index in range(container.number_of_volumes):
        volume = container.get_volume(volume_index)
        volume_name = safe(volume.get_name, f"volume-{volume_index}") or f"volume-{volume_index}"
        try:
            root = volume.get_root_directory()
        except Exception as exc:
            errors.append(f"APFS volume {volume_index}: {exc}")
            continue
        walk(root, volume_index, volume_name, "/")
        if len(rows) >= max_rows_text:
            break
    container.close()
except Exception as exc:
    errors.append(str(exc))

with open(output_path, "w", encoding="utf-8") as handle:
    for row in rows:
        handle.write(json.dumps(row, ensure_ascii=False) + "\n")
print(json.dumps({"rows": len(rows), "errors": errors}, ensure_ascii=False))
"""


def scan_apfs_rows(analysis_path: Path, max_rows: int, timeout: int = 600) -> tuple[list[dict[str, Any]], list[str], str | None]:
    python = venv_python("apfs-tools")
    if not python.exists():
        return [], ["APFS 解析组件未安装"], None
    with tempfile.TemporaryDirectory(prefix="macdfir-apfs-") as temp_dir:
        temp_path = Path(temp_dir)
        runner_path = temp_path / "apfs_runner.py"
        rows_path = temp_path / "rows.jsonl"
        runner_path.write_text(APFS_RUNNER, encoding="utf-8")
        try:
            completed = subprocess.run(
                [str(python), str(runner_path), str(analysis_path), str(rows_path), str(max_rows)],
                text=True,
                capture_output=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            return [], [f"APFS 解析超过 {timeout} 秒"], None
        rows = []
        if rows_path.exists():
            with rows_path.open("r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    try:
                        rows.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
        errors = []
        try:
            summary = json.loads((completed.stdout or "").strip().splitlines()[-1]) if completed.stdout.strip() else {}
            errors.extend(str(item) for item in summary.get("errors", []))
        except Exception:
            pass
        if completed.returncode != 0:
            errors.append((completed.stderr or completed.stdout or "APFS 解析失败").strip()[-500:])
        return rows, errors, completed.stderr or None


def qnxprobe_script() -> Path:
    return Path(__file__).resolve().parents[1] / "vendor" / "qnxprobe" / "qnxprobe.py"


def run_qnxprobe_enrichment(image_path: Path, output_dir: Path, timeout: int = 900, extract_limit_bytes: int = 512 * 1024 * 1024) -> dict[str, Any]:
    script = qnxprobe_script()
    result: dict[str, Any] = {"attempted": False, "rows": 0, "volume_count": 0, "errors": []}
    if not script.exists() or not image_path.is_file():
        return result
    result["attempted"] = True
    zip_path = output_dir / "qnxprobe_extract.zip"
    report_path = output_dir / "qnxprobe.stdout.txt"
    stderr_path = output_dir / "qnxprobe.stderr.txt"
    size_bytes = image_path.stat().st_size
    try:
        if size_bytes <= extract_limit_bytes:
            command = [sys.executable, str(script), "--extract", str(zip_path), str(image_path)]
        else:
            command = [sys.executable, str(script), "--list", "--depth", "3", "--list-max", "2000", str(image_path)]
        completed = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
        report_path.write_text(completed.stdout or "", encoding="utf-8", errors="replace")
        stderr_path.write_text(completed.stderr or "", encoding="utf-8", errors="replace")
        result["returncode"] = completed.returncode
        if completed.returncode != 0:
            result["errors"].append((completed.stderr or completed.stdout or "qnxprobe failed")[-800:])
    except subprocess.TimeoutExpired:
        result["errors"].append(f"qnxprobe exceeded {timeout} seconds")
        return result
    except Exception as exc:
        result["errors"].append(str(exc)[:800])
        return result

    volume_rows: list[dict[str, Any]] = []
    file_rows: list[dict[str, Any]] = []
    volumes_path = output_dir / "qnxprobe_volumes.jsonl"
    files_path = output_dir / "qnxprobe_files.jsonl"
    if zip_path.exists():
        try:
            with zipfile.ZipFile(zip_path) as archive:
                try:
                    metadata = json.loads(archive.read("volumes.json").decode("utf-8", "replace"))
                    for volume in metadata.get("volumes") or []:
                        volume_rows.append({"record_type": "qnxprobe_volume", **volume, "manual_next_step": "qnxprobe extracted this filesystem into qnxprobe_extract.zip with byte-preserving paths and provenance. Use volumes.json inside the zip and this JSONL row to map extracted files back to the source image/LBA before manual analysis."})
                except Exception as exc:
                    result["errors"].append(f"volumes.json parse: {str(exc)[:300]}")
                for info in archive.infolist():
                    if info.filename == "volumes.json" or info.is_dir():
                        continue
                    parts = info.filename.split("/", 1)
                    file_rows.append({
                        "record_type": "qnxprobe_extracted_file",
                        "volume": parts[0] if len(parts) > 1 else "",
                        "path": "/" + (parts[1] if len(parts) > 1 else info.filename),
                        "zip_member": info.filename,
                        "size_bytes": info.file_size,
                        "compressed_bytes": info.compress_size,
                        "crc32": f"{info.CRC:08x}",
                        "modified": str(info.date_time),
                        "extracted_zip": str(zip_path),
                        "manual_next_step": "File bytes are available inside qnxprobe_extract.zip. The zip member path, volume, CRC32 and size are provenance for manual continuation; qnxprobe is a logical filesystem reader, not proof of original allocation timestamps.",
                    })
        except Exception as exc:
            result["errors"].append(f"extract zip parse: {str(exc)[:500]}")
    for path, rows in [(volumes_path, volume_rows), (files_path, file_rows)]:
        with path.open("w", encoding="utf-8") as handle:
            for row in rows:
                handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
    handoff = {
        "source_image": str(image_path),
        "source_size_bytes": size_bytes,
        "qnxprobe_zip": str(zip_path) if zip_path.exists() else "",
        "extracted_files": len(file_rows),
        "volumes": volume_rows,
        "limit": "Extraction attempted only for images up to 512 MiB; larger images receive list-mode output unless manually rerun with qnxprobe.",
        "suggested_next_steps": ["Open qnxprobe_extract.zip and inspect recovered files directly.", "Use qnxprobe.stdout.txt to see detected filesystem types, offsets, labels and volumes the Sleuth Kit may not support.", "For QNX/embedded flash/XFS/Btrfs/F2FS/ReFS/HFS+ cases, treat qnxprobe output as the primary logical handoff and preserve the original image hash."],
    }
    (output_dir / "qnxprobe_analyst_handoff.json").write_text(json.dumps(handoff, ensure_ascii=False, indent=2), encoding="utf-8")
    (output_dir / "qnxprobe_analyst_handoff.md").write_text("# qnxprobe analyst handoff\n\n" + "\n".join(f"- {step}" for step in handoff["suggested_next_steps"]) + f"\n\nExtracted files: {len(file_rows)}; volumes: {len(volume_rows)}\n", encoding="utf-8")
    result.update({"rows": len(file_rows), "volume_count": len(volume_rows), "zip_path": str(zip_path) if zip_path.exists() else "", "volumes_path": str(volumes_path), "files_path": str(files_path), "handoff_path": str(output_dir / "qnxprobe_analyst_handoff.md")})
    return result


def parse_vshadowinfo(output: str, partition_offset_bytes: int) -> list[dict[str, Any]]:
    stores: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in output.splitlines():
        stripped = line.strip()
        if stripped.startswith("Store:"):
            if current:
                stores.append(current)
            current = {"store_index": len(stores) + 1, "partition_offset_bytes": partition_offset_bytes}
            continue
        if current is None or ":" not in stripped:
            continue
        key, value = stripped.split(":", 1)
        key = key.strip().lower().replace(" ", "_")
        value = value.strip()
        if key in {"identifier", "shadow_copy_set_id", "creation_time", "shadow_copy_id", "volume_size", "attribute_flags"}:
            current[key] = value
    if current:
        stores.append(current)
    return stores


def scan_vss_metadata(analysis_path: Path, output_dir: Path, partition_results: list[dict[str, Any]], timeout: int = 90) -> dict[str, Any]:
    output_dir.mkdir(exist_ok=True)
    rows: list[dict[str, Any]] = []
    errors: list[str] = []
    attempted = 0
    for partition_index, partition in enumerate(partition_results[:8]):
        try:
            sector = int(partition.get("offset_sectors") or 0)
        except Exception:
            continue
        offset_bytes = sector * 512
        attempted += 1
        try:
            completed = docker_run(analysis_path, ["vshadowinfo", "-o", str(offset_bytes), evidence_container_path(analysis_path)], timeout=timeout)
        except FileNotFoundError:
            errors.append("vshadowinfo unavailable in sleuthkit toolchain")
            break
        except subprocess.TimeoutExpired:
            errors.append(f"partition {sector}: vshadowinfo timeout")
            continue
        (output_dir / f"vshadowinfo-{partition_index}.stdout.txt").write_text(completed.stdout or "", encoding="utf-8", errors="replace")
        (output_dir / f"vshadowinfo-{partition_index}.stderr.txt").write_text(completed.stderr or "", encoding="utf-8", errors="replace")
        stores = parse_vshadowinfo(completed.stdout or "", offset_bytes) if completed.returncode == 0 else []
        for store in stores:
            rows.append({
                "kind": "vss_store",
                **store,
                "source_image": str(analysis_path),
                "volume_offset_sectors": sector,
                "manual_next_step": "Volume Shadow Copy metadata proves snapshot stores exist. MacDFIR attempts a selective read-only vshadowmount reconstruction, but analysts can manually mount the snapshot with vshadowmount/libvshadow in a controlled forensic environment and run full filesystem/timeline analysis on each vssN block device; never boot or write to the source image.",
            })
    handoff_path = output_dir / "vss_analyst_handoff.md"
    lines = [
        "# Volume Shadow Copy Analyst Handoff",
        "",
        f"- snapshot stores detected: {len(rows)}",
        f"- partitions probed: {attempted}",
        "",
        "These rows are metadata leads, not reconstructed historical file contents. Manual continuation: mount the image read-only with `vshadowmount -o <partition_offset_bytes>`, inspect the exposed `vss1`, `vss2`, ... block devices, then compare deleted/changed files and timestamps against the live volume.",
        "",
    ]
    for row in rows:
        lines.extend([
            f"## Store {row.get('store_index')}",
            f"- creation time: `{row.get('creation_time', '')}`",
            f"- shadow copy id: `{row.get('shadow_copy_id', '')}`",
            f"- shadow copy set id: `{row.get('shadow_copy_set_id', '')}`",
            f"- volume offset bytes: `{row.get('partition_offset_bytes', '')}`",
            f"- volume size: `{row.get('volume_size', '')}`",
            f"- suggested mount: `vshadowmount -o {row.get('partition_offset_bytes', 0)} <image.raw> /mnt/vss`",
            "",
        ])
    handoff_path.write_text("\n".join(lines), encoding="utf-8")
    rows_path = output_dir / "vss_stores.jsonl"
    rows_path.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows), encoding="utf-8")
    return {"attempted": attempted, "stores": len(rows), "rows": rows, "rows_path": str(rows_path), "metadata_handoff_path": str(handoff_path), "errors": errors}

def vss_user_file_candidate(row: dict[str, Any]) -> bool:
    path = str(row.get("path") or "")
    lowered = path.lower()
    if row.get("entry_type") != "file" or not path or path.startswith("/$") or "/$orphanfiles" in lowered:
        return False
    if lowered.startswith("/system volume information/") or lowered.startswith("/$extend/"):
        return False
    if ":" in str(row.get("name") or ""):
        return False
    return bool(re.fullmatch(r"\d+(?:-\d+)*", str(row.get("inode_detail") or "")))


def vss_candidate_priority(row: dict[str, Any]) -> tuple[int, str]:
    path = str(row.get("path") or "").lower()
    extension = Path(path).suffix.lower()
    priority = 5
    if any(token in path for token in ("/users/", "/documents", "/desktop", "/downloads", "password", "secret", "flag", "note")):
        priority = 0
    elif extension in {".txt", ".csv", ".json", ".xml", ".log", ".ini", ".conf", ".doc", ".docx", ".xls", ".xlsx", ".pdf", ".png", ".jpg", ".jpeg", ".zip", ".7z", ".rar", ".sqlite", ".db"}:
        priority = 1
    elif extension in {".exe", ".dll", ".sys", ".bat", ".ps1", ".lnk", ".dat", ".evt", ".evtx"}:
        priority = 2
    elif row.get("deleted"):
        priority = 3
    return (priority, path)


def analyze_vss_snapshots(analysis_path: Path, output_dir: Path, vss_rows: list[dict[str, Any]], live_rows: list[dict[str, Any]], timeout: int = 900, max_paths: int = 100, max_file_bytes: int = 1024 * 1024) -> dict[str, Any]:
    """Mount VSS stores read-only and produce selective snapshot file evidence.

    Extraction is deliberately selective: forensic triage should not clone every
    historical volume. The exports and hashes are manual-continuation evidence,
    while the handoff preserves exact vshadowmount/icat provenance for full
    follow-up acquisition.
    """
    if not vss_rows:
        return {"attempted": False, "snapshots": 0, "errors": []}
    output_dir.mkdir(exist_ok=True)
    by_partition: dict[int, list[dict[str, Any]]] = {}
    for row in vss_rows:
        try:
            by_partition.setdefault(int(row.get("partition_offset_bytes") or 0), []).append(row)
        except Exception:
            pass
    if not by_partition:
        return {"attempted": False, "snapshots": 0, "errors": ["no partition offset in VSS metadata"]}
    offset_bytes, store_rows = sorted(by_partition.items(), key=lambda item: len(item[1]), reverse=True)[0]
    snapshot_count = len(store_rows)
    sector_offset = offset_bytes // 512
    container_path = evidence_container_path(analysis_path)

    list_script = output_dir / "vss_list.sh"
    list_lines = ["set +e", "mkdir -p /mnt/vss", f"vshadowmount -o {offset_bytes} {shlex.quote(container_path)} /mnt/vss", "rc=$?", "if [ $rc -ne 0 ]; then echo mount_failed:$rc >&2; exit $rc; fi"]
    for index in range(1, snapshot_count + 1):
        list_lines.append(f"fls -pr /mnt/vss/vss{index} > /out/vss{index}.fls 2>/out/vss{index}.fls.err")
    list_lines.append("umount /mnt/vss 2>/dev/null")
    list_script.write_text("\n".join(list_lines) + "\n", encoding="utf-8")

    docker_command = [
        "docker", "run", "--rm",
        "--cap-add", "SYS_ADMIN",
        "--security-opt", "apparmor=unconfined",
        "--security-opt", "seccomp=unconfined",
        "--device", "/dev/fuse",
        "-v", f"{analysis_path.parent}:/evidence:ro",
        "-v", f"{output_dir}:/out",
        sleuthkit_image(),
        "sh", "/out/vss_list.sh",
    ]
    errors: list[str] = []
    try:
        completed = subprocess.run(docker_command, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"attempted": True, "snapshots": 0, "errors": [f"vshadowmount listing exceeded {timeout}s"]}
    (output_dir / "vss_list.stdout.txt").write_text(completed.stdout or "", encoding="utf-8", errors="replace")
    (output_dir / "vss_list.stderr.txt").write_text(completed.stderr or "", encoding="utf-8", errors="replace")
    if completed.returncode != 0:
        return {"attempted": True, "snapshots": 0, "errors": [(completed.stderr or completed.stdout or "vshadowmount failed")[-800:]]}

    versions: dict[str, list[dict[str, Any]]] = {"live": [dict(row) for row in live_rows if int(row.get("partition_offset", -1)) == sector_offset]}
    snapshot_file_rows: list[dict[str, Any]] = []
    for index in range(1, snapshot_count + 1):
        fls_path = output_dir / f"vss{index}.fls"
        parsed = parse_fls(fls_path.read_text(encoding="utf-8", errors="replace") if fls_path.exists() else "", sector_offset, 100000)
        versions[f"vss{index}"] = parsed
        creation_time = str(store_rows[index - 1].get("creation_time") or "") if index <= len(store_rows) else ""
        for row in parsed:
            snapshot_file_rows.append({**row, "kind": "vss_file_entry", "snapshot": f"vss{index}", "snapshot_creation_time": creation_time, "manual_next_step": "This path existed in the reconstructed point-in-time view. Validate content by comparing the exported hash/content across live and sibling snapshots before drawing deletion/modification conclusions."})

    path_versions: dict[str, dict[str, dict[str, Any]]] = {}
    for version, rows in versions.items():
        for row in rows:
            if row.get("entry_type") != "file":
                continue
            path_versions.setdefault(str(row.get("path") or ""), {})[version] = row

    all_candidates: dict[str, dict[str, Any]] = {}
    for path, versions_for_path in path_versions.items():
        best = min((row for row in versions_for_path.values() if vss_user_file_candidate(row)), key=vss_candidate_priority, default=None)
        if best:
            all_candidates[path] = best
    selected_paths = [path for path, row in sorted(all_candidates.items(), key=lambda item: vss_candidate_priority(item[1]))[:max_paths]]

    extract_script = output_dir / "vss_extract.sh"
    extract_lines = ["set +e", "mkdir -p /mnt/vss", f"vshadowmount -o {offset_bytes} {shlex.quote(container_path)} /mnt/vss", "rc=$?", "if [ $rc -ne 0 ]; then echo mount_failed:$rc >&2; exit $rc; fi"]
    export_manifest: list[dict[str, Any]] = []
    for path in selected_paths:
        for version, row in sorted(path_versions.get(path, {}).items()):
            if version == "live":
                source = container_path
                prefix_args = f"-o {sector_offset}"
            elif version.startswith("vss"):
                source = f"/mnt/vss/{version}"
                prefix_args = ""
            else:
                continue
            safe_rel = "/".join(part.replace("\\", "_").replace(";", "_") for part in path.split("/") if part not in {"", ".", ".."})
            if not safe_rel:
                continue
            target = f"/out/vss_exports/{version}/{safe_rel}"
            inode = str(row.get("inode_detail") or "")
            if not re.fullmatch(r"\d+(?:-\d+)*", inode):
                continue
            extract_lines.append("mkdir -p " + shlex.quote(str(Path(target).parent)))
            extract_lines.append(f"icat {prefix_args} {shlex.quote(source)} {inode} 2>/dev/null | head -c {max_file_bytes + 1} > {shlex.quote(target)}")
            export_manifest.append({"snapshot": version, "path": path, "inode_detail": inode, "container_target": target, "host_relative": target.replace("/out/", "", 1), "truncated_at_bytes": max_file_bytes})
    extract_lines.append("umount /mnt/vss 2>/dev/null")
    extract_script.write_text("\n".join(extract_lines) + "\n", encoding="utf-8")
    docker_command[-1] = "/out/vss_extract.sh"
    try:
        extracted = subprocess.run(docker_command, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        errors.append(f"vshadowmount extraction exceeded {timeout}s")
        extracted = None
    if extracted is not None:
        (output_dir / "vss_extract.stdout.txt").write_text(extracted.stdout or "", encoding="utf-8", errors="replace")
        (output_dir / "vss_extract.stderr.txt").write_text(extracted.stderr or "", encoding="utf-8", errors="replace")
        if extracted.returncode != 0:
            errors.append((extracted.stderr or extracted.stdout or "vss extraction command failed")[-800:])

    exported_rows: list[dict[str, Any]] = []
    export_hashes: dict[tuple[str, str], dict[str, Any]] = {}
    for item in export_manifest:
        host_path = output_dir / str(item["host_relative"])
        if not host_path.is_file():
            continue
        data = host_path.read_bytes()
        if len(data) > max_file_bytes:
            data = data[:max_file_bytes]
            host_path.write_bytes(data)
        if not data and not path_versions.get(item["path"], {}).get(item["snapshot"], {}).get("deleted"):
            continue
        digest = hashlib.sha256(data).hexdigest()
        preview = data[:500].decode("utf-8", "replace")
        row = {
            "kind": "vss_exported_file",
            **item,
            "host_path": str(host_path),
            "size": len(data),
            "sha256": digest,
            "preview": preview,
            "manual_next_step": "Byte-for-byte selective export from the reconstructed snapshot via vshadowmount/icat. Compare this hash/content across versions; use the recorded inode and mount recipe for full extraction if this file is relevant.",
        }
        exported_rows.append(row)
        export_hashes[(item["snapshot"], item["path"])] = row

    difference_rows: list[dict[str, Any]] = []
    for path, versions_for_path in sorted(path_versions.items()):
        if not path or path.startswith("/$") or path.lower().startswith("/system volume information/"):
            continue
        version_names = ["live"] + [f"vss{index}" for index in range(1, snapshot_count + 1)]
        inode_states = {version: (str((versions_for_path.get(version) or {}).get("inode_detail") or ""), bool((versions_for_path.get(version) or {}).get("deleted"))) for version in version_names if version in versions_for_path}
        presence = {version: version in versions_for_path for version in version_names}
        hashes = {version: (export_hashes.get((version, path)) or {}).get("sha256") for version in version_names if (version, path) in export_hashes}
        meaningful_hashes = {value for value in hashes.values() if value}
        changed = len(set(inode_states.values())) > 1 or len(set(presence.values())) > 1 or len(meaningful_hashes) > 1
        if not changed:
            continue
        transitions = []
        previous = None
        for version in version_names:
            state = {"present": presence.get(version, False), "inode": inode_states.get(version, ("", False))[0], "deleted": inode_states.get(version, ("", False))[1], "sha256": hashes.get(version) or ""}
            if previous is not None and state != previous[1]:
                transitions.append({"from": previous[0], "to": version, "from_state": previous[1], "to_state": state})
            previous = (version, state)
        difference_rows.append({
            "kind": "vss_file_difference",
            "path": path,
            "inode_states": inode_states,
            "presence": presence,
            "content_hashes": hashes,
            "transitions": transitions,
            "export_paths": {version: (export_hashes.get((version, path)) or {}).get("host_path") for version in version_names if (version, path) in export_hashes},
            "manual_next_step": "Presence/inode/content-hash differences are reconstruction evidence, not automatic proof of malicious deletion. Inspect exported bytes and filesystem timestamps, then correlate with snapshot creation times and surrounding artifacts.",
        })

    for filename, rows in {
        "vss_file_entries.jsonl": snapshot_file_rows,
        "vss_file_differences.jsonl": difference_rows,
        "vss_exported_files.jsonl": exported_rows,
    }.items():
        (output_dir / filename).write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows), encoding="utf-8")

    handoff_path = output_dir / "vss_snapshot_analyst_handoff.md"
    lines = [
        "# VSS Snapshot Content Analyst Handoff",
        "",
        f"- partition offset bytes: `{offset_bytes}`",
        f"- reconstructed snapshots: `{snapshot_count}`",
        f"- file entries across snapshots: `{len(snapshot_file_rows)}`",
        f"- changed/interesting paths: `{len(difference_rows)}`",
        f"- selective exported versions: `{len(exported_rows)}`",
        "",
        "Exports are selective triage copies, not a full historical-image acquisition. Reproduce manually with:",
        "",
        "```sh",
        f"vshadowmount -o {offset_bytes} <image.raw> /mnt/vss",
        "ls -l /mnt/vss/vss*",
        "fls -pr /mnt/vss/vss1",
        "icat /mnt/vss/vss1 <inode> > exported-file",
        "```",
        "",
        "| path | versions present | hashes | exported evidence |",
        "|---|---|---|---|",
    ]
    for row in difference_rows[:200]:
        present = ",".join(version for version, exists in row.get("presence", {}).items() if exists)
        hash_summary = ",".join(sorted({str(value)[:12] for value in row.get("content_hashes", {}).values() if value}))
        exports = "; ".join(f"{version}:{path}" for version, path in row.get("export_paths", {}).items() if path)[:240]
        lines.append(f"| `{row.get('path')}` | {present} | {hash_summary} | {exports} |")
    handoff_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    return {
        "attempted": True,
        "snapshots": snapshot_count,
        "file_entries": len(snapshot_file_rows),
        "differences": len(difference_rows),
        "exported_files": len(exported_rows),
        "selected_paths": len(selected_paths),
        "entries_path": str(output_dir / "vss_file_entries.jsonl"),
        "differences_path": str(output_dir / "vss_file_differences.jsonl"),
        "exports_path": str(output_dir / "vss_exported_files.jsonl"),
        "content_handoff_path": str(handoff_path),
        "errors": errors,
    }

def analyze_apple_corestorage(image_path: Path, partition_results: list[dict[str, Any]], filesystem_rows: list[dict[str, Any]], output_dir: Path) -> list[dict[str, Any]]:
    """Expose legacy Apple CoreStorage/FileVault reconstruction leads without claiming decryption."""
    rows: list[dict[str, Any]] = []
    apple_dir = output_dir / "apple_corestorage"
    corestorage_partitions = []
    for partition in partition_results:
        description = str(partition.get("description") or "")
        raw = str(partition.get("raw") or "")
        combined = (description + " " + raw).lower()
        if "corestorage" in combined or "core storage" in combined or "apple_corestorage" in combined:
            corestorage_partitions.append(partition)
    for index, partition in enumerate(corestorage_partitions[:20]):
        try:
            offset = int(partition.get("offset_sectors") or 0) * 512
            length = int(partition.get("length_sectors") or 0) * 512
        except Exception:
            continue
        if offset < 0 or length <= 0:
            continue
        sample_size = min(length, 1024 * 1024)
        apple_dir.mkdir(parents=True, exist_ok=True)
        sample_path = apple_dir / f"corestorage-partition-{partition.get('offset_sectors')}-first1m.bin"
        try:
            with image_path.open("rb") as handle:
                handle.seek(offset)
                sample = handle.read(sample_size)
            sample_path.write_bytes(sample)
        except OSError:
            continue
        ascii_strings = [match.group(0).decode("latin-1", "replace") for match in list(re.finditer(rb"[\x20-\x7e]{8,160}", sample[:256 * 1024]))[:100]]
        rows.append({
            "kind": "apple_corestorage_partition",
            "offset_sectors": partition.get("offset_sectors"),
            "byte_offset": offset,
            "length_sectors": partition.get("length_sectors"),
            "size_bytes": length,
            "description": partition.get("description", ""),
            "sample_export": str(sample_path),
            "sample_sha256": hashlib.sha256(sample).hexdigest(),
            "ascii_leads": ascii_strings[:80],
            "manual_next_step": "Legacy Apple CoreStorage/Fusion Drive partition detected. This first-1MiB byte-exact sample is only reconstruction evidence: locate the CoreStorage metadata, physical-volume UUIDs and logical-volume block mapping before attempting decryption. If this is a Fusion Drive, correlate the matching CoreStorage partition on the other disk image rather than treating either half as a complete volume.",
        })
    key_name_rows = []
    for row in filesystem_rows:
        path_text = str(row.get("path") or "")
        lowered = path_text.lower()
        if any(token in lowered for token in ("encryptedroot.plist.wipekey", ".fvault_key", "filevault", "fvault", "recovery key")):
            key_name_rows.append({"path": path_text, "inode": row.get("inode", ""), "partition_offset": row.get("partition_offset"), "deleted": bool(row.get("deleted"))})
    for item in key_name_rows[:200]:
        rows.append({
            "kind": "apple_filevault_key_material_lead",
            **item,
            "manual_next_step": "Potential FileVault recovery/key-unwrap material identified by filesystem path. Extract the exact file by inode before use; a recovery key or EncryptedRoot.plist.wipekey is credential material and must be handled as controlled evidence.",
        })
    if len(corestorage_partitions) >= 2:
        rows.append({"kind": "apple_corestorage_multi_partition_lead", "count": len(corestorage_partitions), "manual_next_step": "Multiple CoreStorage partitions are present. Determine whether they are separate volumes or physical members of one Fusion Drive by comparing CoreStorage metadata/UUIDs before reconstructing logical block mappings."})
    if rows:
        apple_dir.mkdir(parents=True, exist_ok=True)
        lines = ["# Apple CoreStorage/FileVault analyst handoff", ""]
        for row in rows:
            lines.append(f"- `{row.get('kind')}`: {row.get('description') or row.get('path') or row.get('count')}")
            if row.get("sample_export"):
                lines.append(f"  - sample `{row['sample_export']}` sha256 `{row.get('sample_sha256')}`")
            lines.append(f"  - {row.get('manual_next_step', '')}")
        (apple_dir / "apple_corestorage_analyst_handoff.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return rows


def scan_disk_image(case_path: str, evidence_id: int, timeout: int = 1800, max_rows: int = 100000) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    evidence_path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "sleuthkit:disk-scan", evidence_id)
    update_job(conn, job_id, status="running", progress=5, message="识别磁盘分区")
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    conversion: dict[str, Any] = {"converted": False}
    try:
        analysis_path, conversion = analysis_image_path(case_path, evidence_path, evidence_id, timeout=timeout)
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="EWF/磁盘镜像预处理失败", error=str(exc)[-2000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-2000:]}
    container_path = evidence_container_path(analysis_path)

    try:
        mmls = docker_run(analysis_path, ["mmls", container_path], timeout=min(timeout, 300))
    except subprocess.TimeoutExpired:
        update_job(conn, job_id, status="failed", progress=100, message="mmls 分区识别超时", error=f"超过 {timeout} 秒")
        return {"job_id": job_id, "status": "failed", "error": "mmls 分区识别超时"}
    (output_dir / "mmls.stdout.txt").write_text(mmls.stdout or "", encoding="utf-8", errors="replace")
    (output_dir / "mmls.stderr.txt").write_text(mmls.stderr or "", encoding="utf-8", errors="replace")
    partitions = parse_partitions(mmls.stdout or "") if mmls.returncode == 0 else []
    if not partitions:
        partitions = [{"offset_sectors": 0, "description": "single filesystem / unknown partition table", "raw": ""}]
    else:
        try:
            # Deleted partition entries are common in anti-forensic/disk CTF
            # images. Validate signature candidates through fls below instead
            # of trusting the partition table alone.
            allocated_extents = []
            for row in partitions:
                try:
                    if row.get("end_sector"):
                        allocated_extents.append((int(row.get("offset_sectors") or 0), int(row.get("end_sector") or 0)))
                except Exception:
                    pass
            orphans = scan_orphaned_filesystem_offsets(analysis_path, {int(row.get("offset_sectors") or 0) for row in partitions}, allocated_extents=allocated_extents)
            partitions.extend(orphans)
        except Exception:
            pass
    update_job(conn, job_id, status="running", progress=20, message=f"递归读取 {len(partitions)} 个分区文件列表")

    rows: list[dict[str, Any]] = []
    errors: list[str] = []
    partition_results = []
    for index, partition in enumerate(partitions):
        offset = int(partition["offset_sectors"])
        try:
            completed = docker_run(analysis_path, ["fls", "-r", "-p", "-o", str(offset), container_path], timeout=timeout)
        except subprocess.TimeoutExpired:
            errors.append(f"分区 {offset}: fls 超过 {timeout} 秒")
            continue
        (output_dir / f"fls-{index}.stdout.txt").write_text(completed.stdout or "", encoding="utf-8", errors="replace")
        (output_dir / f"fls-{index}.stderr.txt").write_text(completed.stderr or "", encoding="utf-8", errors="replace")
        if completed.returncode != 0:
            errors.append(f"分区 {offset}: {(completed.stderr or completed.stdout or '').strip()[-500:]}")
            partition_results.append({**partition, "ok": False, "rows": 0})
            continue
        parsed = parse_fls(completed.stdout or "", offset, max_rows - len(rows))
        rows.extend(parsed)
        partition_results.append({**partition, "ok": True, "rows": len(parsed)})
        if len(rows) >= max_rows:
            break

    if not rows and errors:
        apfs_rows, apfs_errors, apfs_stderr = scan_apfs_rows(analysis_path, max_rows - len(rows), timeout=min(timeout, 900))
        if apfs_rows:
            rows.extend(apfs_rows)
            errors = []
            partition_results = [{"offset_sectors": 0, "description": "APFS container (libfsapfs)", "raw": "", "ok": True, "rows": len(apfs_rows)}]
            (output_dir / "apfs.stdout.txt").write_text(json.dumps({"rows": len(apfs_rows)}, ensure_ascii=False), encoding="utf-8")
            if apfs_stderr:
                (output_dir / "apfs.stderr.txt").write_text(apfs_stderr, encoding="utf-8", errors="replace")
        else:
            errors.extend(apfs_errors)

    apple_rows = []
    try:
        apple_rows = analyze_apple_corestorage(analysis_path, partition_results, rows, output_dir)
    except Exception:
        apple_rows = []
    apple_path = output_dir / "disk_apple_corestorage.jsonl"
    with apple_path.open("w", encoding="utf-8") as handle:
        for row in apple_rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")

    hidden_rows = []
    try:
        hidden_rows = analyze_extended_partition_chain(analysis_path)
    except Exception:
        hidden_rows = []
    hidden_path = output_dir / "disk_hidden_data.jsonl"
    with hidden_path.open("w", encoding="utf-8") as handle:
        for row in hidden_rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")

    vss_result = {"attempted": 0, "stores": 0, "errors": []}
    try:
        vss_result = scan_vss_metadata(analysis_path, output_dir / "vss_forensics", partition_results, timeout=min(90, timeout))
        if vss_result.get("stores"):
            content_result = analyze_vss_snapshots(analysis_path, output_dir / "vss_forensics", list(vss_result.get("rows") or []), rows, timeout=min(900, timeout))
            vss_result.update(content_result)
    except Exception as exc:
        vss_result = {"attempted": 0, "stores": 0, "errors": [str(exc)[:500]]}

    qnxprobe_result = {"attempted": False, "rows": 0, "volume_count": 0, "errors": []}
    try:
        if errors or not rows or analysis_path.stat().st_size <= 512 * 1024 * 1024:
            qnxprobe_result = run_qnxprobe_enrichment(analysis_path, output_dir, timeout=min(timeout, 900))
    except Exception as exc:
        qnxprobe_result = {"attempted": True, "rows": 0, "volume_count": 0, "errors": [str(exc)[:500]]}

    ext4_summary: dict[str, Any] | None = None
    try:
        ext4_source = analysis_path
        ext4_partition_offset = 0
        ext4_partition_extract = ""
        if not looks_like_ext4_image(analysis_path):
            for partition in partition_results:
                try:
                    offset_bytes = int(partition.get("offset_sectors") or 0) * 512
                    length_bytes = int(partition.get("length_sectors") or 0) * 512
                except Exception:
                    continue
                if offset_bytes <= 0 or length_bytes <= 2048 or length_bytes > 512 * 1024 * 1024:
                    continue
                if not looks_like_ext4_at_offset(analysis_path, offset_bytes):
                    continue
                extract_path = output_dir / f"partition-{partition.get('offset_sectors')}.ext4"
                remaining = length_bytes
                with analysis_path.open("rb") as source_handle, extract_path.open("wb") as extract_handle:
                    source_handle.seek(offset_bytes)
                    while remaining > 0:
                        chunk = source_handle.read(min(8 * 1024 * 1024, remaining))
                        if not chunk:
                            break
                        extract_handle.write(chunk)
                        remaining -= len(chunk)
                ext4_source = extract_path
                ext4_partition_offset = offset_bytes
                ext4_partition_extract = str(extract_path)
                break
        if looks_like_ext4_image(ext4_source):
            ext4_summary = scan_ext4_image(ext4_source, output_dir / "ext4_forensics")
            ext4_summary["partition_byte_offset"] = ext4_partition_offset
            ext4_summary["partition_extract"] = ext4_partition_extract
            if ext4_partition_offset:
                ext4_summary["manual_next_step"] = "ext4 structures were parsed from a byte-exact partition slice extracted out of a partitioned disk image. Offsets inside ext4 rows are relative to the start of that ext4 volume, not the whole-disk image; add partition_byte_offset for whole-disk addresses."
    except Exception as exc:
        ext4_summary = {"status": "failed", "error": str(exc)[:500]}

    files_path = output_dir / "disk_files.jsonl"
    with files_path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    partitions_path = output_dir / "disk_partitions.jsonl"
    with partitions_path.open("w", encoding="utf-8") as handle:
        for row in partition_results:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")

    artifact_ids = []
    artifact_rows = [
        ("disk_partitions", "Disk Partitions", partitions_path, len(partition_results), "sleuthkit"),
        ("disk_files", "Disk Filesystem Entries", files_path, len(rows), "sleuthkit"),
        ("disk_hidden_data", "Disk Hidden/Partition-Channel Data", hidden_path, len(hidden_rows), "sleuthkit"),
        ("apple_corestorage_filevault", "Apple CoreStorage/FileVault Leads", apple_path, len(apple_rows), "builtin"),
    ]
    if vss_result.get("stores"):
        artifact_rows.extend([
            ("vss_stores", "Volume Shadow Copy Stores", Path(vss_result.get("rows_path") or output_dir / "vss_forensics" / "vss_stores.jsonl"), int(vss_result.get("stores") or 0), "libvshadow"),
            ("vss_file_entries", "VSS Snapshot File Entries", Path(vss_result.get("entries_path") or output_dir / "vss_forensics" / "vss_file_entries.jsonl"), int(vss_result.get("file_entries") or 0), "libvshadow"),
            ("vss_file_differences", "VSS Snapshot File Differences", Path(vss_result.get("differences_path") or output_dir / "vss_forensics" / "vss_file_differences.jsonl"), int(vss_result.get("differences") or 0), "libvshadow"),
            ("vss_exported_files", "VSS Exported Snapshot Files", Path(vss_result.get("exports_path") or output_dir / "vss_forensics" / "vss_exported_files.jsonl"), int(vss_result.get("exported_files") or 0), "libvshadow"),
            ("analyst_handoff", "Volume Shadow Copy Analyst Handoff", Path(vss_result.get("metadata_handoff_path") or output_dir / "vss_forensics" / "vss_analyst_handoff.md"), 1, "libvshadow"),
            ("analyst_handoff", "VSS Snapshot Content Analyst Handoff", Path(vss_result.get("content_handoff_path") or output_dir / "vss_forensics" / "vss_snapshot_analyst_handoff.md"), 1, "libvshadow"),
        ])
    if qnxprobe_result.get("attempted"):
        artifact_rows.extend([
            ("disk_qnxprobe_volumes", "qnxprobe Filesystem Volumes", Path(qnxprobe_result.get("volumes_path") or output_dir / "qnxprobe_volumes.jsonl"), int(qnxprobe_result.get("volume_count") or 0), "qnxprobe"),
            ("disk_qnxprobe_files", "qnxprobe Extracted Files", Path(qnxprobe_result.get("files_path") or output_dir / "qnxprobe_files.jsonl"), int(qnxprobe_result.get("rows") or 0), "qnxprobe"),
        ])
    if ext4_summary and ext4_summary.get("status") == "completed":
        ext4_dir = output_dir / "ext4_forensics"
        artifact_rows.extend([
            ("ext4_inode_crtime", "ext4 Inode/crtime Forensics", ext4_dir / "ext4_inode_crtime_rows.jsonl", int(ext4_summary.get("inodes_indexed") or 0), "ext4-forensics"),
            ("ext4_paths", "ext4 Reconstructed Paths", ext4_dir / "ext4_paths.jsonl", int(ext4_summary.get("paths_indexed") or 0), "ext4-forensics"),
            ("ext4_timeline", "ext4 Forensic Timeline", ext4_dir / "ext4_timeline.jsonl", int(ext4_summary.get("timeline_events") or 0), "ext4-forensics"),
            ("ext4_extended_attributes", "ext4 Extended Attributes", ext4_dir / "ext4_xattr_rows.jsonl", int(ext4_summary.get("xattr_rows") or 0), "ext4-forensics"),
            ("ext4_file_slack", "ext4 File Slack", ext4_dir / "ext4_slack_space.jsonl", int(ext4_summary.get("slack_rows") or 0), "ext4-forensics"),
            ("ext4_deleted_file_recovery", "ext4 Deleted File Recovery", ext4_dir / "ext4_deleted_file_recovery.jsonl", int(ext4_summary.get("deleted_file_recoveries") or 0), "ext4-forensics"),
            ("ext4_journal_transactions", "ext4 JBD2 Journal Transactions", ext4_dir / "ext4_journal_transactions.jsonl", int(ext4_summary.get("journal_rows") or 0), "ext4-forensics"),
            ("ext4_journal_directory_entries", "ext4 Journal Directory Entries", ext4_dir / "ext4_journal_directory_entries.jsonl", int(ext4_summary.get("journal_directory_entries") or 0), "ext4-forensics"),
            ("ext4_journal_inode_states", "ext4 Journal Inode States", ext4_dir / "ext4_journal_inode_states.jsonl", int(ext4_summary.get("journal_inode_states") or 0), "ext4-forensics"),
            ("ext4_journal_deleted_file_recovery", "ext4 Journal Deleted File Recovery", ext4_dir / "ext4_journal_deleted_file_recovery.jsonl", int(ext4_summary.get("journal_deleted_file_recoveries") or 0), "ext4-forensics"),
            ("ext4_crtime_covert_channel", "ext4 crtime Covert Channel", ext4_dir / "ext4_crtime_covert_channel.jsonl", int(ext4_summary.get("chronoglyph_rows") or 0), "ext4-forensics"),
            ("ext4_unallocated_carved_objects", "ext4 Unallocated zlib/git Object Carving", ext4_dir / "ext4_unallocated_carved_objects.jsonl", int(ext4_summary.get("unallocated_carved_objects") or 0), "ext4-forensics"),
            ("analyst_handoff", "ext4 Analyst Handoff", ext4_dir / "ext4_analyst_handoff.md", 1, "ext4-forensics"),
        ])
    for artifact_type, name, path, count, parser in artifact_rows:
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (case_id, evidence_id, job_id, artifact_type, parser, name, count, str(path), utc_now(), json.dumps({"errors": errors + list(qnxprobe_result.get("errors") or [])}, ensure_ascii=False)),
        )
        artifact_ids.append(int(cur.lastrowid))
    conn.commit()
    status = "completed" if rows or qnxprobe_result.get("rows") or not errors else "failed"
    result = {
        "job_id": job_id,
        "status": status,
        "partition_count": len(partition_results),
        "file_count": len(rows),
        "deleted_count": sum(1 for row in rows if row.get("deleted")),
        "deleted_file_count": sum(1 for row in rows if row.get("deleted") and row.get("entry_type") == "file"),
        "artifact_ids": artifact_ids,
        "errors": errors,
        "output_dir": str(output_dir),
        "conversion": conversion,
        "qnxprobe": qnxprobe_result,
        "apple_corestorage_rows": len(apple_rows),
        "ext4_forensics": ext4_summary,
        "vss_forensics": vss_result,
    }
    update_job(conn, job_id, status=status, progress=100, message=f"完成，{len(rows)} 个文件系统条目" if status == "completed" else "磁盘扫描失败", result=result, error="; ".join(errors)[-2000:] if errors else None)
    audit(conn, "disk.scan", {"job_id": job_id, "rows": len(rows), "partitions": len(partition_results), "errors": len(errors), "qnxprobe_rows": qnxprobe_result.get("rows", 0)})
    return result


APFS_EXTRACT_RUNNER = r"""
import sys

import pyfsapfs

image_path, volume_index_text, identifier_text, output_path, max_bytes_text = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5])
volume_index = int(volume_index_text)
identifier = int(identifier_text)
container = pyfsapfs.container()
container.open(image_path)
volume = container.get_volume(volume_index)
entry = volume.get_file_entry_by_identifier(identifier)
size = entry.get_size()
if size > max_bytes_text:
    raise RuntimeError(f"file size {size} exceeds limit {max_bytes_text}")
written = 0
with open(output_path, "wb") as output:
    while written < size:
        chunk = entry.read(min(1024 * 1024, size - written))
        if not chunk:
            break
        output.write(chunk)
        written += len(chunk)
container.close()
print(written)
"""


APFS_BULK_EXTRACT_RUNNER = r"""
import json
import sys
from pathlib import Path

import pyfsapfs

image_path, entries_path, max_bytes_text = sys.argv[1], sys.argv[2], int(sys.argv[3])
entries = [json.loads(line) for line in open(entries_path, "r", encoding="utf-8") if line.strip()]
container = pyfsapfs.container()
container.open(image_path)
extracted = 0
failed = 0
errors = []
volumes = {}
for item in entries:
    try:
        volume_index = int(item["volume_index"])
        identifier = int(item["identifier"])
        if volume_index not in volumes:
            volumes[volume_index] = container.get_volume(volume_index)
        entry = volumes[volume_index].get_file_entry_by_identifier(identifier)
        size = entry.get_size()
        target = Path(item["target"])
        target.parent.mkdir(parents=True, exist_ok=True)
        if size > max_bytes_text:
            failed += 1
            continue
        written = 0
        with target.open("wb") as output:
            while written < size:
                chunk = entry.read(min(1024 * 1024, size - written))
                if not chunk:
                    break
                output.write(chunk)
                written += len(chunk)
        extracted += 1
    except Exception as exc:
        failed += 1
        if len(errors) < 20:
            errors.append(str(exc)[-300:])
container.close()
print(json.dumps({"extracted": extracted, "failed": failed, "errors": errors}, ensure_ascii=False))
"""


def extract_apfs_file(analysis_path: Path, inode: str, destination: Path, max_bytes: int, timeout: int = 600) -> int:
    python = venv_python("apfs-tools")
    if not python.exists():
        raise RuntimeError("APFS 解析组件未安装")
    parts = str(inode).split("-")
    if len(parts) != 3:
        raise ValueError("APFS inode 格式无效")
    with tempfile.TemporaryDirectory(prefix="macdfir-apfs-extract-") as temp_dir:
        runner_path = Path(temp_dir) / "extract.py"
        runner_path.write_text(APFS_EXTRACT_RUNNER, encoding="utf-8")
        completed = subprocess.run(
            [str(python), str(runner_path), str(analysis_path), parts[1], parts[2], str(destination), str(max_bytes)],
            text=True,
            capture_output=True,
            timeout=timeout,
        )
    if completed.returncode != 0:
        raise RuntimeError((completed.stderr or completed.stdout or "APFS 文件提取失败").strip()[-1000:])
    return destination.stat().st_size if destination.exists() else 0


def extract_disk_file(case_path: str, evidence_id: int, inode: str, partition_offset: int = 0, output_name: str = "", timeout: int = 600, max_bytes: int = 100 * 1024 * 1024) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    evidence_path = Path(evidence["path"]).expanduser().resolve()
    is_apfs_inode = str(inode).startswith("apfs-")
    if not is_apfs_inode and not re.fullmatch(r"\d+(?:-\d+)*", str(inode)):
        raise ValueError("inode 必须是数字或 inode-attribute 形式")
    analysis_path, conversion = analysis_image_path(case_path, evidence_path, evidence_id, timeout=timeout)
    root = Path(case_path).expanduser().resolve()
    export_dir = root / "exports" / "disk"
    export_dir.mkdir(parents=True, exist_ok=True)
    safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", output_name or f"inode-{inode}")[:120] or f"inode-{inode}"
    destination = export_dir / f"evidence-{evidence_id}-{inode}-{safe_name}"
    if is_apfs_inode:
        extract_apfs_file(analysis_path, str(inode), destination, max_bytes, timeout=timeout)
        data_length = destination.stat().st_size
    else:
        completed = docker_run(
            analysis_path,
            ["icat", "-o", str(int(partition_offset)), evidence_container_path(analysis_path), str(inode)],
            timeout=timeout,
            binary=True,
        )
        if completed.returncode != 0:
            stderr = completed.stderr.decode(errors="replace") if isinstance(completed.stderr, bytes) else str(completed.stderr)
            raise RuntimeError(stderr.strip()[-1000:] or "icat 文件提取失败")
        data = completed.stdout if isinstance(completed.stdout, bytes) else bytes(completed.stdout or "", "utf-8")
        if len(data) > max_bytes:
            raise RuntimeError(f"文件大小 {len(data)} 超过提取限额 {max_bytes}")
        destination.write_bytes(data)
        data_length = len(data)
    conn = connect(case_path)
    result = {"output_path": str(destination), "size_bytes": data_length, "inode": str(inode), "partition_offset": int(partition_offset), "conversion": conversion}
    audit(conn, "disk.extract_file", {"evidence_id": evidence_id, **result})
    return result


def write_disk_tree_analyst_handoff(output_dir: Path, tree_dir: Path, extracted_files: list[Path]) -> dict[str, int]:
    rows = []
    for path in sorted(extracted_files)[:800]:
        try:
            size = path.stat().st_size
            relative = str(path.relative_to(output_dir))
        except OSError:
            continue
        sha256 = ""
        hash_scope = ""
        if size <= 20 * 1024 * 1024:
            try:
                sha256 = hashlib.sha256(path.read_bytes()).hexdigest()
                hash_scope = "full"
            except OSError:
                pass
        lower = path.name.lower()
        notes = []
        if lower.endswith((".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp")):
            notes.append("open visually / media analysis")
        if lower.endswith((".db", ".sqlite", ".sqlite3")):
            notes.append("database/mobile analysis")
        if lower.endswith((".zip", ".7z", ".rar", ".tar", ".gz")):
            notes.append("nested archive")
        if lower.endswith((".evtx", ".pf", ".lnk")) or lower in {"ntuser.dat", "usrclass.dat", "sam", "system", "software", "security"}:
            notes.append("Windows artifact")
        if lower.endswith((".plist", ".log", ".txt", ".xml", ".json")):
            notes.append("inspect text/structured content")
        rows.append({"file": relative, "size_bytes": size, "sha256": sha256, "hash_scope": hash_scope, "notes": notes})
    payload = {"tree_path": str(tree_dir), "extracted_files": len(extracted_files), "rows": rows}
    (output_dir / "disk_tree_analyst_handoff.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = [
        "# Disk Filesystem Tree Analyst Handoff",
        "",
        f"- extracted files: {len(extracted_files)}",
        "",
        "Paths are relative to this disk extraction job output directory. Open the tree manually when automatic parsers do not understand application-specific formats.",
        "",
        "| file | size | sha256 | notes |",
        "|---|---:|---|---|",
    ]
    for row in rows[:400]:
        lines.append(f"| `{row['file']}` | {row['size_bytes']} | `{row['sha256']}` | {'; '.join(row['notes'])} |")
    (output_dir / "disk_tree_analyst_handoff.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"rows": len(rows)}


def extract_disk_tree(case_path: str, evidence_id: int, max_files: int = 1200, max_file_bytes: int = 100 * 1024 * 1024, include_prefixes: list[str] | None = None, include_deleted: bool = False, timeout: int = 1800) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    evidence_path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    artifact = conn.execute(
        "SELECT * FROM artifacts WHERE evidence_id=? AND artifact_type='disk_files' ORDER BY id DESC LIMIT 1",
        (evidence_id,),
    ).fetchone()
    if not artifact:
        scan = scan_disk_image(case_path, evidence_id, max_rows=max(5000, max_files * 2), timeout=timeout)
        if scan.get("status") != "completed":
            raise RuntimeError("磁盘文件系统扫描失败，无法提取文件树")
        artifact = conn.execute(
            "SELECT * FROM artifacts WHERE evidence_id=? AND artifact_type='disk_files' ORDER BY id DESC LIMIT 1",
            (evidence_id,),
        ).fetchone()
    if not artifact:
        raise RuntimeError("没有 disk_files artifact")
    rows = []
    with open(artifact["storage_path"], "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if row.get("entry_type") != "file" or (row.get("deleted") and not include_deleted):
                continue
            path = str(row.get("path") or "")
            normalized = path.lstrip("/")
            if include_prefixes and not any(normalized.startswith(prefix.lstrip("/")) for prefix in include_prefixes):
                continue
            rows.append(row)
            if len(rows) >= max_files:
                break
    if not rows:
        raise RuntimeError("没有可提取的文件条目")

    analysis_path, conversion = analysis_image_path(case_path, evidence_path, evidence_id, timeout=timeout)
    job_conn = connect(case_path)
    case_id = get_case_id(job_conn)
    job_id = create_job(job_conn, case_id, "sleuthkit:extract-tree", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    tree_dir = output_dir / "filesystem-tree"
    output_dir.mkdir(parents=True, exist_ok=True)
    tree_dir.mkdir(parents=True, exist_ok=True)
    update_job(job_conn, job_id, status="running", progress=5, message=f"批量提取 {len(rows)} 个文件")

    mobile_data_partition = evidence_path.name.lower() in {"data.img", "userdata.img", "userdata"} or "userdata" in evidence_path.name.lower()
    root_prefix = "data/" if mobile_data_partition else ""
    script_lines = ["set +e", "count=0", "failed=0"]
    manifest_rows = []
    apfs_entries = []
    apfs_mode = any(str(row.get("inode") or "").startswith("apfs-") for row in rows)
    for index, row in enumerate(rows):
        rel = str(row.get("path") or f"file-{index}").lstrip("/") or f"file-{index}"
        parts = [part for part in rel.split("/") if part not in {"", ".", ".."}]
        if not parts:
            continue
        safe_rel = "/".join(part.replace("\\", "_") for part in parts)
        container_target = "/out/filesystem-tree/" + root_prefix + safe_rel
        inode = str(row.get("inode_detail") or row.get("inode") or "")
        if apfs_mode:
            inode_parts = inode.split("-")
            if len(inode_parts) != 3:
                continue
            host_target = tree_dir / (root_prefix + safe_rel)
            apfs_entries.append({"volume_index": inode_parts[1], "identifier": inode_parts[2], "target": str(host_target)})
            manifest_rows.append({"path": rel, "target": (root_prefix + safe_rel), "inode": inode, "partition_offset": 0})
            continue
        if not re.fullmatch(r"\d+(?:-\d+)*", inode):
            continue
        offset = int(row.get("partition_offset") or 0)
        script_lines.append("mkdir -p " + shlex.quote(str(Path(container_target).parent)))
        script_lines.append(f"icat -o {offset} /evidence/{analysis_path.name} {inode} 2>/dev/null | head -c {int(max_file_bytes) + 1} > {shlex.quote(container_target)} || failed=$((failed+1))")
        script_lines.append("count=$((count+1))")
        manifest_rows.append({"path": rel, "target": container_target.replace("/out/filesystem-tree/", "", 1), "inode": inode, "partition_offset": offset})
    (output_dir / "manifest.json").write_text(json.dumps(manifest_rows, ensure_ascii=False, indent=2), encoding="utf-8")
    if apfs_mode:
        python = venv_python("apfs-tools")
        if not python.exists():
            update_job(job_conn, job_id, status="failed", progress=100, message="APFS 解析组件未安装", error="apfs-tools 未安装")
            return {"job_id": job_id, "status": "failed", "error": "apfs-tools 未安装"}
        entries_path = output_dir / "apfs_entries.jsonl"
        entries_path.write_text("".join(json.dumps(item, ensure_ascii=False) + "\n" for item in apfs_entries), encoding="utf-8")
        runner_path = output_dir / "apfs_extract.py"
        runner_path.write_text(APFS_BULK_EXTRACT_RUNNER, encoding="utf-8")
        command = [str(python), str(runner_path), str(analysis_path), str(entries_path), str(max_file_bytes)]
    else:
        script_path = output_dir / "extract.sh"
        script_path.write_text("\n".join(script_lines) + "\necho extracted:$count failed:$failed\n", encoding="utf-8")
        command = [
            "docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}",
            "-v", f"{analysis_path.parent}:/evidence:ro",
            "-v", f"{output_dir}:/out",
            sleuthkit_image(),
            "sh", "/out/extract.sh",
        ]
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        update_job(job_conn, job_id, status="failed", progress=100, message="文件树提取超时", error=f"超过 {timeout} 秒")
        return {"job_id": job_id, "status": "failed", "error": f"超过 {timeout} 秒"}
    (output_dir / "stdout.txt").write_text(completed.stdout or "", encoding="utf-8", errors="replace")
    (output_dir / "stderr.txt").write_text(completed.stderr or "", encoding="utf-8", errors="replace")
    extracted_files = []
    extracted_bytes = 0
    for path in tree_dir.rglob("*"):
        if not path.is_file():
            continue
        size = path.stat().st_size
        if size > max_file_bytes:
            path.unlink()
            continue
        extracted_files.append(path)
        extracted_bytes += size
    summary = {
        "requested_files": len(rows),
        "extracted_files": len(extracted_files),
        "extracted_bytes": extracted_bytes,
        "tree_path": str(tree_dir),
        "conversion": conversion,
        "stdout_tail": (completed.stdout or "")[-1000:],
        "stderr_tail": (completed.stderr or "")[-1000:],
    }
    handoff_stats = write_disk_tree_analyst_handoff(output_dir, tree_dir, extracted_files)
    summary["analyst_handoff"] = handoff_stats
    rows_path = output_dir / "rows.jsonl"
    rows_path.write_text(json.dumps(summary, ensure_ascii=False) + "\n", encoding="utf-8")
    child = None
    if extracted_files:
        from .evidence import import_evidence
        child = import_evidence(case_path, str(tree_dir), label=f"{evidence.get('label') or evidence_path.name} · 文件树")
        summary["child_evidence_id"] = child["id"]
        summary["child_evidence_type"] = child["evidence_type"]
    cur = job_conn.execute(
        """
        INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
        VALUES(?,?,?,?,?,?,?,?,?,?)
        """,
        (case_id, evidence_id, job_id, "disk_extracted_tree", "sleuthkit", "Extracted Filesystem Tree", len(extracted_files), str(rows_path), utc_now(), json.dumps({"child_evidence_id": (child or {}).get("id"), "conversion": conversion}, ensure_ascii=False)),
    )
    job_conn.commit()
    result = {"artifact_id": int(cur.lastrowid), **summary}
    status = "completed" if extracted_files else "failed"
    update_job(job_conn, job_id, status=status, progress=100, message=f"完成，提取 {len(extracted_files)} 个文件" if extracted_files else "未提取到文件", result=result, error=None if extracted_files else (completed.stderr or completed.stdout or "未提取到文件")[-1000:])
    audit(job_conn, "disk.extract_tree", {"job_id": job_id, "files": len(extracted_files), "bytes": extracted_bytes})
    return {"job_id": job_id, "status": status, **result}

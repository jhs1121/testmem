import json
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.ext4_forensics import Ext4Image, scan_ext4_image


def rows(path: Path):
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()] if path.exists() else []


@pytest.mark.skipif(shutil.which("mkfs.ext4") is None or shutil.which("debugfs") is None, reason="e2fsprogs unavailable")
def test_ext4_slack_and_deleted_inode_recovery(tmp_path):
    image = tmp_path / "fs.img"
    image.write_bytes(b"\x00" * 10 * 1024 * 1024)
    subprocess.run(["mkfs.ext4", "-q", "-F", str(image)], check=True)

    big = tmp_path / "big.txt"
    big.write_bytes(bytes((65 + index % 26 for index in range(5000))))
    subprocess.run(["debugfs", "-w", "-R", f"write {big} big.txt", str(image)], check=True, capture_output=True)
    data = bytearray(image.read_bytes())
    fs = Ext4Image(bytes(data))
    struct.pack_into("<I", data, fs.inode_offset(12) + 4, 4200)
    image.write_bytes(data)

    small = tmp_path / "small.txt"
    small.write_text("deleted secret\n", encoding="utf-8")
    subprocess.run(["debugfs", "-w", "-R", f"write {small} small.txt", str(image)], check=True, capture_output=True)
    subprocess.run(["debugfs", "-w", "-R", "rm small.txt", str(image)], check=True, capture_output=True)

    output = tmp_path / "out"
    summary = scan_ext4_image(image, output)
    assert summary["slack_rows"] == 1
    assert summary["deleted_file_recoveries"] == 1

    slack = rows(output / "ext4_slack_space.jsonl")[0]
    assert slack["inode"] == 12
    assert slack["path"] == "/big.txt"
    assert slack["slack_size"] == 3992
    slack_bytes = Path(slack["export_path"]).read_bytes()
    assert slack_bytes.startswith(b"OPQRSTUVWXYZ")
    assert slack["slack_start_offset"] > 0

    deleted = rows(output / "ext4_deleted_file_recovery.jsonl")[0]
    assert deleted["file_size"] == len(b"deleted secret\n")
    assert deleted["path"] == ""
    assert Path(deleted["export_path"]).read_bytes() == b"deleted secret\n"
    assert deleted["dtime"] > 0
    assert "best-effort reconstruction" in deleted["manual_next_step"]
    timeline = rows(output / "ext4_timeline.jsonl")
    assert any(row["event_type"] == "delete" and row["inode"] == deleted["inode"] for row in timeline)
    assert timeline == sorted(timeline, key=lambda row: (row.get("timestamp_epoch") or 0, row.get("nanoseconds") or 0, row.get("inode") or 0, row.get("event_type") or ""))


@pytest.mark.skipif(shutil.which("mkfs.ext4") is None or shutil.which("debugfs") is None, reason="e2fsprogs unavailable")
def test_ext4_depth_one_extent_tree_read(tmp_path):
    image = tmp_path / "frag.img"
    image.write_bytes(b"\x00" * 20 * 1024 * 1024)
    subprocess.run(["mkfs.ext4", "-q", "-F", str(image)], check=True)
    commands = []
    for index in range(30):
        filler = tmp_path / f"f{index}"
        filler.write_bytes(bytes([65 + index % 26]) * 1200)
        commands.append(f"write {filler} f{index}")
    commands.extend(f"rm f{index}" for index in range(0, 30, 2))
    target = tmp_path / "target"
    expected = b"TARGET" + bytes((48 + index % 10 for index in range(20000)))
    target.write_bytes(expected)
    commands.append(f"write {target} target")
    command_file = tmp_path / "commands"
    command_file.write_text("\n".join(commands) + "\n", encoding="utf-8")
    subprocess.run(["debugfs", "-w", "-f", str(command_file), str(image)], check=True, capture_output=True)

    fs = Ext4Image(image.read_bytes())
    mappings = fs.extent_mappings(12)
    assert len(mappings) >= 5
    recovered, truncated = fs.read_inode_data(12, len(expected))
    assert not truncated
    assert recovered == expected


@pytest.mark.skipif(shutil.which("mkfs.ext4") is None or shutil.which("mount") is None, reason="e2fsprogs/mount unavailable")
def test_ext4_journal_commit_metadata(tmp_path):
    if subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode != 0:
        pytest.skip("passwordless sudo unavailable")
    image = tmp_path / "journal.img"
    image.write_bytes(b"\x00" * 64 * 1024 * 1024)
    subprocess.run(["mkfs.ext4", "-q", "-F", str(image)], check=True)
    mountpoint = tmp_path / "mnt"
    mountpoint.mkdir()
    subprocess.run(["sudo", "mount", "-o", "loop", str(image), str(mountpoint)], check=True)
    try:
        subprocess.run(["sudo", "sh", "-c", f"echo one > {mountpoint}/a.txt && echo two > {mountpoint}/b.txt"], check=True)
        subprocess.run(["sudo", "sync"], check=True)
        subprocess.run(["sudo", "sh", "-c", f"echo victim-content > {mountpoint}/victim.txt"], check=True)
        subprocess.run(["sudo", "sync"], check=True)
        subprocess.run(["sudo", "rm", str(mountpoint / "victim.txt")], check=True)
        subprocess.run(["sudo", "sync"], check=True)
    finally:
        subprocess.run(["sudo", "umount", str(mountpoint)], check=False)

    output = tmp_path / "out-journal"
    summary = scan_ext4_image(image, output)
    assert summary["journal_status"] == "parsed"
    assert summary["journal_commits"] >= 1
    journal_rows = rows(output / "ext4_journal_transactions.jsonl")
    superblock = next(row for row in journal_rows if row["kind"] == "jbd2_superblock")
    assert superblock["block_size"] == 4096
    commit = next(row for row in journal_rows if row["kind"] == "jbd2_commit")
    assert commit["commit_time_utc"]
    descriptor = next(row for row in journal_rows if row["kind"] == "jbd2_descriptor")
    assert descriptor["tag_count"] >= 1
    assert descriptor["tagged_block_export_count"] == descriptor["tag_count"]
    first_export = descriptor["tagged_block_exports"][0]
    assert first_export["journal_offset"] > 0
    assert Path(first_export["export_path"]).stat().st_size == 4096
    assert Path(output / "ext4_journal.bin").stat().st_size > 0
    journal_deleted = rows(output / "ext4_journal_deleted_file_recovery.jsonl")
    victim = next((row for row in journal_deleted if row.get("name") == "victim.txt"), None)
    assert victim is not None
    assert victim["path"] == "/victim.txt"
    assert victim["commit_time_utc"]
    assert Path(victim["export_path"]).read_bytes() == b"victim-content\n"
    historical = rows(output / "ext4_journal_inode_states.jsonl")
    assert any(row["inode"] == victim["inode"] and row["links"] == 1 for row in historical)

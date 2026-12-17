from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path
from typing import Any

from .db import utc_now
from .runtime import sha256_file
from .toolchain import install_marker, load_manifests, toolchain_root

FORMAT_VERSION = 1
IGNORE_PATTERNS = shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", "node_modules", ".github", "admin")


def copy_tree(source: Path, destination: Path) -> None:
    if not source.exists():
        return
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        shutil.rmtree(destination)
    shutil.copytree(source, destination, symlinks=True, ignore=IGNORE_PATTERNS)


def safe_extract_tar(archive: Path, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    base = destination.resolve()
    with tarfile.open(archive, "r:*") as tar:
        members = tar.getmembers()
        symlink_names: list[str] = []
        for member in members:
            target = (destination / member.name).resolve()
            if not str(target).startswith(str(base)):
                raise RuntimeError(f"离线包包含不安全路径：{member.name}")
            if member.issym() or member.islnk():
                symlink_names.append(member.name.rstrip("/"))
                if not os.path.isabs(member.linkname):
                    link_target = (target.parent / member.linkname).resolve()
                    if not str(link_target).startswith(str(base)):
                        raise RuntimeError(f"离线包包含不安全链接：{member.name}")
        for member in members:
            normalized = member.name.rstrip("/")
            if any(normalized.startswith(link_name + "/") for link_name in symlink_names):
                raise RuntimeError(f"离线包尝试通过链接写入：{member.name}")
        tar.extractall(destination)


def replace_bytes_in_file(path: Path, old: bytes, new: bytes) -> bool:
    if not path.is_file() or path.is_symlink() or path.stat().st_size > 32 * 1024 * 1024:
        return False
    data = path.read_bytes()
    if old not in data:
        return False
    if b"\x00" in data[:4096]:
        return False
    path.write_bytes(data.replace(old, new))
    return True


def repair_imported_paths(root: Path, source_root: str) -> int:
    old = source_root.encode()
    new = str(root).encode()
    if old == new:
        return 0
    repaired = 0
    candidates: list[Path] = []
    state_dir = root / "state"
    if state_dir.exists():
        candidates.extend(state_dir.glob("*.json"))
    lock_path = root / "toolchain.lock"
    if lock_path.exists():
        candidates.append(lock_path)
    venvs = root / "venvs"
    if venvs.exists():
        candidates.extend(venvs.glob("*/pyvenv.cfg"))
        candidates.extend(venvs.glob("*/bin/*"))
        for link in venvs.glob("*/bin/*"):
            if not link.is_symlink():
                continue
            target = os.readlink(link)
            if target.startswith(source_root):
                link.unlink()
                link.symlink_to(str(root) + target[len(source_root):])
                repaired += 1
    for path in candidates:
        if replace_bytes_in_file(path, old, new):
            repaired += 1
    return repaired


def docker_save(image: str, destination: Path) -> dict[str, str]:
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("wb") as output:
        completed = subprocess.run(["docker", "save", image], stdout=output, stderr=subprocess.PIPE, timeout=1800)
    if completed.returncode != 0:
        raise RuntimeError(completed.stderr.decode(errors="replace")[-1000:] or f"docker save 退出码 {completed.returncode}")
    return {"image": image, "archive": f"docker/{destination.name}", "sha256": sha256_file(destination)}


def export_toolchain_package(output_path: str = "", tool_ids: list[str] | None = None, include_docker: bool = True) -> dict[str, Any]:
    root = toolchain_root()
    manifests = load_manifests()
    selected: list[dict[str, Any]] = []
    missing: list[str] = []
    for tool_id, tool in manifests.items():
        if tool_ids and tool_id not in tool_ids:
            continue
        marker = install_marker(tool_id)
        if marker.exists():
            selected.append(tool)
        else:
            missing.append(tool_id)
    if tool_ids:
        unknown = sorted(set(tool_ids) - set(manifests))
        if unknown:
            raise ValueError(f"未知工具：{', '.join(unknown)}")
    if not selected:
        raise RuntimeError("没有已安装组件可导出；请先执行一键安装")

    if output_path:
        archive_path = Path(output_path).expanduser().resolve()
    else:
        export_dir = root / "exports"
        export_dir.mkdir(parents=True, exist_ok=True)
        archive_path = export_dir / f"macdfir-toolchain-{platform.system().lower()}-{platform.machine().lower()}.dfirpack"
    archive_path.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="macdfir-pack-") as tmp:
        staging = Path(tmp) / "payload"
        staging.mkdir()
        copy_tree(root / "python", staging / "python")
        copied_tools: list[dict[str, Any]] = []
        docker_entries: list[dict[str, str]] = []
        errors: list[str] = []
        for tool in selected:
            tool_id = tool["id"]
            copy_tree(root / "venvs" / tool_id, staging / "venvs" / tool_id)
            copy_tree(root / "src" / tool_id, staging / "src" / tool_id)
            copy_tree(root / "binaries" / tool_id, staging / "binaries" / tool_id)
            marker = install_marker(tool_id)
            state_target = staging / "state" / f"{tool_id}.json"
            state_target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(marker, state_target)
            install_type = tool.get("install", {}).get("type")
            if install_type in {"docker-build", "memnixfs-docker"} and include_docker:
                image = tool.get("install", {}).get("image")
                if image and shutil.which("docker"):
                    try:
                        docker_entries.append(docker_save(str(image), staging / "docker" / f"{tool_id}.tar"))
                    except Exception as exc:
                        errors.append(f"{tool_id}: {exc}")
                elif image:
                    errors.append(f"{tool_id}: 未找到 Docker，镜像未打包")
            copied_tools.append({"id": tool_id, "name": tool.get("name", tool_id), "install_type": install_type})
        if any(tool["id"] == "mvt" for tool in selected):
            copy_tree(root / "state" / "mvt" / "data" / "indicators", staging / "state" / "mvt" / "data" / "indicators")
        if any(tool["id"] == "memnixfs" for tool in selected):
            copy_tree(root / "state" / "memnixfs" / "symbols", staging / "state" / "memnixfs" / "symbols")
        lock_path = root / "toolchain.lock"
        if lock_path.exists():
            shutil.copy2(lock_path, staging / "toolchain.lock")
        manifest_source = root / "manifests"
        if manifest_source.exists():
            copy_tree(manifest_source, staging / "manifests")
        metadata = {
            "format": "macdfir-toolchain-pack",
            "format_version": FORMAT_VERSION,
            "created_at": utc_now(),
            "system": platform.system(),
            "machine": platform.machine(),
            "python_version": platform.python_version(),
            "source_root": str(root),
            "tools": copied_tools,
            "docker_images": docker_entries,
            "skipped_not_installed": missing,
            "errors": errors,
        }
        (staging / "manifest.json").write_text(json.dumps(metadata, ensure_ascii=False, indent=2), encoding="utf-8")
        if archive_path.exists():
            archive_path.unlink()
        with tarfile.open(archive_path, "w:gz", compresslevel=1) as tar:
            for item in sorted(staging.iterdir()):
                tar.add(item, arcname=item.name, recursive=True)
    return {
        "package_path": str(archive_path),
        "size_bytes": archive_path.stat().st_size,
        "sha256": sha256_file(archive_path),
        "tool_count": len(selected),
        "tools": [tool["id"] for tool in selected],
        "errors": errors,
    }


def copy_payload_tree(source: Path, destination: Path, force: bool) -> bool:
    if not source.exists():
        return False
    destination.parent.mkdir(parents=True, exist_ok=True)
    if source.is_file():
        if destination.exists() and not force:
            return False
        shutil.copy2(source, destination)
        return True
    if destination.exists():
        if not force:
            return False
        shutil.rmtree(destination)
    shutil.copytree(source, destination, symlinks=True, ignore=IGNORE_PATTERNS)
    return True


def import_toolchain_package(package_path: str, force: bool = False, allow_platform_mismatch: bool = False, load_docker: bool = True) -> dict[str, Any]:
    archive_path = Path(package_path).expanduser().resolve()
    if not archive_path.exists():
        raise FileNotFoundError(f"离线包不存在：{archive_path}")
    root = toolchain_root()
    root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="macdfir-unpack-") as tmp:
        staging = Path(tmp) / "payload"
        safe_extract_tar(archive_path, staging)
        metadata_path = staging / "manifest.json"
        if not metadata_path.exists():
            raise RuntimeError("离线包缺少 manifest.json")
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        if metadata.get("format") != "macdfir-toolchain-pack":
            raise RuntimeError("不是 MacDFIR 工具链离线包")
        if int(metadata.get("format_version", 0)) > FORMAT_VERSION:
            raise RuntimeError("离线包格式版本过新，请升级 MacDFIR")
        mismatch = []
        if metadata.get("system") != platform.system():
            mismatch.append(f"system {metadata.get('system')} != {platform.system()}")
        if metadata.get("machine") != platform.machine():
            mismatch.append(f"machine {metadata.get('machine')} != {platform.machine()}")
        if mismatch and not allow_platform_mismatch:
            raise RuntimeError("离线包平台不匹配：" + "; ".join(mismatch))

        copied: list[str] = []
        for name in ["python", "venvs", "src", "binaries", "state"]:
            payload_group = staging / name
            if payload_group.exists():
                group_copied = []
                for child in sorted(payload_group.iterdir()):
                    if copy_payload_tree(child, root / name / child.name, force=force):
                        group_copied.append(child.name)
                if group_copied:
                    copied.append(f"{name}:{len(group_copied)}")
        if (staging / "toolchain.lock").exists() and (force or not (root / "toolchain.lock").exists()):
            shutil.copy2(staging / "toolchain.lock", root / "toolchain.lock")
            copied.append("toolchain.lock")

        repaired = repair_imported_paths(root, str(metadata.get("source_root", ""))) if copied else 0
        docker_results: list[dict[str, Any]] = []
        if load_docker and (staging / "docker").exists():
            for image_archive in sorted((staging / "docker").glob("*.tar")):
                tool_id = image_archive.stem
                if not shutil.which("docker"):
                    docker_results.append({"tool_id": tool_id, "ok": False, "message": "未找到 Docker CLI"})
                    marker = root / "state" / f"{tool_id}.json"
                    if marker.exists():
                        marker.unlink()
                    continue
                completed = subprocess.run(["docker", "load", "-i", str(image_archive)], text=True, capture_output=True, timeout=1800)
                docker_results.append({
                    "tool_id": tool_id,
                    "ok": completed.returncode == 0,
                    "message": (completed.stdout or completed.stderr).strip()[-500:],
                })
                if completed.returncode != 0:
                    marker = root / "state" / f"{tool_id}.json"
                    if marker.exists():
                        marker.unlink()
    return {
        "package_path": str(archive_path),
        "toolchain_root": str(root),
        "tool_count": len(metadata.get("tools", [])),
        "copied": copied,
        "repaired_files": repaired,
        "platform_mismatch": mismatch,
        "docker": docker_results,
    }

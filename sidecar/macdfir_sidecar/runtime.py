from __future__ import annotations

import hashlib
import os
import platform
import shutil
import tarfile
import tempfile
import urllib.request
from pathlib import Path

PYTHON_VERSION = "3.12.16"
PYTHON_BUILD = "20261210"
PYTHON_RELEASE = "20261210"


def host_triple() -> str:
    system = platform.system().lower()
    machine = platform.machine().lower()
    arch = "aarch64" if machine in {"arm64", "aarch64"} else "x86_64"
    if system == "darwin":
        return f"{arch}-apple-darwin"
    if system == "linux":
        if arch == "aarch64":
            return "aarch64-unknown-linux-gnu"
        return "x86_64-unknown-linux-gnu"
    raise RuntimeError(f"暂不支持自动安装 Python runtime：{platform.system()} {platform.machine()}")


def python_archive_name() -> str:
    return f"cpython-{PYTHON_VERSION}+{PYTHON_BUILD}-{host_triple()}-install_only.tar.gz"


def python_archive_url() -> str:
    return (
        "https://github.com/astral-sh/python-build-standalone/releases/download/"
        f"{PYTHON_RELEASE}/{python_archive_name()}"
    )


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def download(url: str, destination: Path) -> None:
    request = urllib.request.Request(url, headers={"User-Agent": "macdfir-toolchain"})
    with urllib.request.urlopen(request, timeout=120) as response, destination.open("wb") as output:
        shutil.copyfileobj(response, output, length=1024 * 1024)


def verify_archive(archive: Path, url: str) -> None:
    checksum_url = f"{url}.sha256"
    checksum_path = archive.with_suffix(archive.suffix + ".sha256")
    try:
        download(checksum_url, checksum_path)
        expected = checksum_path.read_text(encoding="ascii").strip().split()[0]
    except Exception:
        return
    actual = sha256_file(archive)
    if actual.lower() != expected.lower():
        raise RuntimeError(f"Python runtime SHA256 校验失败：expected {expected}, got {actual}")


def safe_extract_tar(archive: Path, destination: Path) -> None:
    with tarfile.open(archive, "r:gz") as tar:
        base = destination.resolve()
        for member in tar.getmembers():
            target = (destination / member.name).resolve()
            if not str(target).startswith(str(base)):
                raise RuntimeError(f"压缩包包含不安全路径：{member.name}")
        tar.extractall(destination)


def managed_python(root: Path) -> Path:
    override = os.environ.get("MACDFIR_PYTHON")
    if override:
        path = Path(override).expanduser().resolve()
        if path.exists():
            return path
        raise RuntimeError(f"MACDFIR_PYTHON 不存在：{path}")
    target = root / "python" / f"cpython-{PYTHON_VERSION}"
    for name in ["python3", "python3.12", "python"]:
        candidate = target / "bin" / name
        if candidate.exists():
            return candidate
    return install_managed_python(root)


def install_managed_python(root: Path) -> Path:
    target = root / "python" / f"cpython-{PYTHON_VERSION}"
    target.parent.mkdir(parents=True, exist_ok=True)
    url = python_archive_url()
    with tempfile.TemporaryDirectory(prefix="macdfir-python-") as tmp:
        tmpdir = Path(tmp)
        archive = tmpdir / python_archive_name()
        download(url, archive)
        verify_archive(archive, url)
        extract_dir = tmpdir / "extract"
        extract_dir.mkdir()
        safe_extract_tar(archive, extract_dir)
        extracted = extract_dir / "python"
        if not extracted.exists():
            raise RuntimeError("Python runtime 压缩包结构不符合预期")
        if target.exists():
            shutil.rmtree(target)
        shutil.move(str(extracted), str(target))
    candidate = target / "bin" / "python3"
    if not candidate.exists():
        candidate = target / "bin" / "python3.12"
    if not candidate.exists():
        raise RuntimeError("Python runtime 安装后找不到解释器")
    return candidate

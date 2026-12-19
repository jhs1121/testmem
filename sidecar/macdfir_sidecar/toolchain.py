from __future__ import annotations

import io
import json
import os
import platform
import shutil
import subprocess
import tarfile
import zipfile
from pathlib import Path
from typing import Any

from .db import utc_now
from .runtime import download as download_file
from .runtime import managed_python, sha256_file

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST_DIR = PROJECT_ROOT / "toolchain" / "manifests"
AUTO_INSTALL_TYPES = {"python-venv", "python-git", "download", "deb-bundle", "docker-build", "vol3-symbols", "memnixfs-docker", "native-make"}


def toolchain_root() -> Path:
    return Path(os.environ.get("MACDFIR_TOOLCHAIN_ROOT", Path.home() / ".macdfir" / "toolchain")).expanduser().resolve()


def manifest_dir() -> Path:
    return Path(os.environ.get("MACDFIR_MANIFEST_DIR", DEFAULT_MANIFEST_DIR)).expanduser().resolve()


def load_manifests() -> dict[str, dict[str, Any]]:
    manifests: dict[str, dict[str, Any]] = {}
    directory = manifest_dir()
    if directory.exists():
        for path in sorted(directory.glob("*.json")):
            data = json.loads(path.read_text(encoding="utf-8"))
            manifests[data["id"]] = data
    return manifests


def venv_python(tool_id: str) -> Path:
    root = toolchain_root() / "venvs" / tool_id
    if os.name == "nt":
        return root / "Scripts" / "python.exe"
    return root / "bin" / "python"


def install_marker(tool_id: str) -> Path:
    return toolchain_root() / "state" / f"{tool_id}.json"


def repo_name(repo: dict[str, Any]) -> str:
    if repo.get("name"):
        return str(repo["name"])
    return str(repo["url"]).rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")


def repo_path(tool_id: str, repo: dict[str, Any]) -> Path:
    return toolchain_root() / "src" / tool_id / repo_name(repo)


def template_vars(tool: dict[str, Any]) -> dict[str, str]:
    values = {
        "python": str(venv_python(tool["id"])),
        "toolchain_root": str(toolchain_root()),
        "src_root": str(toolchain_root() / "src" / tool["id"]),
    }
    for index, repo in enumerate(tool.get("install", {}).get("repositories", [])):
        values[f"repo{index}"] = str(repo_path(tool["id"], repo))
    return values


def download_spec(install: dict[str, Any]) -> tuple[str, dict[str, Any] | None]:
    downloads = install.get("downloads", {})
    system = platform.system().lower()
    machine = platform.machine().lower()
    aliases = [machine]
    if machine in {"arm64", "aarch64"}:
        aliases.extend(["arm64", "aarch64"])
    if machine in {"x86_64", "amd64"}:
        aliases.extend(["x86_64", "amd64"])
    for arch in aliases:
        key = f"{system}-{arch}"
        if key in downloads:
            return key, downloads[key]
    if system in downloads:
        return system, downloads[system]
    return system, None


def supported_on_host(tool: dict[str, Any]) -> bool:
    install = tool.get("install", {})
    install_type = install.get("type", "external")
    if install_type == "download":
        return download_spec(install)[1] is not None
    return True


def installation_state(tool: dict[str, Any]) -> dict[str, Any]:
    marker = install_marker(tool["id"])
    if marker.exists():
        data = json.loads(marker.read_text(encoding="utf-8"))
        return {"installed": True, "status": "已安装", "state": data}
    install_type = tool.get("install", {}).get("type", "external")
    if not supported_on_host(tool):
        status = "当前系统不支持自动安装"
    elif install_type in AUTO_INSTALL_TYPES:
        status = "可一键安装"
    else:
        status = "需要外部组件"
    return {"installed": False, "status": status, "state": {}}


def list_tools() -> list[dict[str, Any]]:
    result = []
    for tool in load_manifests().values():
        state = installation_state(tool)
        result.append(
            {
                "id": tool["id"],
                "name": tool["name"],
                "purpose": tool.get("purpose", ""),
                "risk": tool.get("risk", "低"),
                "install_type": tool.get("install", {}).get("type", "external"),
                "auto_install": tool.get("install", {}).get("type", "external") in AUTO_INSTALL_TYPES and supported_on_host(tool),
                **state,
            }
        )
    return result


def build_env() -> dict[str, str]:
    env = os.environ.copy()
    if not shutil.which("clang") and shutil.which("gcc"):
        env.setdefault("CC", "gcc")
    if not shutil.which("clang++") and shutil.which("g++"):
        env.setdefault("CXX", "g++")
    return env


def run_checked(command: list[str], cwd: Path | None = None, timeout: int = 900, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(command, cwd=str(cwd) if cwd else None, text=True, capture_output=True, timeout=timeout, env=env)
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip() or f"退出码 {completed.returncode}"
        raise RuntimeError(f"命令失败：{' '.join(command[:4])}\n{detail[-3000:]}")
    return completed


def smoke_test(tool: dict[str, Any]) -> tuple[bool, str]:
    smoke = tool.get("smoke") or {}
    command = smoke.get("command")
    if not command:
        return True, "无 smoke test"
    try:
        rendered = [part.format(**template_vars(tool)) for part in command]
    except KeyError as exc:
        return False, f"smoke test 模板变量缺失：{exc}"
    executable = shutil.which(rendered[0]) if not Path(rendered[0]).exists() else rendered[0]
    if not executable:
        return False, f"找不到命令：{rendered[0]}"
    try:
        completed = subprocess.run(
            [executable, *rendered[1:]],
            text=True,
            capture_output=True,
            timeout=int(smoke.get("timeout", 60)),
        )
    except Exception as exc:
        return False, str(exc)
    expected = int(smoke.get("expect_exit", 0))
    if completed.returncode != expected:
        return False, completed.stderr.strip() or completed.stdout.strip() or f"退出码 {completed.returncode}"
    return True, completed.stdout.strip()[-500:] or "smoke test 通过"


def python_version_string(python: Path) -> str:
    completed = subprocess.run(
        [str(python), "-c", "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}')"],
        text=True,
        capture_output=True,
        timeout=30,
    )
    if completed.returncode != 0:
        return ""
    return completed.stdout.strip()


def ensure_venv(tool_id: str) -> Path:
    target = toolchain_root() / "venvs" / tool_id
    target.parent.mkdir(parents=True, exist_ok=True)
    runtime = managed_python(toolchain_root())
    expected_version = python_version_string(runtime)
    existing_python = venv_python(tool_id)
    if existing_python.exists():
        existing_version = python_version_string(existing_python)
        if existing_version != expected_version:
            shutil.rmtree(target)
    if not venv_python(tool_id).exists():
        run_checked([str(runtime), "-m", "venv", str(target)], timeout=300)
    return venv_python(tool_id)


def freeze_packages(python: Path) -> str:
    return run_checked([str(python), "-m", "pip", "freeze"], timeout=120).stdout.strip()


def infer_version(packages: list[str], frozen: str, fallback: str) -> str:
    if not packages:
        return fallback
    first_package = packages[0].split("==", 1)[0].lower().replace("_", "-")
    for line in frozen.splitlines():
        name, sep, version = line.partition("==")
        if sep and name.lower().replace("_", "-") == first_package:
            return version
    return fallback


def write_install_state(tool: dict[str, Any], extra: dict[str, Any]) -> dict[str, Any]:
    tool_id = tool["id"]
    state_dir = toolchain_root() / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    data = {
        "tool_id": tool_id,
        "version": extra.pop("version", tool.get("version", "manifest-pinned")),
        "install_path": str(toolchain_root() / "venvs" / tool_id),
        "status": "installed",
        "installed_at": utc_now(),
        "python": str(venv_python(tool_id)),
        **extra,
    }
    install_marker(tool_id).write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    lock_path = toolchain_root() / "toolchain.lock"
    existing = json.loads(lock_path.read_text(encoding="utf-8")) if lock_path.exists() else {"tools": {}}
    existing["tools"][tool_id] = {
        "version": data["version"],
        "installed_at": data["installed_at"],
        "python": data["python"],
        "pip_freeze": data.get("pip_freeze", ""),
        "source_commits": data.get("source_commits", {}),
    }
    lock_path.write_text(json.dumps(existing, ensure_ascii=False, indent=2), encoding="utf-8")
    return data


def install_python_venv(tool: dict[str, Any]) -> dict[str, Any]:
    python = ensure_venv(tool["id"])
    packages = tool.get("install", {}).get("packages", [])
    if packages:
        run_checked([str(python), "-m", "pip", "install", "--upgrade", "pip"], timeout=300, env=build_env())
        run_checked([str(python), "-m", "pip", "install", *packages], timeout=1800, env=build_env())
    ok, message = smoke_test(tool)
    if not ok:
        raise RuntimeError(f"{tool['name']} 安装后 smoke test 失败：{message}")
    frozen = freeze_packages(python) if packages else ""
    version = infer_version(packages, frozen, tool.get("version", "manifest-pinned"))
    return write_install_state(tool, {"version": version, "smoke": message, "pip_freeze": frozen})


def clone_or_reuse_repo(tool_id: str, repo: dict[str, Any]) -> dict[str, str]:
    destination = repo_path(tool_id, repo)
    destination.parent.mkdir(parents=True, exist_ok=True)
    if not destination.exists():
        command = ["git", "clone", "--depth", "1"]
        if repo.get("ref"):
            command.extend(["--branch", str(repo["ref"])])
        command.extend([str(repo["url"]), str(destination)])
        run_checked(command, timeout=1200)
    commit = run_checked(["git", "rev-parse", "HEAD"], cwd=destination, timeout=30).stdout.strip()
    return {"path": str(destination), "commit": commit, "name": repo_name(repo)}


def install_python_git(tool: dict[str, Any]) -> dict[str, Any]:
    python = ensure_venv(tool["id"])
    install = tool.get("install", {})
    repositories = install.get("repositories", [])
    if not repositories:
        raise RuntimeError(f"{tool['name']} manifest 没有 repositories")
    run_checked([str(python), "-m", "pip", "install", "--upgrade", "pip"], timeout=300)
    commits: dict[str, str] = {}
    for repo in repositories:
        cloned = clone_or_reuse_repo(tool["id"], repo)
        commits[cloned["name"]] = cloned["commit"]
        requirements = repo.get("requirements", "requirements.txt")
        requirements_path = Path(cloned["path"]) / requirements
        if requirements_path.exists():
            run_checked([str(python), "-m", "pip", "install", "-r", str(requirements_path)], cwd=Path(cloned["path"]), timeout=2400, env=build_env())
    packages = install.get("packages", [])
    if packages:
        run_checked([str(python), "-m", "pip", "install", *packages], timeout=1800, env=build_env())
    ok, message = smoke_test(tool)
    if not ok:
        raise RuntimeError(f"{tool['name']} 安装后 smoke test 失败：{message}")
    frozen = freeze_packages(python)
    return write_install_state(
        tool,
        {"version": next(iter(commits.values()), "git"), "smoke": message, "pip_freeze": frozen, "source_commits": commits},
    )


def safe_extract_zip(archive: Path, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    base = destination.resolve()
    with zipfile.ZipFile(archive) as zip_file:
        for member in zip_file.infolist():
            normalized = member.filename.replace("\\", "/")
            target = (destination / normalized).resolve()
            if not target.is_relative_to(base):
                raise RuntimeError(f"压缩包包含不安全路径：{member.filename}")
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zip_file.open(member) as source, target.open("wb") as output:
                shutil.copyfileobj(source, output)


def safe_extract_tar(archive: Path, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    base = destination.resolve()
    with tarfile.open(archive, "r:*") as tar:
        members = []
        for member in tar.getmembers():
            target = (destination / member.name).resolve()
            if not target.is_relative_to(base):
                raise RuntimeError(f"压缩包包含不安全路径：{member.name}")
            if member.islnk() or member.issym() or member.isdev():
                continue
            members.append(member)
        tar.extractall(destination, members=members)


def install_download(tool: dict[str, Any]) -> dict[str, Any]:
    install = tool.get("install", {})
    system = platform.system().lower()
    download_key, spec = download_spec(install)
    if spec is None:
        raise RuntimeError(f"{tool['name']} 暂不支持当前系统自动下载：{platform.system()} {platform.machine()}")
    url = spec["url"]
    target = toolchain_root() / "binaries" / tool["id"]
    target.parent.mkdir(parents=True, exist_ok=True)
    archive_dir = toolchain_root() / "downloads"
    archive_dir.mkdir(parents=True, exist_ok=True)
    archive = archive_dir / Path(url.split("?")[0]).name
    if not archive.exists():
        download_file(url, archive)
    expected_sha256 = spec.get("sha256")
    if expected_sha256:
        actual = sha256_file(archive)
        if actual.lower() != expected_sha256.lower():
            raise RuntimeError(f"{tool['name']} SHA256 校验失败：expected {expected_sha256}, got {actual}")
    if target.exists():
        shutil.rmtree(target)
    lower_name = archive.name.lower()
    if lower_name.endswith(".zip"):
        safe_extract_zip(archive, target)
    elif lower_name.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")):
        safe_extract_tar(archive, target)
    elif lower_name.endswith((".txt", ".lst", ".dic", ".dict", ".wordlist")):
        target.mkdir(parents=True, exist_ok=True)
        shutil.copy2(archive, target / archive.name)
    else:
        raise RuntimeError(f"暂不支持的下载包格式：{archive.name}")
    executable_name = str(install.get("executable", ""))
    executable = target / executable_name
    if executable_name and not executable.exists():
        matches = sorted(path for path in target.rglob(Path(executable_name).name) if path.is_file())
        if matches:
            shutil.copy2(matches[0], executable)
    if executable_name and executable.exists():
        executable.chmod(executable.stat().st_mode | 0o111)
    ok, message = smoke_test(tool)
    if not ok and system == "darwin":
        raise RuntimeError(f"{tool['name']} 安装后 smoke test 失败：{message}")
    if not ok:
        message = f"已下载但当前平台无法执行 smoke test：{message}"
    return write_install_state(
        tool,
        {
            "version": install.get("version", tool.get("version", "download")),
            "smoke": message,
            "install_path": str(target),
            "archive_sha256": sha256_file(archive),
        },
    )


def extract_deb_archive(archive: Path, destination: Path) -> None:
    data = archive.read_bytes()
    if not data.startswith(b"!<arch>\n"):
        raise RuntimeError(f"不是 Debian ar 包：{archive.name}")
    offset = 8
    payload = None
    payload_name = ""
    while offset + 60 <= len(data):
        header = data[offset:offset + 60]
        if header[58:60] != b"`\n":
            break
        name = header[:16].decode("utf-8", "replace").strip()
        try:
            size = int(header[48:58].decode("ascii", "replace").strip())
        except ValueError:
            break
        body = data[offset + 60:offset + 60 + size]
        if name.startswith("data.tar"):
            payload = body
            payload_name = name
            break
        offset += 60 + size + (size % 2)
    if payload is None:
        raise RuntimeError(f"Debian 包缺少 data.tar：{archive.name}")
    destination.mkdir(parents=True, exist_ok=True)
    base = destination.resolve()
    if payload_name.endswith(".zst"):
        zstd = shutil.which("zstd")
        if not zstd:
            raise RuntimeError("解压 zst Debian 包需要系统 zstd")
        completed = subprocess.run([zstd, "-q", "-d", "-c"], input=payload, capture_output=True, timeout=60)
        if completed.returncode != 0:
            raise RuntimeError("zst Debian data.tar 解压失败")
        payload = completed.stdout
        mode = "r:"
    else:
        mode = "r:xz" if payload_name.endswith(".xz") else "r:gz" if payload_name.endswith(".gz") else "r:*"
    with tarfile.open(fileobj=io.BytesIO(payload), mode=mode) as tar:
        members = []
        for member in tar.getmembers():
            target = (destination / member.name).resolve()
            if not target.is_relative_to(base):
                raise RuntimeError(f"Debian 包包含不安全路径：{member.name}")
            if member.isdev():
                continue
            if member.islnk() or member.issym():
                link_target = Path(member.linkname)
                if link_target.is_absolute() or ".." in link_target.parts:
                    continue
            members.append(member)
        tar.extractall(destination, members=members)


def install_deb_bundle(tool: dict[str, Any]) -> dict[str, Any]:
    install = tool.get("install", {})
    system = platform.system().lower()
    if system != "linux":
        raise RuntimeError(f"{tool['name']} 的 deb-bundle 当前仅支持 Linux；macOS 使用 Homebrew/源码构建适配")
    packages = install.get("packages") or []
    if not packages:
        raise RuntimeError(f"{tool['name']} manifest 缺少 packages")
    target = toolchain_root() / "binaries" / tool["id"]
    archive_dir = toolchain_root() / "downloads"
    archive_dir.mkdir(parents=True, exist_ok=True)
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True, exist_ok=True)
    hashes = []
    for package in packages:
        url = str(package.get("url") or "")
        archive = archive_dir / Path(url.split("?")[0]).name
        if not archive.exists():
            download_file(url, archive)
        expected = str(package.get("sha256") or "")
        actual = sha256_file(archive)
        if expected and actual.lower() != expected.lower():
            raise RuntimeError(f"{tool['name']} 包 {archive.name} SHA256 校验失败")
        extract_deb_archive(archive, target)
        hashes.append({"file": archive.name, "sha256": actual})
    executable_name = str(install.get("executable") or "")
    real_executable = target / str(install.get("real_executable") or "usr/bin/" + executable_name)
    if executable_name and real_executable.exists():
        real_executable.chmod(real_executable.stat().st_mode | 0o111)
        library_dir = target / "usr" / "lib" / "x86_64-linux-gnu"
        wrapper = target / executable_name
        wrapper.write_text(f"#!/bin/sh\nLD_LIBRARY_PATH={library_dir}:$LD_LIBRARY_PATH exec {real_executable} \"$@\"\n", encoding="utf-8")
        wrapper.chmod(0o755)
    ok, message = smoke_test(tool)
    if not ok:
        raise RuntimeError(f"{tool['name']} 安装后 smoke test 失败：{message}")
    return write_install_state(
        tool,
        {
            "version": install.get("version", tool.get("version", "deb-bundle")),
            "smoke": message,
            "install_path": str(target),
            "package_sha256": hashes,
        },
    )


def install_memnixfs_docker(tool: dict[str, Any]) -> dict[str, Any]:
    install = tool.get("install", {})
    if not shutil.which("docker"):
        raise RuntimeError("未找到 Docker CLI；macOS 请先安装 Docker Desktop 或兼容容器运行时")
    base_image = str(install.get("base_image") or "")
    rootfs_url = str(install.get("base_rootfs_url") or "")
    expected_sha256 = str(install.get("base_rootfs_sha256") or "")
    image = str(install.get("image") or "")
    dockerfile = PROJECT_ROOT / install.get("dockerfile", "")
    context = PROJECT_ROOT / install.get("context", ".")
    if not base_image or not rootfs_url or not image or not dockerfile.exists():
        raise RuntimeError(f"{tool['name']} manifest 缺少 base_image/image/dockerfile")
    inspect = subprocess.run(["docker", "image", "inspect", base_image], text=True, capture_output=True, timeout=30)
    base_imported = inspect.returncode == 0
    if not base_imported:
        archive_dir = toolchain_root() / "downloads"
        archive_dir.mkdir(parents=True, exist_ok=True)
        archive = archive_dir / Path(rootfs_url.split("?")[0]).name
        if not archive.exists():
            download_file(rootfs_url, archive)
        actual = sha256_file(archive)
        if expected_sha256 and actual.lower() != expected_sha256.lower():
            raise RuntimeError(f"Ubuntu rootfs SHA256 校验失败：expected {expected_sha256}, got {actual}")
        run_checked(["docker", "import", str(archive), base_image], timeout=1200)
    run_checked(["docker", "build", "-f", str(dockerfile), "-t", image, str(context)], timeout=3600)
    inspected = run_checked(["docker", "image", "inspect", image, "--format", "{{.Id}}"], timeout=60).stdout.strip()
    return write_install_state(
        tool,
        {
            "version": install.get("version", tool.get("version", "docker")),
            "smoke": f"docker image ready: {inspected[:19]}",
            "install_path": image,
            "python": "",
            "image": image,
            "image_id": inspected,
            "base_image": base_image,
            "base_imported": not base_imported,
        },
    )


def install_vol3_symbols(tool: dict[str, Any]) -> dict[str, Any]:
    install = tool.get("install", {})
    url = str(install.get("url") or "")
    symbol_os = str(install.get("symbol_os") or "").lower()
    if not url or symbol_os not in {"linux", "mac"}:
        raise RuntimeError(f"{tool['name']} manifest 缺少 url 或 symbol_os")
    vol_python = tool_python("volatility3")
    if not vol_python or not vol_python.exists():
        raise RuntimeError("请先安装 Volatility 3，再安装符号表")
    completed = subprocess.run(
        [str(vol_python), "-c", "import volatility3; from pathlib import Path; print(Path(volatility3.__file__).parent / 'symbols')"],
        text=True,
        capture_output=True,
        timeout=30,
    )
    if completed.returncode != 0 or not completed.stdout.strip():
        raise RuntimeError("无法定位 Volatility 3 symbols 目录")
    symbols_root = Path(completed.stdout.strip())
    symbols_root.mkdir(parents=True, exist_ok=True)
    archive_dir = toolchain_root() / "downloads"
    archive_dir.mkdir(parents=True, exist_ok=True)
    archive = archive_dir / Path(url.split("?")[0]).name
    if not archive.exists():
        download_file(url, archive)
    expected_sha256 = install.get("sha256")
    actual_sha256 = sha256_file(archive)
    if expected_sha256 and actual_sha256.lower() != str(expected_sha256).lower():
        raise RuntimeError(f"{tool['name']} SHA256 校验失败：expected {expected_sha256}, got {actual_sha256}")
    before = {path.name for path in symbols_root.iterdir()} if symbols_root.exists() else set()
    target = symbols_root / symbol_os
    with zipfile.ZipFile(archive) as zip_file:
        file_names = [name for name in zip_file.namelist() if not name.endswith("/")]
    nested_under_os = bool(file_names) and all("/" in name and name.split("/", 1)[0] == symbol_os for name in file_names)
    extraction_root = symbols_root if nested_under_os else target
    extraction_root.mkdir(parents=True, exist_ok=True)
    safe_extract_zip(archive, extraction_root)
    if not target.exists():
        raise RuntimeError(f"符号表解压后未找到目录：{target}")
    file_count = sum(1 for path in target.rglob("*") if path.is_file())
    return write_install_state(
        tool,
        {
            "version": install.get("version", tool.get("version", "symbols")),
            "smoke": f"{symbol_os} 符号表 {file_count} 个文件",
            "install_path": str(target),
            "python": str(vol_python),
            "archive_sha256": actual_sha256,
            "symbol_file_count": file_count,
            "new_top_level_entries": sorted({path.name for path in symbols_root.iterdir()} - before),
        },
    )


def install_docker_build(tool: dict[str, Any]) -> dict[str, Any]:
    install = tool.get("install", {})
    if not shutil.which("docker"):
        raise RuntimeError("未找到 Docker CLI；macOS 请先安装 Docker Desktop 或兼容容器运行时")
    image = install.get("image")
    dockerfile = PROJECT_ROOT / install.get("dockerfile", "")
    context = PROJECT_ROOT / install.get("context", ".")
    if not image or not dockerfile.exists():
        raise RuntimeError(f"{tool['name']} manifest 缺少 image 或 dockerfile")
    command = ["docker", "build"]
    if install.get("platform"):
        command.extend(["--platform", str(install["platform"])])
    command.extend(["-f", str(dockerfile), "-t", image, str(context)])
    run_checked(command, timeout=3600)
    inspected = run_checked(["docker", "image", "inspect", image, "--format", "{{.Id}}"], timeout=60).stdout.strip()
    return write_install_state(
        tool,
        {
            "version": install.get("version", tool.get("version", "docker")),
            "smoke": f"docker image ready: {inspected[:19]}",
            "install_path": image,
            "python": "",
            "image": image,
            "image_id": inspected,
        },
    )



def install_native_make(tool: dict[str, Any]) -> dict[str, Any]:
    install = tool.get("install", {})
    source = PROJECT_ROOT / str(install.get("source", ""))
    if not source.is_dir():
        raise RuntimeError(f"{tool['name']} vendored source missing: {source}")
    target = toolchain_root() / "binaries" / tool["id"]
    if target.exists():
        shutil.rmtree(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(source, target, ignore=shutil.ignore_patterns("*.o", "*.a", "decoder", "encoder"))
    subprocess.run(["make", "lib", "-j2"], cwd=target, check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=180)
    subprocess.run(["make", "decoder"], cwd=target, check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
    executable = target / str(install.get("executable", "decoder"))
    if not executable.exists():
        raise RuntimeError(f"{tool['name']} build did not produce {executable.name}")
    executable.chmod(executable.stat().st_mode | 0o111)
    ok, message = smoke_test(tool)
    if not ok:
        raise RuntimeError(f"{tool['name']} 安装后 smoke test 失败：{message}")
    return write_install_state(tool, {"version": install.get("version", "native"), "smoke": message, "install_path": str(target)})


def install_tool(tool_id: str, force: bool = False) -> dict[str, Any]:
    manifests = load_manifests()
    if tool_id not in manifests:
        raise ValueError(f"未知工具：{tool_id}")
    tool = manifests[tool_id]
    marker = install_marker(tool_id)
    if marker.exists() and not force:
        state = json.loads(marker.read_text(encoding="utf-8"))
        return {"ok": True, "message": f"{tool['name']} 已安装，跳过重复安装", "installation": state, "skipped": True}
    install_type = tool.get("install", {}).get("type", "external")
    if install_type == "python-venv":
        data = install_python_venv(tool)
    elif install_type == "python-git":
        data = install_python_git(tool)
    elif install_type == "download":
        data = install_download(tool)
    elif install_type == "deb-bundle":
        data = install_deb_bundle(tool)
    elif install_type == "docker-build":
        data = install_docker_build(tool)
    elif install_type == "vol3-symbols":
        data = install_vol3_symbols(tool)
    elif install_type == "memnixfs-docker":
        data = install_memnixfs_docker(tool)
    elif install_type == "native-make":
        data = install_native_make(tool)
    else:
        return {
            "ok": False,
            "message": f"{tool['name']} 当前需要外部安装或下载器适配，已在设计中预留：{install_type}",
        }
    return {"ok": True, "message": f"{tool['name']} 安装完成", "installation": data}


def doctor() -> dict[str, Any]:
    root = toolchain_root()
    root.mkdir(parents=True, exist_ok=True)
    writable = os.access(root, os.W_OK)
    tools = list_tools()
    return {
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "toolchain_root": str(root),
        "root_writable": writable,
        "docker": bool(shutil.which("docker")),
        "installed": sum(1 for tool in tools if tool.get("installed")),
        "auto_installable": sum(1 for tool in tools if tool.get("auto_install")),
        "tools": tools,
    }


def install_all(force: bool = False) -> dict[str, Any]:
    results = []
    for tool in load_manifests().values():
        if tool.get("install", {}).get("type") not in AUTO_INSTALL_TYPES or not supported_on_host(tool):
            continue
        try:
            result = install_tool(tool["id"], force=force)
        except Exception as exc:
            result = {"ok": False, "message": str(exc), "tool_id": tool["id"]}
        result["tool_id"] = tool["id"]
        result["name"] = tool["name"]
        results.append(result)
    return {
        "ok": all(item.get("ok") for item in results),
        "installed": sum(1 for item in results if item.get("ok") and not item.get("skipped")),
        "skipped": sum(1 for item in results if item.get("ok") and item.get("skipped")),
        "failed": sum(1 for item in results if not item.get("ok")),
        "results": results,
    }


def tool_python(tool_id: str) -> Path | None:
    python = venv_python(tool_id)
    return python if python.exists() else None


def tool_source(tool_id: str, index: int = 0) -> Path | None:
    tool = load_manifests().get(tool_id)
    if not tool:
        return None
    repositories = tool.get("install", {}).get("repositories", [])
    if index >= len(repositories):
        return None
    path = repo_path(tool_id, repositories[index])
    return path if path.exists() else None

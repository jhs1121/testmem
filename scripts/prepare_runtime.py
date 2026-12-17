from pathlib import Path
import platform
import shutil
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sidecar"))

from macdfir_sidecar.runtime import PYTHON_VERSION, managed_python

project_root = Path(__file__).resolve().parents[1]
root = project_root / "runtime"
target = root / "python" / f"cpython-{PYTHON_VERSION}"
existing = Path.home() / ".macdfir" / "toolchain" / "python" / f"cpython-{PYTHON_VERSION}"
if not target.exists() and existing.exists():
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(existing, target, symlinks=True)


def prune_tree(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink(missing_ok=True)
    elif path.is_dir():
        shutil.rmtree(path)


def trim_python_runtime(runtime_root: Path) -> None:
    stdlib = runtime_root / "lib" / f"python{PYTHON_VERSION.rsplit('.', 1)[0]}"
    for relative in [
        "include",
        "share",
        "lib/python3.12/idlelib",
        "lib/python3.12/tkinter",
        "lib/python3.12/lib2to3",
        "lib/python3.12/lib-dynload/_tkinter.cpython-312-x86_64-linux-gnu.so",
        "lib/tcl9",
        "lib/tcl9.0",
        "lib/tk9.0",
        "lib/itcl4.3.9",
        "lib/thread3.0.7",
        "lib/libtcl9.0.so",
        "lib/libtcl9tk9.0.so",
    ]:
        prune_tree(runtime_root / relative)
    for cache in runtime_root.rglob("__pycache__"):
        shutil.rmtree(cache, ignore_errors=True)
    for pyc in runtime_root.rglob("*.pyc"):
        pyc.unlink(missing_ok=True)
    # python-build-standalone's Linux executable is statically linked; the separate
    # libpython is only needed by embedders and roughly doubles the installer size.
    if platform.system().lower() == "linux":
        for library in list(runtime_root.glob("lib/libpython3.12.so*")) + list(runtime_root.glob("lib/libpython3.so*")):
            prune_tree(library)


def stage_sidecar() -> None:
    bundle = root / "bundle"
    sidecar_source = project_root / "sidecar"
    toolchain_source = project_root / "toolchain"
    sidecar_target = bundle / "sidecar"
    toolchain_target = bundle / "toolchain"
    shutil.rmtree(sidecar_target, ignore_errors=True)
    shutil.rmtree(toolchain_target, ignore_errors=True)
    sidecar_target.mkdir(parents=True, exist_ok=True)
    ignore = shutil.ignore_patterns("__pycache__", "*.pyc", "tests")
    shutil.copytree(sidecar_source / "macdfir_sidecar", sidecar_target / "macdfir_sidecar", ignore=ignore)
    if (sidecar_source / "rules").exists():
        shutil.copytree(sidecar_source / "rules", sidecar_target / "rules", ignore=ignore)
    if (sidecar_source / "pyproject.toml").exists():
        shutil.copy2(sidecar_source / "pyproject.toml", sidecar_target / "pyproject.toml")
    shutil.copytree(toolchain_source, toolchain_target, ignore=ignore)


python = managed_python(root)
trim_python_runtime(target)
stage_sidecar()
# Tauri copies resources into target/ before bundling but does not reliably remove
# files deleted from later runtime builds. Clear those copies so trimmed runtimes
# cannot leak stale libpython/tk artifacts into installers.
for stale in [
    project_root / "src-tauri" / "target" / "debug" / "python",
    project_root / "src-tauri" / "target" / "release" / "python",
    project_root / "src-tauri" / "target" / "release" / "bundle" / "appimage" / "MacDFIR.AppDir",
    project_root / "src-tauri" / "target" / "release" / "bundle" / "appimage_deb",
]:
    shutil.rmtree(stale, ignore_errors=True)
print(f"bundled Python runtime ready: {python}")

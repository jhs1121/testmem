from pathlib import Path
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
python = managed_python(root)
print(f"bundled Python runtime ready: {python}")

#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import time
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def free_gb(path: Path) -> float:
    return shutil.disk_usage(path).free / (1024**3)


def prune_downloads(root: Path, min_free_gb: float) -> list[str]:
    deleted = []
    if free_gb(root) >= min_free_gb:
        return deleted
    candidates = []
    for base_name in ["downloads", "mega", "google-drive", "direct"]:
        base = root / base_name
        if not base.exists():
            continue
        for path in base.rglob("*"):
            if path.is_file():
                try:
                    stat = path.stat()
                    candidates.append((stat.st_mtime, stat.st_size, path))
                except OSError:
                    pass
    for _, _, path in sorted(candidates):
        if free_gb(root) >= min_free_gb:
            break
        try:
            size = path.stat().st_size
            path.unlink()
            deleted.append(f"{path} ({size / (1024**2):.1f} MiB)")
        except OSError:
            pass
    return deleted


def load_manifest(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def load_state(path: Path) -> dict[str, Any]:
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            pass
    return {"sources": {}}


def save_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")


def run(command: list[str], cwd: Path | None = None, timeout: int = 7200) -> None:
    completed = subprocess.run(command, cwd=cwd, text=True, capture_output=True, timeout=timeout)
    if completed.returncode != 0:
        raise RuntimeError((completed.stderr or completed.stdout or "command failed")[-2000:])


def git_clone(source: dict[str, Any], target: Path) -> dict[str, Any]:
    if not target.exists():
        run(["git", "clone", "--depth", "1", source["url"], str(target)])
    else:
        run(["git", "-C", str(target), "fetch", "--depth", "1", "origin"], timeout=1800)
        run(["git", "-C", str(target), "reset", "--hard", "FETCH_HEAD"], timeout=1800)
    revision = subprocess.check_output(["git", "-C", str(target), "rev-parse", "HEAD"], text=True).strip()
    return {"path": str(target), "revision": revision, "files": sum(1 for item in target.rglob("*") if item.is_file())}


def ctf_sparse(source: dict[str, Any], target: Path) -> dict[str, Any]:
    if not target.exists():
        run(["git", "clone", "--depth", "1", "--filter=blob:none", "--no-checkout", source["url"], str(target)], timeout=3600)
    run(["git", "-C", str(target), "sparse-checkout", "init", "--no-cone"])
    sparse = target / ".git" / "info" / "sparse-checkout"
    sparse.write_text("\n".join(source.get("patterns", [])) + "\n", encoding="utf-8")
    run(["git", "-C", str(target), "checkout"], timeout=10800)
    revision = subprocess.check_output(["git", "-C", str(target), "rev-parse", "HEAD"], text=True).strip()
    files = sum(1 for item in (target / "ctfs").rglob("*") if item.is_file()) if (target / "ctfs").exists() else 0
    return {"path": str(target), "revision": revision, "files": files, "patterns": source.get("patterns", [])}


def direct_download(source: dict[str, Any], target_dir: Path) -> dict[str, Any]:
    target_dir.mkdir(parents=True, exist_ok=True)
    filename = source.get("filename") or Path(urllib.request.urlparse(source["url"]).path).name or f"{source['id']}.bin"
    target = target_dir / filename
    if not target.exists():
        request = urllib.request.Request(source["url"], headers={"User-Agent": "MacDFIR-corpus/1.0"})
        with urllib.request.urlopen(request, timeout=120) as response, target.open("wb") as output:
            shutil.copyfileobj(response, output, length=1024 * 1024)
    result = {"path": str(target), "size_bytes": target.stat().st_size}
    if target.stat().st_size < 1024**3:
        result["sha256"] = sha256_file(target)
    return result


def mega_download(source: dict[str, Any], target_dir: Path) -> dict[str, Any]:
    try:
        from mega import Mega
    except ImportError as exc:
        raise RuntimeError("mega 下载需要 python3 -m pip install --user mega.py") from exc
    target_dir.mkdir(parents=True, exist_ok=True)
    mega = Mega()
    parsed = mega._parse_url(source["url"]).split("!")
    info = mega.get_public_file_info(parsed[0], parsed[1])
    target = target_dir / info["name"]
    if not target.exists() or target.stat().st_size != int(info["size"]):
        mega.download_url(source["url"], dest_path=str(target_dir), dest_filename=info["name"])
    return {"path": str(target), "size_bytes": target.stat().st_size, "expected_size_bytes": info["size"]}


def extract_if_useful(download: dict[str, Any], extract_root: Path) -> dict[str, Any] | None:
    path = Path(download.get("path") or "")
    if not path.is_file() or path.suffix.lower() not in {".7z", ".zip"}:
        return None
    target_dir = extract_root / path.stem
    marker = target_dir / ".extract-complete"
    if marker.exists():
        return {"path": str(target_dir), "skipped": True}
    target_dir.mkdir(parents=True, exist_ok=True)
    if path.suffix.lower() == ".7z":
        try:
            import py7zr
        except ImportError as exc:
            raise RuntimeError("7z 解包需要 python3 -m pip install --user py7zr") from exc
        with py7zr.SevenZipFile(path) as archive:
            archive.extractall(target_dir)
    else:
        import zipfile
        with zipfile.ZipFile(path) as archive:
            archive.extractall(target_dir)
    marker.write_text("ok", encoding="utf-8")
    return {"path": str(target_dir), "files": sum(1 for item in target_dir.rglob("*") if item.is_file())}


def download_one(source: dict[str, Any], root: Path, extract: bool) -> dict[str, Any]:
    kind = source.get("kind")
    if kind == "git_clone":
        return git_clone(source, root / "git" / source["id"])
    if kind == "ctf_archive_sparse":
        return ctf_sparse(source, root / "git" / source["id"])
    if kind in {"direct", "google_drive"}:
        result = direct_download(source, root / "direct" / source["id"])
    elif kind == "mega":
        result = mega_download(source, root / "mega")
    else:
        return {"skipped": True, "reason": f"unsupported kind {kind}"}
    if extract:
        extracted = extract_if_useful(result, root / "extracted")
        if extracted:
            result["extracted"] = extracted
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", default=str(REPO_ROOT / "corpus" / "manifest.json"))
    parser.add_argument("--root", default=str(REPO_ROOT / "corpus" / "data"))
    parser.add_argument("--only", action="append", default=[])
    parser.add_argument("--min-free-gb", type=float, default=15.0)
    parser.add_argument("--extract", action="store_true")
    args = parser.parse_args()
    root = Path(args.root).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    manifest = load_manifest(Path(args.manifest))
    state_path = root / "download-state.json"
    state = load_state(state_path)
    requested = set(args.only)
    results = {}
    for source in manifest.get("sources", []):
        if source.get("enabled") is False:
            continue
        if requested and source["id"] not in requested:
            continue
        deleted = prune_downloads(root, args.min_free_gb)
        started = time.time()
        record: dict[str, Any] = {"started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        try:
            result = download_one(source, root, args.extract)
            record.update({"status": "completed", "result": result, "pruned_for_space": deleted})
        except Exception as exc:
            record.update({"status": "failed", "error": str(exc)[-2000:], "pruned_for_space": deleted})
        record["seconds"] = round(time.time() - started, 2)
        state["sources"][source["id"]] = record
        save_state(state_path, state)
        results[source["id"]] = record
        print(json.dumps({"id": source["id"], "status": record["status"], "seconds": record["seconds"]}, ensure_ascii=False), flush=True)
    print(json.dumps({"root": str(root), "free_gb": round(free_gb(root), 2), "sources": len(results)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

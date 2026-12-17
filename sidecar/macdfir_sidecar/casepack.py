from __future__ import annotations

import json
import shutil
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .analysis import generate_report
from .db import audit, connect, row_to_dict, utc_now

PACKAGE_FORMAT = "macdfir-case-v1"


def safe_zip_write(zf: zipfile.ZipFile, source: Path, arcname: str) -> None:
    zf.write(source, arcname)


def export_case(case_path: str, output_path: str = "", include_evidence: bool = False) -> dict[str, Any]:
    root = Path(case_path).expanduser().resolve()
    if not (root / "macdfir.sqlite").exists():
        raise ValueError("案件不存在或尚未初始化")
    report = generate_report(str(root), title="取证分析报告")
    conn = connect(root)
    evidence_rows = [row_to_dict(row) for row in conn.execute("SELECT * FROM evidence ORDER BY id").fetchall()]
    findings = [row_to_dict(row) for row in conn.execute("SELECT * FROM findings ORDER BY id").fetchall()]
    artifacts = [row_to_dict(row) for row in conn.execute("SELECT * FROM artifacts ORDER BY id").fetchall()]
    if output_path:
        target = Path(output_path).expanduser().resolve()
    else:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        target = root / "exports" / f"case-{stamp}.dfircase"
    if target.suffix != ".dfircase":
        target = target.with_suffix(".dfircase")
    target.parent.mkdir(parents=True, exist_ok=True)
    manifest = {
        "format": PACKAGE_FORMAT,
        "exported_at": utc_now(),
        "case_path": str(root),
        "report": report,
        "evidence": evidence_rows,
        "findings": findings,
        "artifacts": artifacts,
        "include_evidence": include_evidence,
    }
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2))
        for name in ["macdfir.sqlite"]:
            path = root / name
            if path.exists():
                safe_zip_write(zf, path, name)
        for directory_name in ["artifacts", "exports", "acquired"]:
            directory = root / directory_name
            if not directory.exists():
                continue
            for path in sorted(directory.rglob("*")):
                if not path.is_file():
                    continue
                if path.resolve() == target or path.suffix == ".dfircase":
                    continue
                safe_zip_write(zf, path, f"{directory_name}/{path.relative_to(directory).as_posix()}")
        if include_evidence:
            for evidence in evidence_rows:
                source = Path(evidence["path"]).expanduser().resolve()
                if not source.exists():
                    continue
                prefix = f"evidence/{evidence['id']}-{source.name}"
                if source.is_file():
                    safe_zip_write(zf, source, prefix)
                else:
                    for path in sorted(source.rglob("*")):
                        if path.is_file():
                            safe_zip_write(zf, path, f"{prefix}/{path.relative_to(source).as_posix()}")
    result = {"package_path": str(target), "size_bytes": target.stat().st_size, "include_evidence": include_evidence}
    audit(conn, "case.export", result)
    return result


def safe_extract_member(zf: zipfile.ZipFile, member: zipfile.ZipInfo, destination: Path) -> None:
    normalized = member.filename.replace("\\", "/")
    target = (destination / normalized).resolve()
    if not str(target).startswith(str(destination.resolve())):
        raise RuntimeError(f"案例包包含不安全路径：{member.filename}")
    if member.is_dir():
        target.mkdir(parents=True, exist_ok=True)
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    with zf.open(member) as source, target.open("wb") as output:
        shutil.copyfileobj(source, output)


def import_case(package_path: str, destination: str) -> dict[str, Any]:
    package = Path(package_path).expanduser().resolve()
    target = Path(destination).expanduser().resolve()
    if not package.is_file():
        raise ValueError(f"案例包不存在：{package}")
    target.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(package) as zf:
        try:
            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        except KeyError:
            raise ValueError("不是有效的 MacDFIR 案例包：缺少 manifest.json") from None
        if manifest.get("format") != PACKAGE_FORMAT:
            raise ValueError(f"不支持的案例包格式：{manifest.get('format')}")
        for member in zf.infolist():
            safe_extract_member(zf, member, target)
    conn = connect(target)
    audit(conn, "case.import", {"package": str(package), "destination": str(target)})
    return {"case_path": str(target), "evidence_count": len(manifest.get("evidence", [])), "artifact_count": len(manifest.get("artifacts", []))}

#!/usr/bin/env python3
from __future__ import annotations

import argparse
import gzip
import json
import lzma
import shutil
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "sidecar"))

from macdfir_sidecar.db import connect, create_case  # noqa: E402
from macdfir_sidecar.evidence import detect_evidence_type, import_evidence  # noqa: E402
from macdfir_sidecar.triage import triage_evidence  # noqa: E402

EVIDENCE_EXTENSIONS = {
    "pcap", "pcapng", "cap", "raw", "mem", "dmp", "vmem", "lime", "avml", "img", "dd", "e01", "vmdk", "vhd", "vhdx",
    "zip", "rar", "7z", "gz", "xz", "tar", "sqlite", "db", "sql", "evtx", "dat", "apk", "ab", "log", "txt",
    "png", "jpg", "jpeg", "wav", "mp3", "mp4", "pdf", "docx", "bin", "exe", "elf",
}
ARCHIVE_SUFFIXES = {".zip", ".rar", ".7z", ".gz", ".xz", ".tar", ".tgz"}


def load_entries(index_path: Path) -> list[dict[str, Any]]:
    if index_path.suffix == ".gz":
        with gzip.open(index_path, "rt", encoding="utf-8") as handle:
            return [json.loads(line) for line in handle if line.strip()]
    return [json.loads(line) for line in index_path.open("r", encoding="utf-8") if line.strip()]


def relevant_file(file_info: dict[str, Any], max_file_mb: int) -> bool:
    size = int(file_info.get("size_bytes") or 0)
    if size <= 0 or size > max_file_mb * 1024 * 1024:
        return False
    ext = str(file_info.get("extension") or "").lower()
    name = str(file_info.get("path") or "").lower()
    if ext in EVIDENCE_EXTENSIONS:
        return True
    if any(name.endswith(suffix) for suffix in ARCHIVE_SUFFIXES):
        return True
    return ext in {"pcap.xz", "pcapng.xz", "raw.xz", "mem.xz", "img.xz", "dd.xz", "log.xz", "txt.gz", "wav.xz"}


def compressed_inner_type(path: Path) -> str:
    try:
        if path.suffix.lower() == ".xz":
            with lzma.open(path, "rb") as handle:
                header = handle.read(16)
        elif path.suffix.lower() == ".gz":
            import gzip
            with gzip.open(path, "rb") as handle:
                header = handle.read(16)
        else:
            return ""
    except (OSError, lzma.LZMAError, EOFError):
        return ""
    if header[:4] in {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"} or header.startswith(b"\x0a\x0d\x0d\x0a"):
        return "network_capture"
    return ""


def candidates(entries: list[dict[str, Any]], corpus_root: Path, max_file_mb: int, per_challenge: int = 2) -> list[dict[str, Any]]:
    output = []
    for entry in entries:
        selected = []
        for file_info in entry.get("files", []):
            if not relevant_file(file_info, max_file_mb):
                continue
            if str(entry.get("relative_path", "")).startswith("git/"):
                base_root = corpus_root.parent if (corpus_root / "ctfs").exists() or corpus_root.name == "ctf-archives-index" else corpus_root
                path = base_root / entry["relative_path"] / file_info["path"]
            else:
                path = corpus_root / "ctfs" / entry["relative_path"] / file_info["path"]
            if not path.exists():
                continue
            score = 0
            ext = str(file_info.get("extension") or "").lower()
            if ext.startswith(("pcap", "raw", "mem", "img", "dd")):
                score += 20
            if Path(file_info["path"]).suffix.lower() in ARCHIVE_SUFFIXES:
                score += 10
            score += min(int(file_info.get("size_bytes") or 0) // (1024 * 1024), 10)
            selected.append((score, path, file_info))
        for score, path, file_info in sorted(selected, reverse=True, key=lambda item: item[0])[:per_challenge]:
            output.append({"entry": entry, "path": path, "file": file_info, "score": score})
    return output


def diversify_candidates(candidates_list: list[dict[str, Any]]) -> list[dict[str, Any]]:
    priority = ["memory", "disk", "network", "mobile", "windows", "server_linux", "database", "program_reverse", "stego_media", "encrypted_archive", "other"]
    buckets: dict[str, list[dict[str, Any]]] = {key: [] for key in priority}
    for item in candidates_list:
        modalities = item["entry"].get("modalities", [])
        key = next((name for name in priority if name in modalities), "other")
        buckets.setdefault(key, []).append(item)
    output = []
    while any(buckets.values()):
        for key in priority:
            bucket = buckets.get(key) or []
            if bucket:
                output.append(bucket.pop(0))
    return output


def summarize_light(candidates_list: list[dict[str, Any]]) -> dict[str, Any]:
    rows = []
    type_counts = Counter()
    modality_type_counts: dict[str, Counter] = {}
    unrecognized = []
    for item in candidates_list:
        path = item["path"]
        evidence_type, metadata = detect_evidence_type(path)
        inner = compressed_inner_type(path)
        effective = inner or evidence_type
        type_counts[effective] += 1
        for modality in item["entry"].get("modalities", []):
            modality_type_counts.setdefault(modality, Counter())[effective] += 1
        row = {
            "challenge": item["entry"]["challenge"],
            "event": item["entry"]["event"],
            "year": item["entry"]["year"],
            "modalities": item["entry"].get("modalities", []),
            "path": str(path),
            "size_bytes": item["file"].get("size_bytes"),
            "evidence_type": evidence_type,
            "inner_type": inner,
            "effective_type": effective,
        }
        rows.append(row)
        if effective in {"file", "directory"}:
            unrecognized.append(row)
    return {
        "candidate_count": len(rows),
        "type_counts": dict(type_counts.most_common()),
        "modality_type_counts": {key: dict(value.most_common()) for key, value in modality_type_counts.items()},
        "unrecognized_count": len(unrecognized),
        "rows": rows,
        "unrecognized": unrecognized[:300],
    }


def triage_candidates(candidates_list: list[dict[str, Any]], work_dir: Path, max_cases: int, timeout_note: str = "") -> dict[str, Any]:
    work_dir.mkdir(parents=True, exist_ok=True)
    results = []
    started_all = time.time()
    for index, item in enumerate(candidates_list[:max_cases]):
        entry = item["entry"]
        path = item["path"]
        case_path = work_dir / f"case-{index}"
        if case_path.exists():
            shutil.rmtree(case_path)
        create_case(case_path, f"corpus:{entry['event']}:{entry['challenge']}")
        started = time.time()
        row: dict[str, Any] = {
            "challenge": entry["challenge"],
            "event": entry["event"],
            "year": entry["year"],
            "modalities": entry.get("modalities", []),
            "path": str(path),
            "size_bytes": item["file"].get("size_bytes"),
        }
        try:
            evidence = import_evidence(str(case_path), str(path), entry["challenge"])
            row["evidence_type"] = evidence["evidence_type"]
            triage = triage_evidence(str(case_path), evidence["id"], execute=True, memory_profile="auto")
            conn = connect(case_path)
            artifact_rows = conn.execute("SELECT parser, artifact_type, COUNT(*), SUM(row_count) FROM artifacts GROUP BY parser, artifact_type").fetchall()
            row.update(
                {
                    "status": "ok" if not triage.get("errors") else "errors",
                    "category": triage.get("category"),
                    "artifact_count": triage.get("artifact_count"),
                    "errors": triage.get("errors", [])[:5],
                    "actions": [
                        {"action": action.get("action"), "ok": action.get("ok"), "error": action.get("error")}
                        for action in triage.get("results", [])
                    ],
                    "artifacts": [dict(zip(["parser", "artifact_type", "count", "rows"], artifact)) for artifact in artifact_rows],
                }
            )
        except Exception as exc:
            row.update({"status": "fatal", "fatal": str(exc)[-1200:]})
        row["seconds"] = round(time.time() - started, 2)
        results.append(row)
        shutil.rmtree(case_path, ignore_errors=True)
        print(json.dumps({"done": index + 1, "status": row["status"], "challenge": row["challenge"], "seconds": row["seconds"]}, ensure_ascii=False), flush=True)
    counts = Counter(row["status"] for row in results)
    return {"case_count": len(results), "status_counts": dict(counts), "seconds": round(time.time() - started_all, 2), "timeout_note": timeout_note, "results": results}


def write_markdown(summary: dict[str, Any], output: Path) -> None:
    lines = ["# 公开语料库验证摘要", ""]
    if "light" in summary:
        light = summary["light"]
        lines.extend([
            "## 静态识别",
            "",
            f"- 候选附件：{light['candidate_count']}",
            f"- 未识别为有效证据：{light['unrecognized_count']}",
            "",
            "| 识别类型 | 数量 |",
            "|---|---:|",
        ])
        for key, count in light["type_counts"].items():
            lines.append(f"| {key} | {count} |")
        lines.append("")
    if "triage" in summary:
        triage = summary["triage"]
        lines.extend([
            "## 端到端分流验证",
            "",
            f"- 已跑案例：{triage['case_count']}",
            f"- 状态：{json.dumps(triage['status_counts'], ensure_ascii=False)}",
            f"- 耗时：{triage['seconds']} 秒",
            "",
            "| 挑战 | 类型 | 状态 | artifacts | 错误 |",
            "|---|---|---|---:|---|",
        ])
        for row in triage["results"]:
            error_count = len(row.get("errors") or []) + (1 if row.get("fatal") else 0)
            lines.append(f"| {row['event']}/{row['challenge']} | {row.get('evidence_type', '')} | {row['status']} | {row.get('artifact_count', '')} | {error_count} |")
        lines.append("")
    output.write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    default_index = REPO_ROOT / "corpus" / "index" / "ctf_archive_challenges.jsonl.gz"
    if not default_index.exists():
        default_index = REPO_ROOT / "corpus" / "index" / "ctf_archive_challenges.jsonl"
    parser.add_argument("--index", default=str(default_index))
    parser.add_argument("--corpus-root", default="/tmp/public-forensic-corpus/ctf-archives-index")
    parser.add_argument("--output-dir", default=str(REPO_ROOT / "corpus" / "validation"))
    parser.add_argument("--work-dir", default="/tmp/macdfir-corpus-validation")
    parser.add_argument("--mode", choices=["light", "triage", "both"], default="both")
    parser.add_argument("--max-file-mb", type=int, default=120)
    parser.add_argument("--max-candidates", type=int, default=0)
    parser.add_argument("--triage-cases", type=int, default=20)
    parser.add_argument("--per-challenge", type=int, default=1)
    args = parser.parse_args()

    entries = load_entries(Path(args.index))
    all_candidates = candidates(entries, Path(args.corpus_root), args.max_file_mb, args.per_challenge)
    all_candidates = diversify_candidates(all_candidates)
    if args.max_candidates:
        all_candidates = all_candidates[: args.max_candidates]
    summary: dict[str, Any] = {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "candidate_total": len(all_candidates)}
    if args.mode in {"light", "both"}:
        summary["light"] = summarize_light(all_candidates)
    if args.mode in {"triage", "both"}:
        summary["triage"] = triage_candidates(all_candidates, Path(args.work_dir), args.triage_cases)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "validation_summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    write_markdown(summary, output_dir / "validation_summary.md")
    print(json.dumps({"candidates": len(all_candidates), "output": str(output_dir), "status": summary.get("triage", {}).get("status_counts")}, ensure_ascii=False), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

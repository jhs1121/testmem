from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

MAX_OBJECT_CHARS = 100_000


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def is_git_dir(path: Path) -> bool:
    return (path / "HEAD").exists() and (path / "objects").is_dir() and (path / "refs").is_dir()


def find_git_dirs(root: Path, max_repos: int = 20) -> list[Path]:
    if root.is_file():
        return []
    repos: list[Path] = []
    if is_git_dir(root):
        return [root]
    if is_git_dir(root / ".git"):
        repos.append(root / ".git")
    for candidate in sorted(root.rglob(".git")):
        if len(repos) >= max_repos:
            break
        if candidate.is_dir() and is_git_dir(candidate) and candidate not in repos:
            repos.append(candidate)
    return repos[:max_repos]


def git_command(git_dir: Path, args: list[str], timeout: int = 60) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", f"--git-dir={git_dir}", *args], text=True, capture_output=True, timeout=timeout)


def parse_log(output: str, repo: str) -> list[dict[str, Any]]:
    rows = []
    for line in output.splitlines():
        parts = line.split("\x1f")
        if len(parts) < 4:
            continue
        rows.append({"repo": repo, "commit": parts[0], "timestamp": parts[1], "author": parts[2], "subject": parts[3], "parents": parts[4] if len(parts) > 4 else ""})
    return rows


def scan_git_repo(git_dir: Path, output: dict[str, list[dict[str, Any]]], max_unreachable: int = 300) -> dict[str, Any]:
    repo_name = git_dir.parent.name if git_dir.name == ".git" else git_dir.name
    log_result = git_command(git_dir, ["log", "--all", "--pretty=format:%H%x1f%aI%x1f%an%x1f%s%x1f%P"])
    commits = parse_log(log_result.stdout, repo_name)
    output["git_commits.jsonl"].extend(commits)
    for commit in commits[:150]:
        try:
            show_result = git_command(git_dir, ["show", "--format=%H%x1f%aI%x1f%an%x1f%s", "--patch", "--stat", "--find-renames", commit["commit"]], timeout=30)
            output["git_patches.jsonl"].append({
                "repo": repo_name,
                "commit": commit["commit"],
                "timestamp": commit["timestamp"],
                "author": commit["author"],
                "subject": commit["subject"],
                "patch_preview": show_result.stdout[:MAX_OBJECT_CHARS],
                "truncated": len(show_result.stdout) > MAX_OBJECT_CHARS,
            })
        except Exception as exc:
            output["git_patches.jsonl"].append({"repo": repo_name, "commit": commit["commit"], "error": str(exc)[:300]})

    refs_result = git_command(git_dir, ["show-ref", "--head"])
    refs = []
    for line in refs_result.stdout.splitlines():
        parts = line.split(" ", 1)
        if len(parts) == 2:
            refs.append({"repo": repo_name, "object": parts[0], "ref": parts[1]})
    output["git_refs.jsonl"].extend(refs)

    reflog_result = git_command(git_dir, ["reflog", "--all", "--date=iso-strict", "--pretty=%H%x1f%gd%x1f%cd%x1f%gs"])
    for line in reflog_result.stdout.splitlines():
        parts = line.split("\x1f")
        if len(parts) >= 4:
            output["git_reflog.jsonl"].append({"repo": repo_name, "commit": parts[0], "reflog": parts[1], "timestamp": parts[2], "action": parts[3]})

    fsck_result = git_command(git_dir, ["fsck", "--full", "--unreachable", "--no-reflogs"], timeout=120)
    object_rows = []
    unreachable_count = 0
    for line in (fsck_result.stdout + "\n" + fsck_result.stderr).splitlines():
        parts = line.strip().split()
        if len(parts) < 3 or parts[0] not in {"unreachable", "dangling"}:
            continue
        status, object_type, object_hash = parts[0], parts[1], parts[2]
        if not all(char in "0123456789abcdefABCDEF" for char in object_hash):
            continue
        unreachable_count += 1
        row = {"repo": repo_name, "status": status, "object_type": object_type, "object_hash": object_hash, "content_preview": "", "size_bytes": ""}
        if len(object_rows) < max_unreachable and object_type in {"blob", "commit", "tag", "tree"}:
            try:
                size_result = git_command(git_dir, ["cat-file", "-s", object_hash], timeout=20)
                row["size_bytes"] = int(size_result.stdout.strip() or 0)
                content_result = git_command(git_dir, ["cat-file", "-p", object_hash], timeout=30)
                row["content_preview"] = content_result.stdout[:MAX_OBJECT_CHARS]
            except Exception as exc:
                row["error"] = str(exc)[:300]
        object_rows.append(row)
    output["git_objects.jsonl"].extend(object_rows)
    return {"repo": repo_name, "git_dir": str(git_dir), "commits": len(commits), "refs": len(refs), "unreachable_objects": unreachable_count}


def scan_git_root(root_path: Path, output_dir: Path) -> dict[str, Any]:
    root_path = root_path.expanduser().resolve()
    output: dict[str, list[dict[str, Any]]] = {
        "git_commits.jsonl": [],
        "git_patches.jsonl": [],
        "git_refs.jsonl": [],
        "git_reflog.jsonl": [],
        "git_objects.jsonl": [],
    }
    repo_summaries = []
    errors = []
    for git_dir in find_git_dirs(root_path):
        try:
            repo_summaries.append(scan_git_repo(git_dir, output))
        except Exception as exc:
            errors.append({"git_dir": str(git_dir), "error": str(exc)[:500]})
    output_dir.mkdir(parents=True, exist_ok=True)
    counts = {}
    for filename, rows in output.items():
        write_jsonl(output_dir / filename, rows)
        counts[filename.removesuffix(".jsonl")] = len(rows)
    summary = {"status": "completed", "repos": len(repo_summaries), **counts, "repo_summaries": repo_summaries, "errors": errors}
    (output_dir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    return summary


def run_git_forensics(case_path: str, evidence_id: int, timeout: int = 900) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    evidence_path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "git:forensics", evidence_id)
    output_dir = Path(case_path).expanduser().resolve() / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=20, message="扫描 Git 历史与悬空对象")
    try:
        summary = scan_git_root(evidence_path, output_dir)
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="Git 取证失败", error=str(exc)[-2000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-2000:]}
    artifacts = []
    total_rows = 0
    for filename, name in [("git_commits.jsonl", "Git Commits"), ("git_patches.jsonl", "Git Patches"), ("git_refs.jsonl", "Git Refs"), ("git_reflog.jsonl", "Git Reflog"), ("git_objects.jsonl", "Git Objects")]:
        table_path = output_dir / filename
        with table_path.open("r", encoding="utf-8", errors="replace") as handle:
            row_count = sum(1 for line in handle if line.strip())
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (case_id, evidence_id, job_id, filename.removesuffix(".jsonl"), "git-forensics", name, row_count, str(table_path), utc_now(), json.dumps({"source_table": str(table_path)}, ensure_ascii=False)),
        )
        artifacts.append({"artifact_id": int(cur.lastrowid), "name": name, "row_count": row_count})
        total_rows += row_count
    conn.commit()
    result = {"output_dir": str(output_dir), "summary": summary, "artifact_count": len(artifacts), "total_rows": total_rows, "artifacts": artifacts}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{summary.get('repos', 0)} 个仓库，{summary.get('git_commits', 0)} 个 commit", result=result)
    audit(conn, "git.forensics", {"job_id": job_id, "repos": summary.get("repos", 0), "rows": total_rows})
    return {"job_id": job_id, "status": "completed", **result}

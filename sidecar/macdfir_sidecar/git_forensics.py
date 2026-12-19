from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job
from .shell_malware import analyze_shell_hook_content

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


def git_object_bytes(git_dir: Path, object_hash: str, timeout: int = 30) -> bytes:
    result = subprocess.run(["git", f"--git-dir={git_dir}", "cat-file", object_hash], capture_output=True, timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError((result.stderr or b"git cat-file failed").decode("utf-8", "replace")[:300])
    return result.stdout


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

    worktree = git_dir.parent if git_dir.name == ".git" else git_dir
    status_result = git_command(git_dir, ["--work-tree", str(worktree), "status", "--porcelain=v1", "--untracked-files=all"], timeout=30)
    status_rows = []
    untracked_rows = []
    modified_files = []
    for line in status_result.stdout.splitlines():
        if not line:
            continue
        row = {"repo": repo_name, "status_line": line, "path": line[3:] if len(line) > 3 else ""}
        status_rows.append(row)
        if line.startswith("??"):
            untracked_rows.append(row)
        elif len(line) > 3:
            modified_files.append(row["path"])
    output["git_worktree_status.jsonl"].extend(status_rows)
    for relative in modified_files[:80]:
        try:
            diff_result = git_command(git_dir, ["--work-tree", str(worktree), "diff", "--patch", "--stat", "--", relative], timeout=30)
            output["git_worktree_diffs.jsonl"].append({"repo": repo_name, "path": relative, "diff_preview": diff_result.stdout[:MAX_OBJECT_CHARS], "truncated": len(diff_result.stdout) > MAX_OBJECT_CHARS})
        except Exception as exc:
            output["git_worktree_diffs.jsonl"].append({"repo": repo_name, "path": relative, "error": str(exc)[:300]})
    for row in untracked_rows[:80]:
        relative = row["path"]
        candidate = worktree / relative
        try:
            if candidate.is_file() and candidate.stat().st_size <= 2 * 1024 * 1024:
                data = candidate.read_bytes()
                row["size_bytes"] = len(data)
                row["sha256"] = __import__("hashlib").sha256(data).hexdigest()
                row["content_preview"] = data[:MAX_OBJECT_CHARS].decode("utf-8", "replace")
                row["content_truncated"] = len(data) > MAX_OBJECT_CHARS
        except Exception as exc:
            row["error"] = str(exc)[:300]

    hooks_dir = git_dir / "hooks"
    if hooks_dir.is_dir():
        for hook_path in sorted(hooks_dir.iterdir()):
            if not hook_path.is_file() or hook_path.suffix == ".sample":
                continue
            try:
                data = hook_path.read_bytes()
            except OSError as exc:
                output["git_hooks.jsonl"].append({"repo": repo_name, "hook": hook_path.name, "error": str(exc)[:300]})
                continue
            sample_path = hooks_dir / f"{hook_path.name}.sample"
            sample_sha256 = ""
            differs_from_sample = None
            if sample_path.exists():
                try:
                    sample_data = sample_path.read_bytes()
                    sample_sha256 = hashlib.sha256(sample_data).hexdigest()
                    differs_from_sample = sample_data != data
                except OSError:
                    pass
            safe_hook = "".join(character if character.isalnum() or character in "._-" else "_" for character in hook_path.name)
            export_name = f"git_hook_{repo_name}_{safe_hook}"
            export_path = output.get("_export_dir") / export_name if output.get("_export_dir") else None
            exported = ""
            if export_path is not None and len(data) <= 20 * 1024 * 1024:
                try:
                    export_path.write_bytes(data)
                    exported = str(export_path)
                except OSError:
                    exported = ""
            text_preview = data[:MAX_OBJECT_CHARS].decode("utf-8", "replace")
            hook_analysis_rows = analyze_shell_hook_content(data, str(hook_path))
            for analysis_row in hook_analysis_rows:
                analysis_row["repo"] = repo_name
                analysis_row["hook"] = hook_path.name
                analysis_row["hook_sha256"] = hashlib.sha256(data).hexdigest()
                analysis_row["export_path"] = exported
            output["git_hook_analysis.jsonl"].extend(hook_analysis_rows)
            output["git_hooks.jsonl"].append({
                "repo": repo_name,
                "hook": hook_path.name,
                "path": str(hook_path),
                "size_bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "executable": bool(hook_path.stat().st_mode & 0o111),
                "differs_from_sample": differs_from_sample,
                "sample_sha256": sample_sha256,
                "content_preview": text_preview,
                "content_truncated": len(data) > MAX_OBJECT_CHARS,
                "export_path": exported,
                "manual_next_step": "Inspect the exported hook before running it. Hooks live inside .git and do not appear in normal worktree diffs; compare with the adjacent .sample hook, decode embedded shell/base64/hex payloads in a sandbox, and trace what repository operation would trigger it.",
            })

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
                raw = git_object_bytes(git_dir, object_hash, timeout=30)
                row["content_preview"] = raw[:MAX_OBJECT_CHARS].decode("utf-8", "replace")
                export_dir = output.get("_export_dir")
                if export_dir is not None and len(raw) <= 20 * 1024 * 1024:
                    target = export_dir / f"git_object_{repo_name}_{object_hash[:16]}.bin"
                    try:
                        target.write_bytes(raw)
                        row["exported_path"] = str(target)
                        row["export_sha256"] = hashlib.sha256(raw).hexdigest()
                        row["export_size_bytes"] = len(raw)
                        row["manual_next_step"] = "Raw object bytes are exported without executing them. Detect embedded encrypted files/archives/binary payloads from magic bytes; text preview is lossy and must not be treated as the full object when binary data is present."
                    except OSError:
                        pass
            except Exception as exc:
                row["error"] = str(exc)[:300]
        object_rows.append(row)
    output["git_objects.jsonl"].extend(object_rows)
    return {"repo": repo_name, "git_dir": str(git_dir), "commits": len(commits), "refs": len(refs), "unreachable_objects": unreachable_count}


def find_git_bundles(root: Path, max_bundles: int = 20) -> list[Path]:
    if root.is_file() and root.suffix.lower() == ".bundle":
        return [root]
    if not root.is_dir():
        return []
    bundles = []
    for candidate in sorted(root.rglob("*.bundle")):
        if len(bundles) >= max_bundles:
            break
        if candidate.is_file() and candidate.stat().st_size < 512 * 1024 * 1024:
            bundles.append(candidate)
    return bundles


def bundle_list_heads(bundle_path: Path) -> list[dict[str, str]]:
    try:
        result = subprocess.run(["git", "bundle", "list-heads", str(bundle_path)], text=True, capture_output=True, timeout=30)
    except Exception as exc:
        return [{"error": str(exc)[:300]}]
    rows = []
    for line in result.stdout.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            rows.append({"object": parts[0], "ref": parts[1]})
    if result.returncode != 0:
        rows.append({"error": (result.stderr or result.stdout)[-500:]})
    return rows


def scan_git_root(root_path: Path, output_dir: Path) -> dict[str, Any]:
    root_path = root_path.expanduser().resolve()
    output: dict[str, list[dict[str, Any]]] = {
        "git_commits.jsonl": [],
        "git_patches.jsonl": [],
        "git_refs.jsonl": [],
        "git_reflog.jsonl": [],
        "git_objects.jsonl": [],
        "git_worktree_status.jsonl": [],
        "git_worktree_diffs.jsonl": [],
        "git_hooks.jsonl": [],
        "git_hook_analysis.jsonl": [],
        "git_bundles.jsonl": [],
    }
    output["_export_dir"] = output_dir / "exports"
    output["_export_dir"].mkdir(parents=True, exist_ok=True)
    repo_summaries = []
    errors = []
    bundle_git_dirs: list[Path] = []
    for bundle_path in find_git_bundles(root_path):
        heads = bundle_list_heads(bundle_path)
        bundle_row = {"bundle": str(bundle_path), "size_bytes": bundle_path.stat().st_size, "sha256": hashlib.sha256(bundle_path.read_bytes()).hexdigest() if bundle_path.stat().st_size < 64 * 1024 * 1024 else "", "refs": heads, "manual_next_step": "Git bundles can carry hidden refs not present in the receiving repository. list-heads refs are preserved; bundle refs are fetched into a no-checkout inspection repository inside the artifact output purely for object inspection, without executing repository content."}
        clone_target = output_dir / "bundle_repos" / ("".join(char if char.isalnum() or char in "._-" else "_" for char in bundle_path.stem) or "bundle")
        try:
            clone_target.parent.mkdir(parents=True, exist_ok=True)
            if not clone_target.exists():
                clone_target.mkdir(parents=True, exist_ok=True)
                init_result = subprocess.run(["git", "init", "--quiet", str(clone_target)], text=True, capture_output=True, timeout=30)
                fetch_errors = []
                fetched_refs = []
                for ref_index, head in enumerate([row for row in heads if row.get("ref")][:30]):
                    destination = f"refs/bundle/{ref_index}"
                    fetch = subprocess.run(["git", "-C", str(clone_target), "fetch", "--quiet", "--no-tags", str(bundle_path), f"{head['ref']}:{destination}"], text=True, capture_output=True, timeout=60)
                    if fetch.returncode == 0:
                        fetched_refs.append({"source_ref": head["ref"], "inspection_ref": destination, "object": head.get("object", "")})
                    else:
                        fetch_errors.append({"ref": head["ref"], "error": (fetch.stderr or fetch.stdout)[-500:]})
                bundle_row["clone_returncode"] = init_result.returncode if init_result.returncode else (1 if fetch_errors and not fetched_refs else 0)
                bundle_row["clone_error"] = (init_result.stderr or "")[-800:]
                bundle_row["fetched_refs"] = fetched_refs
                bundle_row["fetch_errors"] = fetch_errors[:10]
            if (clone_target / ".git").is_dir():
                bundle_git_dirs.append(clone_target / ".git")
                bundle_row["inspected_git_dir"] = str(clone_target / ".git")
        except Exception as exc:
            bundle_row["clone_error"] = str(exc)[:500]
        output["git_bundles.jsonl"].append(bundle_row)
    git_dirs = find_git_dirs(root_path)
    for extra in bundle_git_dirs:
        if extra not in git_dirs:
            git_dirs.append(extra)
    for git_dir in git_dirs:
        try:
            repo_summaries.append(scan_git_repo(git_dir, output))
        except Exception as exc:
            errors.append({"git_dir": str(git_dir), "error": str(exc)[:500]})
    output_dir.mkdir(parents=True, exist_ok=True)
    counts = {}
    export_dir = output.pop("_export_dir", None)
    for filename, rows in output.items():
        write_jsonl(output_dir / filename, rows)
        counts[filename.removesuffix(".jsonl")] = len(rows)
    if export_dir is not None and not any(export_dir.iterdir()):
        try:
            export_dir.rmdir()
        except OSError:
            pass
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
    for filename, name in [("git_commits.jsonl", "Git Commits"), ("git_patches.jsonl", "Git Patches"), ("git_refs.jsonl", "Git Refs"), ("git_reflog.jsonl", "Git Reflog"), ("git_objects.jsonl", "Git Objects"), ("git_worktree_status.jsonl", "Git Worktree Status"), ("git_worktree_diffs.jsonl", "Git Worktree Diffs"), ("git_hooks.jsonl", "Git Hooks"), ("git_hook_analysis.jsonl", "Git Hook Static Analysis"), ("git_bundles.jsonl", "Git Bundles/Hidden Refs")]:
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
